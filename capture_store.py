"""Transactional sample capture, sparse reads, quarantine and review release.

Raw ``window()``/``holes()`` reads always report the stored samples and the
real gaps; quarantine is a separate trust state.  The forensic layer is
``Capture.review()``: a review view freezes its entry ``Window`` (including
bytes that were already quarantined) and gates ``release()`` against every
quarantine event that touches the requested sub-interval.

Prefixes can be archived to standalone files and retired from online storage.
``Capture.archive_prefix`` fixes a single read-point snapshot (raw samples,
holes and quarantine bytes) into an independent SQLite archive; field copies
can only be retired while their bytes still match the archive
(``Capture.retire_prefix``).  Retired prefixes reject every new request that
touches them with ``RetiredSample``; read sessions opened earlier keep their
original viewpoint.  ``Capture.reclaim`` returns the retired space to the
filesystem once those read sessions are closed.
"""
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import threading

LIMIT = 65536
LAST_INDEX = (1 << 63) - 2
MAX_REVIEW_VIEWS = 2
ARCHIVE_MAGIC = 'sample-capture-archive/v1'
MAX_ARCHIVE_CHANNELS = 8


class CaptureError(ValueError):
    pass


class SampleConflict(CaptureError):
    def __init__(self, index):
        self.index = index
        super().__init__(f'sample {index} already has a different value')


class ReleaseBlocked(CaptureError):
    """A review release touches an index that is missing or quarantined."""

    def __init__(self, index):
        self.index = index
        super().__init__(f'release blocked at sample index {index}')


class RetiredSample(CaptureError):
    """A request touches an index whose prefix has been retired online."""

    def __init__(self, index):
        self.index = index
        super().__init__(f'sample index {index} has been retired')


@dataclass(frozen=True)
class Window:
    runs: tuple[tuple[int, bytes], ...]
    holes: tuple[tuple[int, int], ...]


def valid_channel(channel):
    if type(channel) is not str or not 1 <= len(channel) <= 64 or not channel.isascii() or not channel.isidentifier():
        raise CaptureError('invalid channel name')


def bounds(start, count):
    if type(start) is not int or type(count) is not int or start < 0 or not 1 <= count <= LIMIT or start + count > LAST_INDEX + 1:
        raise CaptureError('invalid sample interval')


def ensure_schema(conn):
    """Create the quarantine and retirement tables.  Safe for old databases."""
    conn.execute('''CREATE TABLE IF NOT EXISTS quarantine (
        channel TEXT NOT NULL, idx INTEGER NOT NULL,
        PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
    conn.execute('''CREATE TABLE IF NOT EXISTS quarantine_event (
        seq INTEGER PRIMARY KEY,
        channel TEXT NOT NULL, start INTEGER NOT NULL, count INTEGER NOT NULL)''')
    conn.execute('''CREATE INDEX IF NOT EXISTS quarantine_event_channel_seq
        ON quarantine_event(channel, seq)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS retired_prefix (
        channel TEXT NOT NULL PRIMARY KEY, lower_bound INTEGER NOT NULL)
        WITHOUT ROWID''')


def safe_rollback(conn):
    try:
        conn.rollback()
    except sqlite3.Error:
        pass


# Process-wide retirement state, keyed by absolute database path.  The
# dictionaries are the single in-process authority for gating requests and
# for serialising maintenance; the database table survives restarts.
_STATE_LOCK = threading.RLock()
_RETIRED_LOWER: dict[str, dict[str, int]] = {}
_REVIEW_LOCK = threading.Lock()
_ACTIVE_REVIEWS: dict[str, int] = {}
# Open snapshot read sessions (``session()`` readers) per database.  Reclaim is
# refused while any of them is still alive in this process.
_READ_SESSIONS: dict[str, set[int]] = {}
# Maintenance serialization: at most one archive/retire/reclaim per database.
_MAINTENANCE_LOCKS: dict[str, threading.Lock] = {}


def _load_retired(conn, key):
    """Merge the durable retirement table into the in-process view."""
    rows = conn.execute('SELECT channel, lower_bound FROM retired_prefix').fetchall()
    with _STATE_LOCK:
        current = _RETIRED_LOWER.setdefault(key, {})
        for channel, lower in rows:
            if lower > current.get(channel, 0):
                current[channel] = lower
        return dict(current)


def _check_not_retired(lower_bounds, channel, start, count):
    """Raise ``RetiredSample`` at the first retired index of an interval."""
    lower = lower_bounds.get(channel, 0)
    if start < lower:
        raise RetiredSample(start)


def _register_read_session(key):
    token = object()
    with _STATE_LOCK:
        _READ_SESSIONS.setdefault(key, set()).add(id(token))
    return token


def _unregister_read_session(key, token):
    with _STATE_LOCK:
        sessions = _READ_SESSIONS.get(key)
        if sessions is not None:
            sessions.discard(id(token))


def _has_open_read_sessions(key):
    with _STATE_LOCK:
        return bool(_READ_SESSIONS.get(key))


def _maintenance_lock(key):
    with _STATE_LOCK:
        lock = _MAINTENANCE_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _MAINTENANCE_LOCKS[key] = lock
        return lock


def _validate_cuts(cuts):
    """Validate the ``cuts`` mapping; return a list of ``(channel, upper)``."""
    if type(cuts) is not dict or not 1 <= len(cuts) <= MAX_ARCHIVE_CHANNELS:
        raise CaptureError('cuts must map 1 to 8 channels to a prefix end')
    spec = []
    for channel, upper in cuts.items():
        valid_channel(channel)
        if type(upper) is not int or upper <= 0 or upper > LAST_INDEX + 1:
            raise CaptureError('invalid archive prefix end')
        spec.append((channel, upper))
    return spec


def _open_archive(destination):
    """Open and fully validate a standalone archive; raise CaptureError.

    Returns an open read-only connection plus the validated prefix list.
    Any missing file, malformed image, wrong format or structural inconsistency
    is reported as ``CaptureError`` so callers never trust a bad archive.
    """
    path = Path(destination).absolute()
    if not path.is_file():
        raise CaptureError('archive is not available')
    try:
        conn = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=5)
    except sqlite3.Error as exc:
        raise CaptureError('archive cannot be opened') from exc
    try:
        if conn.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise CaptureError('archive failed integrity check')
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if not {'sample', 'quarantine', 'archive_meta', 'archive_prefix'} <= tables:
            raise CaptureError('archive has an unrecognized format')
        magic = conn.execute(
            "SELECT value FROM archive_meta WHERE key='magic'").fetchone()
        if magic is None or magic[0] != ARCHIVE_MAGIC:
            raise CaptureError('archive has an unrecognized format')
        prefixes = conn.execute(
            'SELECT channel, lower, upper FROM archive_prefix ORDER BY channel').fetchall()
        if not 1 <= len(prefixes) <= MAX_ARCHIVE_CHANNELS:
            raise CaptureError('archive has an unrecognized format')
        declared = {channel for channel, _lower, _upper in prefixes}
        # No data may exist for channels the prefix table does not describe.
        placeholders = ','.join('?' for _ in declared)
        if conn.execute(
                f'''SELECT 1 FROM sample
                    WHERE channel NOT IN ({placeholders}) LIMIT 1''',
                tuple(declared)).fetchone() is not None:
            raise CaptureError('archive contains rows outside its prefix')
        if conn.execute(
                f'''SELECT 1 FROM quarantine
                    WHERE channel NOT IN ({placeholders}) LIMIT 1''',
                tuple(declared)).fetchone() is not None:
            raise CaptureError('archive contains inconsistent quarantine markers')
        validated = []
        for channel, lower, upper in prefixes:
            valid_channel(channel)
            if (type(lower) is not int or type(upper) is not int
                    or lower < 0 or upper <= lower
                    or upper - lower > LIMIT or upper > LAST_INDEX + 1):
                raise CaptureError('archive has an invalid prefix descriptor')
            # Every stored row must belong to the declared prefix.
            if conn.execute('''
                SELECT 1 FROM sample
                WHERE channel=? AND (idx<? OR idx>=?) LIMIT 1''',
                    (channel, lower, upper)).fetchone() is not None:
                raise CaptureError('archive contains rows outside its prefix')
            # Quarantine markers may only sit on stored samples in range.
            if conn.execute('''
                SELECT 1 FROM quarantine AS q
                WHERE q.channel=? AND (q.idx<? OR q.idx>=?
                    OR NOT EXISTS (
                        SELECT 1 FROM sample AS s
                        WHERE s.channel=q.channel AND s.idx=q.idx))
                LIMIT 1''', (channel, lower, upper)).fetchone() is not None:
                raise CaptureError('archive contains inconsistent quarantine markers')
            validated.append((channel, lower, upper))
        return conn, validated
    except sqlite3.Error as exc:
        conn.close()
        raise CaptureError('archive is malformed') from exc
    except BaseException:
        conn.close()
        raise


class Reader:
    def __init__(self, conn, retired_lower=None):
        self.conn = conn
        # Frozen at session creation: read sessions opened before a retirement
        # keep their original viewpoint even after the prefix is retired.
        self._retired_lower = dict(retired_lower or ())

    def window(self, channel, start, count):
        valid_channel(channel)
        bounds(start, count)
        _check_not_retired(self._retired_lower, channel, start, count)
        end = start + count
        rows = self.conn.execute('''
            SELECT idx, val FROM sample WHERE channel=? AND idx>=? AND idx<? ORDER BY idx
            ''', (channel, start, end))
        holes, runs = [], []
        cursor = run_start = start
        series = bytearray()
        for idx, value in rows:
            if idx != cursor:
                if series:
                    runs.append((run_start, bytes(series)))
                    series.clear()
                holes.append((cursor, idx))
                run_start = idx
            series.append(value)
            cursor = idx + 1
        if series:
            runs.append((run_start, bytes(series)))
        if cursor < end:
            holes.append((cursor, end))
        return Window(tuple(runs), tuple(holes))


class Editor:
    def __init__(self, conn, retired_lower=None):
        self.conn = conn
        self._retired_lower = dict(retired_lower or ())

    def record(self, channel, start, data):
        valid_channel(channel)
        if type(data) is not bytes:
            raise CaptureError('samples must be bytes')
        bounds(start, len(data))
        _check_not_retired(self._retired_lower, channel, start, len(data))
        existing = dict(self.conn.execute('''
            SELECT idx, val FROM sample WHERE channel=? AND idx>=? AND idx<?
            ''', (channel, start, start + len(data))))
        for idx, value in existing.items():
            if data[idx - start] != value:
                raise SampleConflict(idx)
        self.conn.executemany('INSERT INTO sample VALUES (?,?,?)',
                             ((channel, idx, value) for idx, value in enumerate(data, start) if idx not in existing))
        return len(data) - len(existing)


class ReviewView:
    """Frozen audit view returned by ``Capture.review``.

    The entry ``Window`` is materialized in memory, so later corrections do
    not change ``window()``.  No database connection is kept open for the
    lifetime of the view, which keeps WAL files from being pinned.
    """

    def __init__(self, store, channel, start, count):
        self._store = store
        self._key = store._review_key
        self._channel = channel
        self._start = start
        self._count = count
        self._end = start + count
        self._window = None
        self._entry_quarantine = ()
        self._watermark = 0
        self._active = False
        self._registered = False

    def _require_active(self):
        if not self._active:
            raise CaptureError('review view can only be used inside its review context')

    def _load_snapshot(self):
        conn = self._store.connect()
        try:
            ensure_schema(conn)
            conn.execute('BEGIN')
            try:
                retired = _load_retired(conn, self._key)
                _check_not_retired(retired, self._channel, self._start, self._count)
                watermark = conn.execute(
                    'SELECT COALESCE(MAX(seq), 0) FROM quarantine_event WHERE channel=?',
                    (self._channel,)).fetchone()[0]
                qrows = conn.execute('''
                    SELECT idx FROM quarantine
                    WHERE channel=? AND idx>=? AND idx<? ORDER BY idx
                    ''', (self._channel, self._start, self._end)).fetchall()
                # Same read transaction: window, quarantine set and event
                # watermark all describe the entry-time committed snapshot.
                window = Reader(conn, retired).window(self._channel, self._start, self._count)
                conn.commit()
            except BaseException:
                safe_rollback(conn)
                raise
        finally:
            conn.close()
        ranges = []
        for (idx,) in qrows:
            if ranges and idx == ranges[-1][1]:
                ranges[-1][1] = idx + 1
            else:
                ranges.append([idx, idx + 1])
        return window, tuple((a, b) for a, b in ranges), int(watermark)

    def __enter__(self):
        with _REVIEW_LOCK:
            held = _ACTIVE_REVIEWS.get(self._key, 0)
            if held >= MAX_REVIEW_VIEWS:
                raise CaptureError(
                    f'at most {MAX_REVIEW_VIEWS} review views may be held at once')
            snapshot = self._load_snapshot()
            _ACTIVE_REVIEWS[self._key] = held + 1
            self._registered = True
        self._window, self._entry_quarantine, self._watermark = snapshot
        self._active = True
        return self

    def __exit__(self, exc_type, exc, tb):
        self._active = False
        if self._registered:
            with _REVIEW_LOCK:
                held = _ACTIVE_REVIEWS.get(self._key, 0) - 1
                if held <= 0:
                    _ACTIVE_REVIEWS.pop(self._key, None)
                else:
                    _ACTIVE_REVIEWS[self._key] = held
            self._registered = False
        return False

    def window(self):
        """Return the ``Window`` fixed when the review context was entered."""
        self._require_active()
        return self._window

    def release(self, start, count):
        """Deliver a legal sub-interval of the frozen view as raw bytes.

        Raises ``ReleaseBlocked`` (with the first blocked absolute index) when
        any covered index was missing or quarantined at entry, or was
        quarantined at any later time up to this delivery judgment.
        """
        self._require_active()
        valid_channel(self._channel)
        bounds(start, count)
        end = start + count
        if start < self._start or end > self._end:
            raise CaptureError('release interval is outside the review window')

        first_blocked = None

        def note(intervals):
            nonlocal first_blocked
            for lo0, hi0 in intervals:
                lo = max(lo0, start)
                hi = min(hi0, end)
                if lo < hi and (first_blocked is None or lo < first_blocked):
                    first_blocked = lo

        # 1) Missing samples at view creation (the frozen real gaps).
        note(self._window.holes)
        # 2) Already quarantined at view creation.
        note(self._entry_quarantine)

        # 3) Quarantined after the view snapshot, even if later corrected.
        conn = self._store.connect()
        try:
            events = conn.execute('''
                SELECT start, count FROM quarantine_event
                WHERE channel=? AND seq>? ORDER BY seq
                ''', (self._channel, self._watermark)).fetchall()
        finally:
            conn.close()
        note((row_start, row_start + row_count) for row_start, row_count in events)

        if first_blocked is not None:
            raise ReleaseBlocked(first_blocked)

        # A successful interval contains no hole, so it lies inside one
        # frozen contiguous run and the bytes come from the review snapshot.
        for run_start, blob in self._window.runs:
            run_end = run_start + len(blob)
            if run_start <= start and end <= run_end:
                return bytes(blob[start - run_start:end - run_start])
        raise CaptureError('review window does not contain the requested interval')


class Capture:
    def __init__(self, path):
        self.path = Path(path).absolute()
        self._review_key = str(self.path)
        self._key = str(self.path)

    def connect(self, create=False):
        mode = 'rwc' if create else 'rw'
        conn = sqlite3.connect(self.path.as_uri() + '?mode=' + mode, uri=True, timeout=5, isolation_level=None)
        try:
            conn.execute('PRAGMA synchronous=FULL')
        except sqlite3.Error:
            conn.close()
            raise
        return conn

    def _connect_with_state(self):
        """Open a connection and refresh this process' retired-bound view."""
        conn = self.connect()
        try:
            ensure_schema(conn)
            _load_retired(conn, self._key)
        except BaseException:
            conn.close()
            raise
        return conn

    @classmethod
    def initialize(cls, path):
        store = cls(path)
        with closing(store.connect(create=True)) as conn:
            if conn.execute('PRAGMA journal_mode=WAL').fetchone() != ('wal',):
                raise CaptureError('SQLite WAL unavailable')
            conn.execute('''CREATE TABLE IF NOT EXISTS sample (
                channel TEXT, idx INTEGER, val INTEGER NOT NULL CHECK(val BETWEEN 0 AND 255),
                PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
            ensure_schema(conn)
            _load_retired(conn, store._key)
        return store

    @contextmanager
    def session(self, *, write=False):
        conn = self._connect_with_state()
        read_token = None
        try:
            with conn:
                conn.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
                # Read the durable bounds from inside the transaction so that
                # gating matches exactly the snapshot this transaction sees.
                retired = _load_retired(conn, self._key)
                if write:
                    yield Editor(conn, retired)
                else:
                    # Read sessions pin one WAL snapshot; track them so that
                    # reclaim can wait until every one has closed.
                    read_token = _register_read_session(self._key)
                    conn.execute('SELECT 1 FROM sample LIMIT 1').fetchone()
                    yield Reader(conn, retired)
        finally:
            if read_token is not None:
                _unregister_read_session(self._key, read_token)
            conn.close()

    def window(self, channel, start, count):
        with self.session() as view:
            return view.window(channel, start, count)

    def holes(self, channel, start, count):
        return self.window(channel, start, count).holes

    def quarantine(self, channel, start, count):
        """Mark every sample in ``[start, start+count)`` as untrusted.

        The whole interval must be present and none of its indices may
        already be quarantined.  On failure nothing is changed.
        """
        valid_channel(channel)
        bounds(start, count)
        end = start + count
        conn = self._connect_with_state()
        try:
            conn.execute('BEGIN IMMEDIATE')
            _check_not_retired(_load_retired(conn, self._key),
                               channel, start, count)
            present = conn.execute('''
                SELECT COUNT(*) FROM sample
                WHERE channel=? AND idx>=? AND idx<?
                ''', (channel, start, end)).fetchone()[0]
            if present != count:
                raise CaptureError('quarantine requires every sample in the interval')
            quarantined = conn.execute('''
                SELECT COUNT(*) FROM quarantine
                WHERE channel=? AND idx>=? AND idx<?
                ''', (channel, start, end)).fetchone()[0]
            if quarantined:
                raise CaptureError('interval already contains quarantined samples')
            conn.executemany(
                'INSERT INTO quarantine(channel, idx) VALUES (?, ?)',
                ((channel, idx) for idx in range(start, end)))
            conn.execute(
                'INSERT INTO quarantine_event(channel, start, count) VALUES (?, ?, ?)',
                (channel, start, count))
            conn.commit()
        except BaseException:
            safe_rollback(conn)
            raise
        finally:
            conn.close()
        return None

    def correct(self, channel, start, data, *, checkpoint=None):
        """Replace every quarantined sample in the interval and lift quarantine.

        Every index covered by ``data`` must currently be quarantined.  The
        replacement bytes may equal the old bytes.  ``checkpoint`` (if given)
        is called with ``'before_commit'`` after staging but before the
        commit, and with ``'after_commit'`` once the correction is durable.
        """
        valid_channel(channel)
        if type(data) is not bytes:
            raise CaptureError('samples must be bytes')
        count = len(data)
        bounds(start, count)
        end = start + count
        conn = self._connect_with_state()
        try:
            conn.execute('BEGIN IMMEDIATE')
            _check_not_retired(_load_retired(conn, self._key),
                               channel, start, count)
            quarantined = conn.execute('''
                SELECT COUNT(*) FROM quarantine
                WHERE channel=? AND idx>=? AND idx<?
                ''', (channel, start, end)).fetchone()[0]
            if quarantined != count:
                raise CaptureError('correct requires every covered position to be quarantined')
            conn.executemany(
                'UPDATE sample SET val=? WHERE channel=? AND idx=?',
                ((value, channel, idx) for idx, value in enumerate(data, start)))
            conn.execute('''
                DELETE FROM quarantine
                WHERE channel=? AND idx>=? AND idx<?
                ''', (channel, start, end))
            if checkpoint is not None:
                checkpoint('before_commit')
            conn.commit()
            if checkpoint is not None:
                checkpoint('after_commit')
        except BaseException:
            safe_rollback(conn)
            raise
        finally:
            conn.close()
        return None

    def review(self, channel, start, count):
        """Open a forensic review context; the view is fixed on entry."""
        valid_channel(channel)
        bounds(start, count)
        return ReviewView(self, channel, start, count)

    # ------------------------------------------------------------------
    # Archiving, retirement and space reclamation
    # ------------------------------------------------------------------

    def archive_prefix(self, cuts, destination):
        """Write a standalone, read-point-frozen archive of channel prefixes.

        ``cuts`` maps 1 to 8 channel names to the exclusive prefix end.  Each
        prefix starts at that channel's current online lower bound (initially
        zero) and its length stays within the window limit.  The destination
        must name a local file that does not exist yet.  The archive captures
        raw samples, holes and quarantine bytes under one consistent read
        viewpoint; quarantined values are saved as their original bytes.
        Returns ``None``.
        """
        spec = _validate_cuts(cuts)
        destination = Path(destination).absolute()
        try:
            if destination.exists():
                raise CaptureError('archive destination already exists')
            parent = destination.parent
            if not parent or not parent.is_dir():
                raise CaptureError('archive destination directory is missing')
        except CaptureError:
            raise
        except OSError as exc:
            raise CaptureError('invalid archive destination') from exc

        key = self._key
        with _maintenance_lock(key):
            # Build the empty archive file first and close it, so the live
            # connection can attach it while a snapshot transaction is open.
            try:
                creator = sqlite3.connect(destination.as_uri() + '?mode=rwc',
                                          uri=True, timeout=5)
                try:
                    creator.execute('''CREATE TABLE sample (
                        channel TEXT, idx INTEGER,
                        val INTEGER NOT NULL CHECK(val BETWEEN 0 AND 255),
                        PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
                    creator.execute('''CREATE TABLE quarantine (
                        channel TEXT NOT NULL, idx INTEGER NOT NULL,
                        PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
                    creator.execute('''CREATE TABLE archive_meta (
                        key TEXT NOT NULL PRIMARY KEY, value TEXT NOT NULL)
                        WITHOUT ROWID''')
                    creator.execute('''CREATE TABLE archive_prefix (
                        channel TEXT NOT NULL PRIMARY KEY,
                        lower INTEGER NOT NULL, upper INTEGER NOT NULL)
                        WITHOUT ROWID''')
                    creator.execute('INSERT INTO archive_meta VALUES (?, ?)',
                                    ('magic', ARCHIVE_MAGIC))
                    creator.commit()
                finally:
                    creator.close()
            except sqlite3.Error as exc:
                _discard(destination)
                raise CaptureError('could not create archive') from exc

            conn = self._connect_with_state()
            try:
                conn.execute('BEGIN')
                # Bounds come from the same snapshot as the copied rows.
                retired = _load_retired(conn, key)
                attach_uri = destination.as_uri() + '?mode=rw'
                conn.execute('ATTACH DATABASE ? AS archive', (attach_uri,))
                try:
                    for channel, upper in spec:
                        lower = retired.get(channel, 0)
                        length = upper - lower
                        if length <= 0 or length > LIMIT:
                            raise CaptureError('invalid archive prefix length')
                        # One snapshot transaction fixes samples, holes and
                        # quarantine markers at the same read viewpoint.
                        conn.execute('''
                            INSERT INTO archive.sample
                            SELECT channel, idx, val FROM main.sample
                            WHERE channel=? AND idx>=? AND idx<?''',
                                     (channel, lower, upper))
                        conn.execute('''
                            INSERT INTO archive.quarantine
                            SELECT channel, idx FROM main.quarantine
                            WHERE channel=? AND idx>=? AND idx<?''',
                                     (channel, lower, upper))
                        conn.execute(
                            'INSERT INTO archive.archive_prefix VALUES (?,?,?)',
                            (channel, lower, upper))
                    conn.commit()
                except BaseException:
                    safe_rollback(conn)
                    raise
                finally:
                    try:
                        conn.execute('DETACH DATABASE archive')
                    except sqlite3.Error:
                        pass
            except BaseException:
                _discard(destination)
                raise
            finally:
                conn.close()

        # Verify the finished artifact is independently readable, then leave a
        # single plain database file (no WAL/SHM sidecars) for the field.
        try:
            check, _ = _open_archive(destination)
            check.close()
        except BaseException:
            _discard(destination)
            raise
        for suffix in ('-wal', '-shm'):
            sidecar = Path(str(destination) + suffix)
            try:
                sidecar.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass
        return None

    @classmethod
    def archived_window(cls, destination, channel, start, count):
        """Read a ``Window`` straight from an archive, without an online store.

        The interval must lie inside one of the archive's declared prefixes.
        A missing archive, an illegal range or a malformed file raises
        ``CaptureError``.
        """
        valid_channel(channel)
        bounds(start, count)
        end = start + count
        conn, prefixes = _open_archive(destination)
        try:
            descriptor = None
            for arc_channel, lower, upper in prefixes:
                if arc_channel == channel:
                    descriptor = (lower, upper)
                    break
            if descriptor is None or start < descriptor[0] or end > descriptor[1]:
                raise CaptureError('requested interval is outside the archive')
            try:
                return Reader(conn).window(channel, start, count)
            except sqlite3.Error as exc:
                raise CaptureError('archive is malformed') from exc
        finally:
            conn.close()

    def retire_prefix(self, destination, *, checkpoint=None):
        """Retire archived prefixes while they still match the online library.

        Every channel prefix recorded in the archive must still begin at the
        current online lower bound, and the current raw bytes and quarantine
        markers must match the archive byte for byte.  If any channel changed
        or the archive is unusable, ``CaptureError`` is raised and no lower
        bound moves.  On success the lower bounds and the removal of the
        retired rows commit together, survive reopening, and
        ``checkpoint('retired')`` pauses once that state is durable but before
        the call returns.  The freed bytes are returned to the filesystem by
        :meth:`reclaim` once the original read sessions have closed.
        """
        key = self._key
        with _maintenance_lock(key):
            archive, prefixes = _open_archive(destination)
            try:
                conn = self._connect_with_state()
                try:
                    attach_uri = Path(destination).absolute().as_uri() + '?mode=ro'
                    conn.execute('ATTACH DATABASE ? AS archive', (attach_uri,))
                    try:
                        conn.execute('BEGIN IMMEDIATE')
                        try:
                            # The write lock means no other retirement can
                            # commit; read the durable bounds from this same
                            # transaction's snapshot.
                            retired = _load_retired(conn, key)
                            for channel, lower, upper in prefixes:
                                current_lower = retired.get(channel, 0)
                                if lower != current_lower:
                                    raise CaptureError(
                                        'archive prefix no longer starts at the '
                                        f'current lower bound for {channel}')
                            self._verify_archive_match(conn, prefixes)
                            for channel, lower, upper in prefixes:
                                conn.execute(
                                    'INSERT INTO retired_prefix VALUES (?, ?) '
                                    'ON CONFLICT(channel) DO UPDATE SET '
                                    'lower_bound=excluded.lower_bound',
                                    (channel, upper))
                                # Remove the retired bytes and markers in the
                                # same atomic commit as the new lower bounds.
                                conn.execute(
                                    'DELETE FROM sample WHERE channel=? '
                                    'AND idx>=? AND idx<?', (channel, lower, upper))
                                conn.execute(
                                    'DELETE FROM quarantine WHERE channel=? '
                                    'AND idx>=? AND idx<?', (channel, lower, upper))
                            conn.commit()
                        except BaseException:
                            safe_rollback(conn)
                            raise
                    finally:
                        try:
                            conn.execute('DETACH DATABASE archive')
                        except sqlite3.Error:
                            pass
                finally:
                    conn.close()
            finally:
                archive.close()

            # The lower bounds and deletions are now durable; refresh the
            # in-process view so every new request is gated even while the
            # checkpoint is paused.
            refresh = self._connect_with_state()
            try:
                _load_retired(refresh, key)
            finally:
                refresh.close()

            if checkpoint is not None:
                # Pause while retirement is persisted but the call has not
                # returned; unrelated writers keep committing to live indices.
                checkpoint('retired')
        return None

    @staticmethod
    def _verify_archive_match(conn, prefixes):
        """Compare archived prefixes with current online bytes and quarantine."""
        for channel, lower, upper in prefixes:
            # COALESCE the joined key so a row present on only one side is not
            # dropped by the range/channel predicates.
            sample_diff = conn.execute('''
                SELECT COALESCE(a.idx, m.idx) FROM archive.sample AS a
                FULL OUTER JOIN main.sample AS m
                  ON m.channel = a.channel AND m.idx = a.idx
                WHERE COALESCE(a.channel, m.channel) = ?
                  AND COALESCE(a.idx, m.idx) >= ?
                  AND COALESCE(a.idx, m.idx) < ?
                  AND (a.idx IS NULL OR m.idx IS NULL OR a.val IS NOT m.val)
                LIMIT 1''', (channel, lower, upper)).fetchone()
            if sample_diff is not None:
                raise CaptureError(
                    f'online samples no longer match the archive for {channel}')
            quarantine_diff = conn.execute('''
                SELECT COALESCE(a.idx, m.idx) FROM archive.quarantine AS a
                FULL OUTER JOIN main.quarantine AS m
                  ON m.channel = a.channel AND m.idx = a.idx
                WHERE COALESCE(a.channel, m.channel) = ?
                  AND COALESCE(a.idx, m.idx) >= ?
                  AND COALESCE(a.idx, m.idx) < ?
                  AND (a.idx IS NULL OR m.idx IS NULL)
                LIMIT 1''', (channel, lower, upper)).fetchone()
            if quarantine_diff is not None:
                raise CaptureError(
                    f'online quarantine state no longer matches the archive for {channel}')

    def reclaim(self, *, checkpoint=None):
        """Return retired data's online disk space to the filesystem.

        Requires every read session opened in this process to be closed.  The
        checkpoint ``'reclaimed'`` fires after the space has been handed back
        and before the call returns; a capture write session may still finish
        while the callback is paused.  Returns ``None`` and may be rerun.
        """
        key = self._key
        with _maintenance_lock(key):
            if _has_open_read_sessions(key):
                raise CaptureError(
                    'cannot reclaim while an original read session is still open')
            conn = self._connect_with_state()
            try:
                # Flush committed deletions into the main file, then rewrite it
                # in place.  VACUUM keeps the same path and inode (so idle
                # connections stay valid) and truncates the freed tail.
                try:
                    conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                    # VACUUM runs outside any transaction (autocommit).
                    conn.execute('VACUUM')
                    conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                except sqlite3.Error as exc:
                    raise CaptureError(
                        'reclaim could not compact the online store') from exc
            finally:
                conn.close()
            # The space is already returned to the filesystem; pause before
            # returning while ordinary capture writes keep committing.
            if checkpoint is not None:
                checkpoint('reclaimed')
        return None


def _discard(path):
    """Best-effort removal of a half-written archive and its sidecars."""
    for target in (path, Path(str(path) + '-wal'), Path(str(path) + '-shm')):
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass
