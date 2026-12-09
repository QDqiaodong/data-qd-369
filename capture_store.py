"""Transactional sample capture, sparse reads, quarantine and review release.

Raw ``window()``/``holes()`` reads always report the stored samples and the
real gaps; quarantine is a separate trust state.  The forensic layer is
``Capture.review()``: a review view freezes its entry ``Window`` (including
bytes that were already quarantined) and gates ``release()`` against every
quarantine event that touches the requested sub-interval.
"""
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
import threading
import sqlite3

LIMIT = 65536
LAST_INDEX = (1 << 63) - 2
MAX_REVIEW_VIEWS = 2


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
    """Create the quarantine tables.  Safe to run against an old database."""
    conn.execute('''CREATE TABLE IF NOT EXISTS quarantine (
        channel TEXT NOT NULL, idx INTEGER NOT NULL,
        PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
    conn.execute('''CREATE TABLE IF NOT EXISTS quarantine_event (
        seq INTEGER PRIMARY KEY,
        channel TEXT NOT NULL, start INTEGER NOT NULL, count INTEGER NOT NULL)''')
    conn.execute('''CREATE INDEX IF NOT EXISTS quarantine_event_channel_seq
        ON quarantine_event(channel, seq)''')


def safe_rollback(conn):
    try:
        conn.rollback()
    except sqlite3.Error:
        pass


# Process-wide review-hold accounting, keyed by absolute database path.
_REVIEW_LOCK = threading.Lock()
_ACTIVE_REVIEWS: dict[str, int] = {}


class Reader:
    def __init__(self, conn):
        self.conn = conn

    def window(self, channel, start, count):
        valid_channel(channel)
        bounds(start, count)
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
    def __init__(self, conn):
        self.conn = conn

    def record(self, channel, start, data):
        valid_channel(channel)
        if type(data) is not bytes:
            raise CaptureError('samples must be bytes')
        bounds(start, len(data))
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
                watermark = conn.execute(
                    'SELECT COALESCE(MAX(seq), 0) FROM quarantine_event WHERE channel=?',
                    (self._channel,)).fetchone()[0]
                qrows = conn.execute('''
                    SELECT idx FROM quarantine
                    WHERE channel=? AND idx>=? AND idx<? ORDER BY idx
                    ''', (self._channel, self._start, self._end)).fetchall()
                # Same read transaction: window, quarantine set and event
                # watermark all describe the entry-time committed snapshot.
                window = Reader(conn).window(self._channel, self._start, self._count)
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

    def connect(self, create=False):
        mode = 'rwc' if create else 'rw'
        conn = sqlite3.connect(self.path.as_uri() + '?mode=' + mode, uri=True, timeout=5, isolation_level=None)
        try:
            conn.execute('PRAGMA synchronous=FULL')
        except sqlite3.Error:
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
        return store

    @contextmanager
    def session(self, *, write=False):
        with closing(self.connect()) as conn, conn:
            conn.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            if write:
                yield Editor(conn)
            else:
                conn.execute('SELECT 1 FROM sample LIMIT 1').fetchone()
                yield Reader(conn)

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
        conn = self.connect()
        try:
            ensure_schema(conn)
            conn.execute('BEGIN IMMEDIATE')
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
        conn = self.connect()
        try:
            ensure_schema(conn)
            conn.execute('BEGIN IMMEDIATE')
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
