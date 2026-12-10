"""Transactional sample capture, sparse reads, quarantine and review release.

Raw ``window()``/``holes()`` reads always report the stored samples and the
real gaps; quarantine is a separate trust state.  The forensic layer is
``Capture.review()``: a review view freezes its entry ``Window`` (including
bytes that were already quarantined) and gates ``release()`` against every
quarantine event that touches the requested sub-interval.

``Capture.compact_samples`` folds a legal window's row-per-sample bytes into
packed extents (byte array plus presence bitmap) on the original path; reads,
writes, correction, matching, archiving and retirement merge the packed and
legacy stores transparently, and a checkpoint pause lets concurrent capture
writes land without being lost.  A window can additionally be protected
(``protect=True``): its 512-position tiles keep a local, transactionally
confirmed evidence copy, an equal-length corruption of a tile's bytes or
presence bitmap is refused everywhere with ``PackedDamage`` while healthy
tiles keep serving, and ``Capture.repair_samples`` restores the last
confirmed bytes and real gaps from that evidence.

Prefixes can be archived to standalone files and retired from online storage.
``Capture.archive_prefix`` fixes a single read-point snapshot (raw samples,
holes and quarantine bytes) into an independent SQLite archive; field copies
can only be retired while their bytes still match the archive
(``Capture.retire_prefix``).  Retired prefixes reject every new request that
touches them with ``RetiredSample``; read sessions opened earlier keep their
original viewpoint.  ``Capture.reclaim`` returns the retired space to the
filesystem once those read sessions are closed.
"""
from array import array
from bisect import bisect_left, bisect_right
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
import os
import sqlite3
import threading

LIMIT = 65536
LAST_INDEX = (1 << 63) - 2
MAX_TICK = (1 << 63) - 1
MAX_REVIEW_VIEWS = 2
MAX_CLOCK_SEGMENTS = 64
MATCH_LIMIT = 4096
MAX_RETAIN_WINDOWS = 32
# ``record_limited`` accepts a WAL byte budget from 128 KiB through 16 MiB.
WAL_LIMIT_MIN = 128 * 1024
WAL_LIMIT_MAX = 16 * 1024 * 1024
WAL_FRAME_OVERHEAD = 24
ARCHIVE_MAGIC = 'sample-capture-archive/v1'
MAX_ARCHIVE_CHANNELS = 8
# Protection granularity: a protected window is judged one 512-position tile
# at a time and both its start and length must be tile aligned.
PROTECT_TILE = 512


class CaptureError(ValueError):
    pass


class SampleConflict(CaptureError):
    def __init__(self, index):
        self.index = index
        super().__init__(f'sample {index} already has a different value')


class PackedDamage(CaptureError):
    """A protected packed tile's bytes or presence bitmap were corrupted.

    ``start`` is the beginning of the first damaged tile a request touches.
    """

    def __init__(self, start):
        self.start = start
        super().__init__(f'packed samples damaged at tile starting {start}')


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


class WalSpaceError(CaptureError):
    """A limited backfill cannot fit inside its WAL byte budget.

    The whole packet is rolled back; previously confirmed samples are intact.
    """

    def __init__(self, message='not enough WAL space for this packet'):
        super().__init__(message)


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
    """Create the quarantine, retirement and clock tables.  Safe for old databases."""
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
    # Clock calibration.  ``clock_segment`` preserves the registered segments
    # while ``clock_mapping`` is the expanded index->tick view that readers and
    # the sample join use directly.  A whole-channel replacement rewrites both
    # tables in one transaction, so they never describe different calibrations.
    conn.execute('''CREATE TABLE IF NOT EXISTS clock_segment (
        channel TEXT NOT NULL, seg INTEGER NOT NULL,
        start INTEGER NOT NULL, count INTEGER NOT NULL,
        tick INTEGER NOT NULL, period INTEGER NOT NULL,
        PRIMARY KEY(channel, seg)) WITHOUT ROWID''')
    conn.execute('''CREATE TABLE IF NOT EXISTS clock_mapping (
        channel TEXT NOT NULL, idx INTEGER NOT NULL, tick INTEGER NOT NULL,
        PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
    # Compact sample storage introduced by ``Capture.compact_samples``.  Each
    # row is one packed extent: ``data`` holds one byte per index in
    # [start, start+count) (zero is a real byte) and ``present`` is a
    # LSB-first bitmap marking the indices that actually carry a sample, so
    # real gaps stay distinguishable from stored zero bytes.  Extents are
    # disjoint per channel; the legacy row-per-sample ``sample`` table keeps
    # serving every index outside a compacted extent.  The table is created
    # lazily so databases written by the original version open unchanged.
    conn.execute('''CREATE TABLE IF NOT EXISTS sample_packed (
        channel TEXT NOT NULL,
        start INTEGER NOT NULL,
        count INTEGER NOT NULL,
        data BLOB NOT NULL,
        present BLOB NOT NULL,
        PRIMARY KEY(channel, start)) WITHOUT ROWID''')
    # Local recovery evidence for protected packed windows.  Every row holds
    # the last *confirmed* bytes and presence bitmap of one 512-position tile,
    # so an equal-length corruption of ``sample_packed`` can be detected by
    # comparison and restored byte for byte.  Evidence is written inside the
    # same transaction as every confirmed change of a protected tile, so it
    # never describes an uncommitted state.  The table is created lazily so
    # databases written by an earlier version open unchanged.
    conn.execute('''CREATE TABLE IF NOT EXISTS sample_evidence (
        channel TEXT NOT NULL,
        tile INTEGER NOT NULL,
        data BLOB NOT NULL,
        present BLOB NOT NULL,
        PRIMARY KEY(channel, tile)) WITHOUT ROWID''')
    # At most one protected window per channel.  Both ``start`` and
    # ``end - start`` are multiples of 512.  Retirement trims a surviving tail
    # in place; the surviving online tiles keep their protection.
    conn.execute('''CREATE TABLE IF NOT EXISTS packed_protection (
        channel TEXT NOT NULL PRIMARY KEY,
        start INTEGER NOT NULL,
        end INTEGER NOT NULL) WITHOUT ROWID''')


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
# Retained read sessions (``session(retain=windows)``), per database.  At most
# one may be open per path; retained data is written by the first reader and
# remembered by a token so every later reader on the same object sees it.
_RETAINED_SESSIONS: dict[str, list] = {}
# Maintenance serialization: at most one archive/retire/reclaim per database.
_MAINTENANCE_LOCKS: dict[str, threading.Lock] = {}


class _RetainedContext:
    """Tracks one retained read session: windows, handoff and workspace."""

    __slots__ = ('handed', 'workspace', 'reader')

    def __init__(self):
        self.handed = False
        self.workspace = None
        self.reader = None


def _register_retained(key):
    """Claim the single retained-session slot for ``key``.

    Returns a fresh registrant token.  At most one retained session may exist
    per database path in this process.
    """
    token = object()
    with _STATE_LOCK:
        current = _RETAINED_SESSIONS.get(key)
        if current:
            raise CaptureError(
                'a retained read session is already open for this store')
        _RETAINED_SESSIONS[key] = [_RetainedContext(), id(token)]
    return token


def _unregister_retained(key, token):
    with _STATE_LOCK:
        entry = _RETAINED_SESSIONS.get(key)
        if entry is not None and entry[1] == id(token):
            _RETAINED_SESSIONS.pop(key, None)


def _retained_context(key):
    """Return the live retained registrant for ``key`` or ``None``."""
    with _STATE_LOCK:
        entry = _RETAINED_SESSIONS.get(key)
        if not entry:
            return None
        return entry[0]


def _validate_retain_windows(windows):
    """Validate ``session(retain=...)`` declarations; return cleaned windows.

    Accepts 1..32 ``(channel, start, count)`` triples.  Channel, start and
    count validation is exactly ``window``'s (``valid_channel`` + ``bounds``),
    so each declared window is independently a legal window read.  Windows of
    the same channel must not overlap.
    """
    if type(windows) not in (list, tuple) or not 1 <= len(windows) <= MAX_RETAIN_WINDOWS:
        raise CaptureError(
            f'retain must declare 1 to {MAX_RETAIN_WINDOWS} windows')
    cleaned = []
    for item in windows:
        if type(item) is not tuple or len(item) != 3:
            raise CaptureError('retain windows must be (channel, start, count) triples')
        channel, start, count = item
        valid_channel(channel)
        bounds(start, count)
        cleaned.append((channel, start, start + count))
    per_channel = {}
    for channel, start, end in cleaned:
        per_channel.setdefault(channel, []).append((start, end))
    for ranges in per_channel.values():
        ranges.sort()
        previous_end = None
        for start, end in ranges:
            if previous_end is not None and start < previous_end:
                raise CaptureError(f'retain windows of {channel} overlap')
            previous_end = end
    return tuple((channel, start, end - start)
                 for channel, start, end in cleaned)


# ---------------------------------------------------------------------------
# WAL byte budget helpers for ``record_limited``
# ---------------------------------------------------------------------------

# Conservative per-frame capacity for a b-tree leaf page holding cells; the
# real page has a 64-byte header and 8-byte table-leaf header.  Reserving a
# little less capacity makes the estimate an upper bound on frames.
_LEAF_CAPACITY = 4000
# A fixed allowance for schema, index and page-overflow frames that can
# accompany a packet (table/index root pages, freelist and pointer pages).
_WAL_SLACK_FRAMES = 10


def _page_size(conn):
    try:
        return int(conn.execute('PRAGMA page_size').fetchone()[0])
    except sqlite3.Error:
        return 4096


def _wal_length(path):
    """Current logical length of the library's WAL file (0 if absent)."""
    try:
        return os.stat(str(path) + '-wal').st_size
    except FileNotFoundError:
        return 0
    except OSError:
        return 0


def _checkpoint_wal(conn):
    """Best-effort checkpoint that truncates the WAL when nothing pins it.

    Truncation only succeeds once every read transaction that could see
    earlier frames has ended.  A truncated WAL and a merely checkpointed one
    both describe the same committed state, so the outcome is harmless either
    way; ``record_limited`` measures the resulting file length afterwards.
    """
    try:
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    except sqlite3.Error:
        pass


def _varint_len(value):
    length = 1
    while value >= 0x80:
        value >>= 7
        length += 1
    return length


def _integer_serial_type(value):
    """SQLite ``(serial type, payload bytes)`` for a stored integer."""
    if value == 0:
        return 8, 0
    if value == 1:
        return 9, 0
    if -128 <= value <= 127:
        return 1, 1
    if -32768 <= value <= 32767:
        return 2, 2
    if -8388608 <= value <= 8388607:
        return 3, 3
    if -2147483648 <= value <= 2147483647:
        return 4, 4
    if -140737488355328 <= value <= 140737488355327:
        return 5, 6
    return 6, 8


def _row_cell_bytes(channel, idx, value):
    """Upper-approximate encoded size of one ``sample`` row's table cell.

    The record header is one serial type per column plus its length prefix.  A
    WITHOUT ROWID table stores records in index-leaf pages, so the cell is a
    4-byte page pointer, the payload length and the serialized record; the
    cell pointer in the page is charged separately by the caller's leaf
    capacity factor.
    """
    header = 1 + (_varint_len(len(channel)) + _varint_len(idx)
                  + _varint_len(value)) + 1
    payload = (header + len(channel)
               + _integer_serial_type(idx)[1]
               + _integer_serial_type(value)[1])
    return payload + 4


def _packet_frame_bound(conn, channel, start, data, existing):
    """Upper bound on the WAL frames one limited packet can append.

    Frames are the unit of WAL growth.  A page rewritten several times by the
    same transaction still has a single final image, so the bound is a
    function of the pages the final committed state changes, not of the write
    order.  The ``sample`` table (WITHOUT ROWID, index-b-tree) gains a cell per
    newly filled unpacked index, packed into index-leaf pages; each touched
    leaf plus its interior path costs one frame.  A packed extent that receives
    a new byte rewrites its ``data``/``present`` blobs, whose pages are all
    fresh final images, so counting them whole is exact.  The reserve also
    covers every fixed bookkeeping frame (root/freelist/pointer pages).
    """
    page = _page_size(conn)
    new_rows = 0
    cell_total = 0
    covered = set()
    packed_pages = 0
    for pstart, count, blob, bits in _packed_extents(
            conn, channel, start, start + len(data)):
        lo = max(start, pstart)
        hi = min(start + len(data), pstart + count)
        covered.update(range(lo, hi))
        if hi > lo:
            packed_pages += ((len(blob) + page - 1) // page
                             + (len(bits) + page - 1) // page + 1)
    for offset, value in enumerate(data):
        idx = start + offset
        if idx in existing or idx in covered:
            continue
        new_rows += 1
        cell_total += _row_cell_bytes(channel, idx, value)
    frames = packed_pages + _WAL_SLACK_FRAMES
    if new_rows:
        leaves = (cell_total + _LEAF_CAPACITY - 1) // _LEAF_CAPACITY
        # A packet of at most 65,536 rows touches at most two b-tree levels
        # above its leaf pages.
        frames += leaves + 2
    return frames


def _packed_covered_indices(conn, channel, start, end):
    """Absolute indices in ``[start, end)`` whose storage is a packed extent."""
    covered = set()
    for pstart, count, _blob, _bits in _packed_extents(conn, channel, start, end):
        lo = max(start, pstart)
        hi = min(end, pstart + count)
        covered.update(range(lo, hi))
    return covered


def _count_new_limited(conn, channel, start, data, existing):
    """Newly filled bytes of a just-committed limited packet.

    Mirrors ``record``'s return value: a real gap filled inside a packed
    extent counts one byte, and an unpacked index that was previously missing
    counts one byte; an idempotent resend adds nothing.
    """
    filled = 0
    covered = set()
    for pstart, count, _blob, bits in _packed_extents(
            conn, channel, start, start + len(data)):
        lo = max(start, pstart)
        hi = min(start + len(data), pstart + count)
        covered.update(range(lo, hi))
        for idx in range(lo, hi):
            offset = idx - pstart
            # ``existing`` is the entry-time merged view; a packed position
            # absent there is a real gap this packet filled.
            if not (bits[offset >> 3] & (1 << (offset & 7))) and \
                    idx not in existing:
                filled += 1
    for offset in range(len(data)):
        idx = start + offset
        if idx in covered or idx in existing:
            continue
        filled += 1
    return filled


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


def _check_retired_windows(windows, lower_bounds):
    """Apply the retirement gate to every declared retained window."""
    for channel, start, count in windows:
        _check_not_retired(lower_bounds, channel, start, count)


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


def _plain_int(value):
    """True for real integers only (``bool`` is rejected like other bad types)."""
    return type(value) is int


def _validate_clock_segments(segments):
    """Validate a clock calibration payload; return the cleaned tuple list.

    Segments must be 1..64 four-tuples of plain integers, sorted by index,
    non-overlapping, with non-negative starting ticks and positive periods; the
    ticks of every calibrated position in index order must be strictly
    increasing and the final tick must stay below ``2**63``.
    """
    if type(segments) not in (list, tuple) or not 1 <= len(segments) <= MAX_CLOCK_SEGMENTS:
        raise CaptureError(
            f'clock calibration needs 1 to {MAX_CLOCK_SEGMENTS} segments')
    cleaned = []
    prev_end = -1
    prev_tick = None
    for segment in segments:
        if type(segment) is not tuple or len(segment) != 4:
            raise CaptureError('each clock segment must be a 4-tuple')
        start, count, tick, period = segment
        if not all(_plain_int(v) for v in segment):
            raise CaptureError('clock segment fields must be integers')
        if start < 0 or start > LAST_INDEX:
            raise CaptureError('clock segment starts outside the index space')
        if count < 1:
            raise CaptureError('clock segment count must be a positive integer')
        end = start + count
        if end > LAST_INDEX + 1:
            raise CaptureError('clock segment runs past the index space')
        if start <= prev_end:
            raise CaptureError('clock segments must be sorted and non-overlapping')
        if tick < 0 or tick > MAX_TICK:
            raise CaptureError('clock ticks must be between 0 and 2**63-1')
        if period <= 0:
            raise CaptureError('clock period must be a positive integer')
        last_tick = tick + (count - 1) * period
        if last_tick > MAX_TICK:
            raise CaptureError('last clock tick must not exceed 2**63-1')
        if prev_tick is not None and tick <= prev_tick:
            raise CaptureError(
                'calibrated ticks must be strictly increasing across segments')
        cleaned.append((start, count, tick, period))
        prev_end = end - 1
        prev_tick = last_tick
    return tuple(cleaned)


def _match_bounds(start, count):
    """Validate a ``match`` window (same index rules, cap of 4,096)."""
    if not _plain_int(start) or not _plain_int(count) or start < 0 \
            or not 1 <= count <= MATCH_LIMIT or start + count > LAST_INDEX + 1:
        raise CaptureError('invalid match window')


# ---------------------------------------------------------------------------
# Packed (compacted) sample extents
# ---------------------------------------------------------------------------

def _packed_extents(conn, channel, start, end):
    """Return packed extents of ``channel`` overlapping ``[start, end)``.

    Each extent is ``(start, count, data_bytes, present_bitmap)``.  A database
    that predates compaction (or a standalone archive) has no
    ``sample_packed`` table; that is reported as "no compacted data" rather
    than as an error so old libraries and archive readers keep working.
    """
    try:
        return conn.execute('''
            SELECT start, count, data, present FROM sample_packed
            WHERE channel=? AND start < ? AND start + count > ?
            ORDER BY start''', (channel, end, start)).fetchall()
    except sqlite3.Error as exc:
        if 'no such table: sample_packed' in str(exc).lower():
            return []
        raise


def _bitmap_build(offsets, length):
    """Build an LSB-first presence bitmap for the given relative offsets."""
    bits = bytearray((length + 7) // 8)
    for offset in offsets:
        bits[offset >> 3] |= 1 << (offset & 7)
    return bytes(bits)


def _bitmap_slice(bits, lo, hi):
    """Slice an LSB-first bitmap to source offsets ``[lo, hi)``."""
    length = hi - lo
    out = bytearray((length + 7) // 8)
    for offset in range(lo, hi):
        if bits[offset >> 3] & (1 << (offset & 7)):
            rel = offset - lo
            out[rel >> 3] |= 1 << (rel & 7)
    return bytes(out)


def _packed_rows(extent, start, end):
    """Yield ``(index, value)`` for present samples of one extent in range."""
    pstart, count, data, present = extent
    pend = pstart + count
    lo = max(start, pstart)
    hi = min(end, pend)
    for idx in range(lo, hi):
        offset = idx - pstart
        if present[offset >> 3] & (1 << (offset & 7)):
            yield idx, data[offset]


def _packed_present_count(extent, start, end):
    """Count present positions of one extent inside ``[start, end)``."""
    pstart, count, _data, present = extent
    lo = max(start, pstart)
    hi = min(end, pstart + count)
    total = 0
    for idx in range(lo, hi):
        offset = idx - pstart
        if present[offset >> 3] & (1 << (offset & 7)):
            total += 1
    return total


def _merged_sample_rows(conn, channel, start, end):
    """All present logical samples in ``[start, end)`` as ordered pairs.

    Combines the legacy row-per-sample ``sample`` table with packed extents.
    Committed states never store the same index in both places: compaction
    migrates its window atomically and ``record`` routes covered indices to
    the packed table.  The caller's transaction snapshot pins the answer.
    """
    rows = list(conn.execute('''
        SELECT idx, val FROM sample
        WHERE channel=? AND idx>=? AND idx<? ORDER BY idx''',
        (channel, start, end)))
    for extent in _packed_extents(conn, channel, start, end):
        rows.extend(_packed_rows(extent, start, end))
    if len(rows) > 1:
        rows.sort(key=lambda item: item[0])
    return rows


# ---------------------------------------------------------------------------
# Protected packed windows: local evidence, damage detection and repair
# ---------------------------------------------------------------------------

def _table_exists(conn, name):
    return conn.execute(
        'SELECT 1 FROM sqlite_master WHERE type=? AND name=?',
        ('table', name)).fetchone() is not None


def _protection_rows(conn, channel):
    """Return ``(start, end)`` of the channel's protected window or ``None``.

    An old database without the protection tables simply has no protection.
    """
    try:
        row = conn.execute(
            'SELECT start, end FROM packed_protection WHERE channel=?',
            (channel,)).fetchone()
    except sqlite3.Error as exc:
        if 'no such table' in str(exc).lower():
            return None
        raise
    return row


def _protected_tiles(conn, channel, start, end):
    """Yield 512-aligned protected tile starts overlapping ``[start, end)``.

    Only tiles still online are produced; a retired prefix is trimmed before
    this helper is consulted by the gating layer.
    """
    window = _protection_rows(conn, channel)
    if window is None:
        return
    pstart, pend = window
    lo = max(start, pstart)
    hi = min(end, pend)
    if lo >= hi:
        return
    first = (lo // PROTECT_TILE) * PROTECT_TILE
    tile = first
    while tile < hi:
        if tile + PROTECT_TILE > pstart:
            yield tile
        tile += PROTECT_TILE


def _packed_tile_payload(conn, channel, tile):
    """Reassemble the current packed bytes/presence of one protected tile.

    A protected tile is always stored inside packed extents; the bytes of its
    512 positions are gathered across the (normally one, tile-aligned) extent
    rows that cover it.  Returns ``None`` when storage for the tile is missing
    entirely, which is itself structural damage for a protected window.
    """
    end = tile + PROTECT_TILE
    extents = _packed_extents(conn, channel, tile, end)
    if not extents:
        return None
    data = bytearray(PROTECT_TILE)
    present = bytearray(PROTECT_TILE // 8)
    covered = 0
    for pstart, count, blob, bits in extents:
        lo = max(tile, pstart)
        hi = min(end, pstart + count)
        for idx in range(lo, hi):
            offset = idx - pstart
            rel = idx - tile
            data[rel] = blob[offset]
            if bits[offset >> 3] & (1 << (offset & 7)):
                present[rel >> 3] |= 1 << (rel & 7)
        covered += hi - lo
    if covered != PROTECT_TILE:
        return None
    return bytes(data), bytes(present)


def _evidence_payload(conn, channel, tile):
    try:
        row = conn.execute('''
            SELECT data, present FROM sample_evidence
            WHERE channel=? AND tile=?''', (channel, tile)).fetchone()
    except sqlite3.Error as exc:
        if 'no such table' in str(exc).lower():
            return None
        raise
    return row


def _first_damaged_tile(conn, channel, start, end):
    """Return the start of the first damaged protected tile in range, or None.

    A tile is damaged when its current packed bytes or presence bitmap no
    longer equal the locally confirmed evidence (including missing storage or
    missing evidence).  Missing evidence for a protected tile means the
    original content can no longer be confirmed, which is reported as damage
    rather than silently trusted.
    """
    if not _table_exists(conn, 'sample_evidence'):
        return None
    for tile in _protected_tiles(conn, channel, start, end):
        evidence = _evidence_payload(conn, channel, tile)
        current = _packed_tile_payload(conn, channel, tile)
        if evidence is None or current is None or evidence != current:
            return tile
    return None


def _assert_packed_healthy(conn, channel, start, end):
    """Raise ``PackedDamage`` at the first damaged tile a request touches."""
    damaged = _first_damaged_tile(conn, channel, start, end)
    if damaged is not None:
        raise PackedDamage(damaged)


def _sync_evidence(conn, channel, tile_start, tile_end, data, present):
    """Write confirmed evidence for one tile, but only when it is protected."""
    window = _protection_rows(conn, channel)
    if window is None:
        return
    pstart, pend = window
    if tile_start >= pstart and tile_end <= pend:
        conn.execute('''
            INSERT INTO sample_evidence(channel, tile, data, present)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(channel, tile) DO UPDATE SET
                data=excluded.data, present=excluded.present''',
                     (channel, tile_start, bytes(data), bytes(present)))


def _upsert_packed_tile(conn, channel, tile, data, present):
    """Store one protected tile as its own tile-aligned packed extent."""
    conn.execute('''
        INSERT INTO sample_packed(channel, start, count, data, present)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(channel, start) DO UPDATE SET
            count=excluded.count, data=excluded.data, present=excluded.present''',
                 (channel, tile, PROTECT_TILE, bytes(data), bytes(present)))
    _sync_evidence(conn, channel, tile, tile + PROTECT_TILE, data, present)


def _apply_record_packed(conn, channel, start, data):
    """Route a ``record`` payload onto packed extents covering its interval.

    Returns ``(new_filled, covered_indices)``; ``covered_indices`` are the
    absolute indices whose storage is the packed table (so the caller inserts
    only the uncovered missing rows into the legacy table).  Conflict checking
    against the merged logical view has already happened, but a differing
    packed byte is defended here as well.
    """
    end = start + len(data)
    new_filled = 0
    covered = set()
    for pstart, count, blob, bits in _packed_extents(conn, channel, start, end):
        pend = pstart + count
        lo = max(start, pstart)
        hi = min(end, pend)
        covered.update(range(lo, hi))
        buf = bytearray(blob)
        bitmap = bytearray(bits)
        changed = False
        for idx in range(lo, hi):
            offset = idx - pstart
            value = data[idx - start]
            mask = 1 << (offset & 7)
            if bitmap[offset >> 3] & mask:
                if buf[offset] != value:
                    raise SampleConflict(idx)
            else:
                # A real gap inside a packed extent: store the byte and mark
                # the position present without touching neighbouring bytes.
                buf[offset] = value
                bitmap[offset >> 3] |= mask
                changed = True
                new_filled += 1
        if changed:
            conn.execute('''
                UPDATE sample_packed SET data=?, present=?
                WHERE channel=? AND start=?''',
                (bytes(buf), bytes(bitmap), channel, pstart))
            # Protected tile rows are stored one 512-position extent each; a
            # confirmed fill inside one must update the local evidence in the
            # same transaction so a later corruption can still be restored to
            # the content including this fill.
            if count == PROTECT_TILE and pstart % PROTECT_TILE == 0:
                _sync_evidence(conn, channel, pstart, pstart + count,
                               buf, bitmap)
    return new_filled, covered


def _apply_correct_packed(conn, channel, start, data):
    """Replace raw bytes at packed positions covered by a correction."""
    end = start + len(data)
    covered = set()
    for pstart, count, blob, _bits in _packed_extents(conn, channel, start, end):
        pend = pstart + count
        lo = max(start, pstart)
        hi = min(end, pend)
        covered.update(range(lo, hi))
        buf = bytearray(blob)
        for idx in range(lo, hi):
            buf[idx - pstart] = data[idx - start]
        # The presence bitmap is unchanged by a correction (every corrected
        # index was present and quarantined).
        conn.execute('''
            UPDATE sample_packed SET data=?
            WHERE channel=? AND start=?''',
            (bytes(buf), channel, pstart))
        if count == PROTECT_TILE and pstart % PROTECT_TILE == 0:
            bits_row = conn.execute(
                'SELECT present FROM sample_packed WHERE channel=? AND start=?',
                (channel, pstart)).fetchone()
            _sync_evidence(conn, channel, pstart, pend, buf,
                           bits_row[0] if bits_row else b'')
    return covered


def _remove_packed_range(conn, channel, lo_idx, hi_idx):
    """Delete logical indices ``[lo_idx, hi_idx)`` from packed storage.

    Overlapping extents are removed wholesale or split into the surviving
    left/right pieces, preserving every byte and presence bit outside the
    removed range.  Runs inside the caller's write transaction.
    """
    for pstart, count, blob, bits in _packed_extents(conn, channel, lo_idx, hi_idx):
        pend = pstart + count
        rlo = max(pstart, lo_idx)
        rhi = min(pend, hi_idx)
        conn.execute(
            'DELETE FROM sample_packed WHERE channel=? AND start=?',
            (channel, pstart))
        if pstart < rlo:
            new_count = rlo - pstart
            conn.execute('''
                INSERT INTO sample_packed
                    (channel, start, count, data, present)
                VALUES (?, ?, ?, ?, ?)''',
                (channel, pstart, new_count, blob[:new_count],
                 _bitmap_slice(bits, 0, new_count)))
        if rhi < pend:
            source_offset = rhi - pstart
            new_count = pend - rhi
            conn.execute('''
                INSERT INTO sample_packed
                    (channel, start, count, data, present)
                VALUES (?, ?, ?, ?, ?)''',
                (channel, rhi, new_count, blob[source_offset:source_offset + new_count],
                 _bitmap_slice(bits, source_offset, count)))
        # A protected tile is indivisible as an online unit: retiring any part
        # of it retires the whole tile, so its evidence is dropped and the
        # protected window is trimmed to its surviving online portion.
        if _table_exists(conn, 'sample_evidence'):
            tlo = (lo_idx // PROTECT_TILE) * PROTECT_TILE
            tile = tlo
            while tile < hi_idx:
                conn.execute(
                    'DELETE FROM sample_evidence WHERE channel=? AND tile=?',
                    (channel, tile))
                tile += PROTECT_TILE
            window = _protection_rows(conn, channel)
            if window is not None:
                pstart, pend = window
                # Retirement removes a prefix: the new online lower bound is
                # the first tile that is not fully retired.
                new_start = max(
                    pstart,
                    ((hi_idx + PROTECT_TILE - 1) // PROTECT_TILE) * PROTECT_TILE)
                if new_start >= pend:
                    conn.execute(
                        'DELETE FROM packed_protection WHERE channel=?',
                        (channel,))
                else:
                    conn.execute('''
                        UPDATE packed_protection SET start=?
                        WHERE channel=?''', (new_start, channel))


# A matching is an ordered chain over the feasible edges of a bipartite graph
# whose sides are sorted by index (and therefore by strictly increasing tick).
# Edge counts above this switch to the linear-space divide-and-conquer path so
# the packed sparse structures never approach the 3 MiB heap budget.
_SPARSE_EDGE_LIMIT = 150000


def _count_feasible_edges(left_ticks, right_ticks, tolerance):
    total = 0
    for tick in left_ticks:
        total += (bisect_right(right_ticks, tick + tolerance)
                  - bisect_left(right_ticks, tick - tolerance))
    return total


def _chain_sparse(left, right, tolerance):
    """Maximum-weight chain with packed segment trees and edge nodes.

    Two parallel segment trees over right positions hold, for every range, the
    best chain (its pair count and total distance) and the edge node achieving
    it.  A prefix query over leaves ``[0, j)`` therefore returns the optimum and
    its predecessor edge node.  All predecessor queries for one left candidate
    are resolved before that candidate's edges are applied, so a position can
    join at most one pair.  Persistent edge nodes keep predecessor pointers for
    reconstruction.  Counts and node ids live in packed :mod:`array` storage;
    only the tree's distance cells hold Python ints, because a total distance
    can legitimately exceed 64 bits when ticks approach the 2**63 limit.
    """
    n = len(left)
    m = len(right)
    left_ticks = [item[1] for item in left]
    right_ticks = [item[1] for item in right]

    size = 1
    while size < m:
        size <<= 1
    # Count zero marks an unreachable cell; every real chain has count >= 1.
    tree_count = array('i', [0]) * (2 * size)
    tree_cost = [0] * (2 * size)
    tree_node = array('i', [-1]) * (2 * size)
    edge_right = array('I')
    edge_left = array('I')
    edge_prev = array('i')

    def prefix_best(hi):
        """Best (count, cost, node id) over leaves [0, hi); unreachable -> 0s."""
        lo, end = size, size + hi
        best_count, best_cost, best_node = 0, 0, -1
        while lo < end:
            if lo & 1:
                count = tree_count[lo]
                if count and (best_count == 0 or count > best_count or
                              (count == best_count and tree_cost[lo] < best_cost)):
                    best_count = count
                    best_cost = tree_cost[lo]
                    best_node = tree_node[lo]
                lo += 1
            if end & 1:
                end -= 1
                count = tree_count[end]
                if count and (best_count == 0 or count > best_count or
                              (count == best_count and tree_cost[end] < best_cost)):
                    best_count = count
                    best_cost = tree_cost[end]
                    best_node = tree_node[end]
            lo >>= 1
            end >>= 1
        return best_count, best_cost, best_node

    def better(pos, left_pos, right_pos):
        lc, rc = tree_count[left_pos], tree_count[right_pos]
        if rc == 0 or (lc != 0 and (lc > rc or (
                lc == rc and tree_cost[left_pos] <= tree_cost[right_pos]))):
            tree_count[pos] = lc
            tree_cost[pos] = tree_cost[left_pos]
            tree_node[pos] = tree_node[left_pos]
        else:
            tree_count[pos] = rc
            tree_cost[pos] = tree_cost[right_pos]
            tree_node[pos] = tree_node[right_pos]

    for i in range(n):
        lower = bisect_left(right_ticks, left_ticks[i] - tolerance)
        upper = bisect_right(right_ticks, left_ticks[i] + tolerance)
        planned = []
        for j in range(lower, upper):
            base_count, base_cost, pred = prefix_best(j)
            take_count = base_count + 1
            take_cost = base_cost + abs(left_ticks[i] - right_ticks[j])
            planned.append((j, take_count, take_cost, pred))
        for j, take_count, take_cost, pred in planned:
            leaf = size + j
            current = tree_count[leaf]
            if current and (current > take_count or
                            (current == take_count and tree_cost[leaf] <= take_cost)):
                continue
            node_id = len(edge_right)
            edge_right.append(j)
            edge_left.append(i)
            edge_prev.append(pred)
            tree_count[leaf] = take_count
            tree_cost[leaf] = take_cost
            tree_node[leaf] = node_id
            pos = leaf >> 1
            while pos:
                better(pos, pos << 1, pos << 1 | 1)
                pos >>= 1

    if tree_count[1] == 0:
        return ()
    _count, _cost, node = prefix_best(m)
    chain = []
    while node != -1:
        chain.append(node)
        node = edge_prev[node]
    chain.reverse()
    return tuple(
        (left[edge_left[q]][0], right[edge_right[q]][0],
         left[edge_left[q]][1], right[edge_right[q]][1],
         left[edge_left[q]][2], right[edge_right[q]][2])
        for q in chain)


def _chain_forward(left_ticks, right_ticks, tolerance, i1, i2, j1, j2, big):
    width = j2 - j1
    prev = [0] * (width + 1)
    for i in range(i1, i2):
        cur = [0] * (width + 1)
        lo = max(bisect_left(right_ticks, left_ticks[i] - tolerance) - j1, 0)
        hi = min(bisect_right(right_ticks, left_ticks[i] + tolerance) - j1, width)
        for jj in range(width):
            best = prev[jj + 1] if prev[jj + 1] >= cur[jj] else cur[jj]
            if lo <= jj < hi:
                take = prev[jj] + big - abs(
                    left_ticks[i] - right_ticks[j1 + jj])
                if take > best:
                    best = take
            cur[jj + 1] = best
        prev = cur
    return prev


def _chain_backward(left_ticks, right_ticks, tolerance, i1, i2, j1, j2, big):
    width = j2 - j1
    nxt = [0] * (width + 1)
    for i in range(i2 - 1, i1 - 1, -1):
        cur = [0] * (width + 1)
        lo = max(bisect_left(right_ticks, left_ticks[i] - tolerance) - j1, 0)
        hi = min(bisect_right(right_ticks, left_ticks[i] + tolerance) - j1, width)
        for jj in range(width - 1, -1, -1):
            best = nxt[jj] if nxt[jj] >= cur[jj + 1] else cur[jj + 1]
            if lo <= jj < hi:
                take = nxt[jj + 1] + big - abs(
                    left_ticks[i] - right_ticks[j1 + jj])
                if take > best:
                    best = take
            cur[jj] = best
        nxt = cur
    return nxt


def _chain_dense(left, right, tolerance):
    """Hirschberg-style linear-space reconstruction for very dense windows."""
    n = len(left)
    m = len(right)
    left_ticks = [item[1] for item in left]
    right_ticks = [item[1] for item in right]
    big = min(n, m) * tolerance + 1
    edges = []

    def hirsch(i1, i2, j1, j2):
        if i1 == i2 or j1 == j2:
            return
        if i2 - i1 == 1:
            i = i1
            lo = max(bisect_left(right_ticks, left_ticks[i] - tolerance), j1)
            hi = min(bisect_right(right_ticks, left_ticks[i] + tolerance), j2)
            best_j, best_w = -1, 0
            for j in range(lo, hi):
                weight = big - abs(left_ticks[i] - right_ticks[j])
                if weight > best_w:
                    best_w, best_j = weight, j
            if best_j >= 0:
                edges.append((i1, best_j))
            return
        imid = (i1 + i2) // 2
        fwd = _chain_forward(left_ticks, right_ticks, tolerance,
                             i1, imid, j1, j2, big)
        bwd = _chain_backward(left_ticks, right_ticks, tolerance,
                              imid, i2, j1, j2, big)
        best_cut, best_val = j1, None
        for offset in range(j2 - j1 + 1):
            value = fwd[offset] + bwd[offset]
            if best_val is None or value > best_val:
                best_val, best_cut = value, j1 + offset
        hirsch(i1, imid, j1, best_cut)
        hirsch(imid, i2, best_cut, j2)

    hirsch(0, n, 0, m)
    edges.sort()
    return tuple(
        (left[i][0], right[j][0], left[i][1], right[j][1],
         left[i][2], right[j][2])
        for i, j in edges)


def _optimal_matching(left, right, tolerance):
    """Maximum-cardinality, minimum-total-distance matching of candidate lists.

    ``left``/``right`` are tuples of ``(index, tick, value)`` ordered by index
    (their ticks are therefore strictly increasing).  Each position may appear
    in at most one pair, both sides stay index-increasing, and every pair's
    absolute tick difference must stay within ``tolerance``.  Among all
    maximum-cardinality pairings the one with the smallest sum of absolute tick
    differences is returned as a tuple of
    ``(left_index, right_index, left_tick, right_tick, left_value, right_value)``
    ordered by left index.

    A packed weighted-chain segment tree handles the normal sparse windows;
    extremely dense windows fall back to a linear-space divide-and-conquer
    reconstruction so the temporary heap stays bounded regardless of density.
    """
    if not left or not right:
        return ()
    left_ticks = [item[1] for item in left]
    right_ticks = [item[1] for item in right]
    if _count_feasible_edges(left_ticks, right_ticks, tolerance) <= _SPARSE_EDGE_LIMIT:
        return _chain_sparse(left, right, tolerance)
    return _chain_dense(left, right, tolerance)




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


# ---------------------------------------------------------------------------
# Retained read sessions: frozen declared windows and their handoff
# ---------------------------------------------------------------------------
#
# A retained session materializes just its declared windows at entry and then
# keeps them outside the database.  Its SQLite snapshot connection is closed
# once the materialization is complete, so it never pins the WAL.  The frozen
# content lives in one file-backed SQLite "workspace" inside the same local
# directory as the library (never in Python memory), which keeps the analysis
# process' heap flat and lets ``reclaim`` truncate the library's WAL while the
# analyst is still on screen.  The workspace is opened with journaling disabled
# so the retained data does not inflate the on-line WAL.

# Positions copied per step while freezing a declared window.  Small batches
# keep both the SQLite row list and the transient Python objects well under the
# analysis process' heap budget (768 KiB across 32 declared windows).
RETAIN_BATCH = 1024


def _workspace_connect(path):
    conn = sqlite3.connect(str(path), isolation_level=None, timeout=5)
    conn.execute('PRAGMA journal_mode=OFF')
    conn.execute('PRAGMA synchronous=OFF')
    conn.execute('PRAGMA temp_store=FILE')
    # Small pages keep a 32 x 65,536-position workspace compact: positions are
    # packed one byte each rather than padded to 4 KiB page boundaries.
    conn.execute('PRAGMA page_size=1024')
    return conn


def _workspace_create(path):
    """Create a fresh workspace file and its frozen-content tables."""
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    conn = _workspace_connect(path)
    try:
        # One byte per position: zero is a real reading like any other.  Real
        # gaps are stored separately so an all-filled window costs exactly its
        # bytes and no bitmap.
        conn.execute('''CREATE TABLE frozen_window (
            slot INTEGER PRIMARY KEY,
            channel TEXT NOT NULL, start INTEGER NOT NULL, count INTEGER NOT NULL,
            data BLOB NOT NULL) WITHOUT ROWID''')
        conn.execute('''CREATE TABLE frozen_hole (
            slot INTEGER NOT NULL, hole_start INTEGER NOT NULL, hole_end INTEGER NOT NULL,
            PRIMARY KEY(slot, hole_start)) WITHOUT ROWID''')
        # Calibration of the declared channels, kept as the registered
        # segments (``start, count, tick, period``) so ticks are exact for
        # any calibrated position without expanding the whole mapping.
        conn.execute('''CREATE TABLE frozen_clock (
            channel TEXT NOT NULL, seg INTEGER NOT NULL,
            start INTEGER NOT NULL, count INTEGER NOT NULL,
            tick INTEGER NOT NULL, period INTEGER NOT NULL,
            PRIMARY KEY(channel, seg)) WITHOUT ROWID''')
    except BaseException:
        conn.close()
        raise
    return conn


def _runs_and_holes(data, start, count, holes):
    """Return ``(runs, holes)`` for a frozen window, in window coordinates.

    ``data`` is the window's byte run (offset ``0`` is ``start``); ``holes``
    are absolute ``(lo, hi)`` pairs, possibly overlapping the window.  A run is
    a maximal contiguous span of positions absent from every hole; a hole is
    reported clipped to the window.
    """
    end = start + count
    gaps = sorted((max(start, lo), min(end, hi))
                  for lo, hi in holes if max(start, lo) < min(end, hi))
    runs = []
    reported = []
    pos = start
    for gap_lo, gap_hi in gaps:
        # Merge gaps that touch or overlap the last reported gap.
        if reported and gap_lo <= reported[-1][1]:
            if gap_hi > reported[-1][1]:
                reported[-1] = (reported[-1][0], gap_hi)
                pos = gap_hi
            continue
        if gap_lo > pos:
            runs.append((pos, bytes(data[pos - start:gap_lo - start])))
        reported.append((gap_lo, gap_hi))
        pos = gap_hi
    if pos < end:
        runs.append((pos, bytes(data[pos - start:end - start])))
    return runs, reported


def _rematerialize_windows(workspace, conn, windows, retired_lower):
    """Copy the declared windows out of ``conn``'s snapshot into ``workspace``.

    A present position stores its byte; every position is present unless it is
    listed as a real gap.  The rows of a large merged extent are memory-heavy
    to materialize at once, so the walk is bounded to ``RETAIN_BATCH``
    positions at a time.
    """
    for slot, (channel, start, count) in enumerate(windows):
        _check_not_retired(retired_lower, channel, start, count)
        _assert_packed_healthy(conn, channel, start, start + count)
        data = bytearray(count)
        present = bytearray(count)
        step = 0
        while step < count:
            chunk_end = min(count, step + RETAIN_BATCH)
            chunk_lo = start + step
            chunk_hi = start + chunk_end
            for idx, value in _merged_sample_rows(conn, channel, chunk_lo, chunk_hi):
                offset = idx - start
                data[offset] = value
                present[offset] = 1
            step = chunk_end
        workspace.execute(
            'INSERT INTO frozen_window VALUES (?,?,?,?,?)',
            (slot, channel, start, count, bytes(data)))
        gaps = []
        offset = 0
        while offset < count:
            if not present[offset]:
                gap_begin = offset
                while offset < count and not present[offset]:
                    offset += 1
                gaps.append((slot, start + gap_begin, start + offset))
            else:
                offset += 1
        if gaps:
            workspace.executemany(
                'INSERT INTO frozen_hole VALUES (?,?,?)', gaps)


def _materialize_clock(workspace, conn, channels, retired_lower):
    """Freeze the calibration of every declared channel from ``conn``."""
    for channel in sorted(channels):
        rows = conn.execute(
            'SELECT seg, start, count, tick, period FROM clock_segment '
            'WHERE channel=? ORDER BY seg', (channel,)).fetchall()
        if not rows:
            continue
        for _seg, seg_start, seg_count, _tick, _period in rows:
            _check_not_retired(retired_lower, channel, seg_start, seg_count)
        workspace.executemany(
            'INSERT INTO frozen_clock VALUES (?,?,?,?,?,?)',
            ((channel, seg, seg_start, seg_count, tick, period)
             for seg, seg_start, seg_count, tick, period in rows))


class Reader:
    def __init__(self, conn, retired_lower=None):
        self.conn = conn
        # Frozen at session creation: read sessions opened before a retirement
        # keep their original viewpoint even after the prefix is retired.
        self._retired_lower = dict(retired_lower or ())
        # Clock mappings are fetched through this session's pinned snapshot, so
        # a later ``set_clock`` cannot change what this reader reports.  Each
        # channel's mapping is cached lazily as parallel index/tick tuples.
        self._clock_cache: dict[str, tuple[tuple[int, ...], tuple[int, ...]] | None] = {}

    def window(self, channel, start, count):
        valid_channel(channel)
        bounds(start, count)
        _check_not_retired(self._retired_lower, channel, start, count)
        end = start + count
        # A protected tile whose packed bytes or presence bitmap were
        # corrupted must never surface wrong readings or phantom holes.  Read
        # sessions opened before the corruption keep their pinned snapshot and
        # simply never reach the damaged packed rows.
        _assert_packed_healthy(self.conn, channel, start, end)
        # Merged legacy rows + packed extents, all from this session's pinned
        # snapshot (a session opened before a compaction still sees its old
        # sample rows and an empty packed view).
        rows = _merged_sample_rows(self.conn, channel, start, end)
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

    def _clock_map(self, channel):
        """Return cached ``(indices, ticks)`` for a channel from this snapshot."""
        mapping = self._clock_cache.get(channel)
        if mapping is None and channel not in self._clock_cache:
            rows = self.conn.execute('''
                SELECT idx, tick FROM clock_mapping
                WHERE channel=? ORDER BY idx''', (channel,)).fetchall()
            if rows:
                mapping = (tuple(r[0] for r in rows), tuple(r[1] for r in rows))
            else:
                mapping = ()
            self._clock_cache[channel] = mapping
        return mapping

    def clock_at(self, channel, index):
        """Return the calibrated tick at ``index`` or ``None``.

        The position need not hold a sample; the clock calibration alone is
        enough.  Retired positions still raise ``RetiredSample``.
        """
        valid_channel(channel)
        if not _plain_int(index) or index < 0 or index > LAST_INDEX:
            raise CaptureError('invalid sample index')
        _check_not_retired(self._retired_lower, channel, index, 1)
        mapping = self._clock_map(channel)
        if mapping:
            indices, ticks = mapping
            pos = bisect_left(indices, index)
            if pos < len(indices) and indices[pos] == index:
                return ticks[pos]
        return None

    def _match_candidates(self, channel, start, count):
        """Positions with both a stored byte and a calibrated tick, index order.

        Uses the merged sample view (legacy rows plus packed extents) joined to
        this session's pinned clock mapping; quarantined bytes are stored
        bytes like any other.
        """
        end = start + count
        _assert_packed_healthy(self.conn, channel, start, end)
        rows = _merged_sample_rows(self.conn, channel, start, end)
        mapping = self._clock_map(channel)
        if not mapping or not rows:
            return ()
        indices, ticks = mapping
        candidates = []
        for idx, value in rows:
            pos = bisect_left(indices, idx)
            if pos < len(indices) and indices[pos] == idx:
                candidates.append((idx, ticks[pos], value))
        return tuple(candidates)

    def match(self, left, right, tolerance):
        """Pair samples of two windows by calibrated clock tick.

        ``left``/``right`` are ``(channel, start, count)`` triples on distinct
        channels with windows of 1..4,096 positions; ``tolerance`` is the
        maximum allowed absolute tick difference.  Only positions carrying both
        a byte and a tick participate (quarantined bytes included).  The result
        maximizes pair count first and total absolute tick distance second, and
        is ordered by the left index.
        """
        if type(left) is not tuple or type(right) is not tuple or len(left) != 3 or len(right) != 3:
            raise CaptureError('match windows must be (channel, start, count) triples')
        left_channel, left_start, left_count = left
        right_channel, right_start, right_count = right
        valid_channel(left_channel)
        valid_channel(right_channel)
        if left_channel == right_channel:
            raise CaptureError('match requires two distinct channels')
        _match_bounds(left_start, left_count)
        _match_bounds(right_start, right_count)
        if not _plain_int(tolerance) or tolerance < 0 or tolerance > MAX_TICK:
            raise CaptureError('tolerance must be between 0 and 2**63-1')
        _check_not_retired(self._retired_lower, left_channel, left_start, left_count)
        _check_not_retired(self._retired_lower, right_channel, right_start, right_count)
        left_candidates = self._match_candidates(left_channel, left_start, left_count)
        right_candidates = self._match_candidates(right_channel, right_start, right_count)
        return _optimal_matching(left_candidates, right_candidates, tolerance)


class _RetainedReader(Reader):
    """Reader over a retained session's frozen declared windows.

    Only queries whose whole range lies inside one declared window are
    accepted; everything else raises ``CaptureError``.  Bytes, real holes,
    ticks and the retirement boundary are those fixed when the session was
    entered.  After ``handoff`` the declared content is kept exactly as it was
    frozen, so this object still serves its original viewpoint.
    """

    def __init__(self, workspace, windows, retired_lower, clock_channels):
        # Deliberately not calling ``Reader.__init__``: there is no pinned
        # library connection, so ``self.conn`` stays ``None`` and no read
        # session is registered.
        self.conn = None
        self._workspace = workspace
        self._closed = False
        self._retired_lower = dict(retired_lower or ())
        self._windows = tuple(windows)
        self._clock_channels = frozenset(clock_channels)
        self._by_channel = {}
        for slot, (channel, start, count) in enumerate(self._windows):
            self._by_channel.setdefault(channel, []).append((start, count, slot))

    def _check_open(self):
        if self._closed or self._workspace is None:
            raise CaptureError('retained session is closed')

    def close(self):
        """Release the workspace; this reader cannot be used afterwards."""
        self._closed = True
        self._workspace = None

    def _locate(self, channel, start, count):
        """Return the declared slot containing ``[start, start+count)``."""
        self._check_open()
        for wstart, wcount, slot in self._by_channel.get(channel, ()):
            if start >= wstart and start + count <= wstart + wcount:
                return slot
        raise CaptureError('request is outside the declared retain windows')

    def _require_clock_channel(self, channel):
        self._check_open()
        if channel not in self._clock_channels:
            raise CaptureError('request is outside the declared retain windows')

    def _frozen_window(self, slot):
        channel, wstart, wcount, data = self._workspace.execute(
            'SELECT channel, start, count, data FROM frozen_window WHERE slot=?',
            (slot,)).fetchone()
        return channel, wstart, wcount, data

    def _frozen_holes(self, slot, start, end):
        return self._workspace.execute(
            'SELECT hole_start, hole_end FROM frozen_hole WHERE slot=? '
            'AND hole_end>? AND hole_start<? ORDER BY hole_start',
            (slot, start, end)).fetchall()

    def window(self, channel, start, count):
        valid_channel(channel)
        bounds(start, count)
        slot = self._locate(channel, start, count)
        _check_not_retired(self._retired_lower, channel, start, count)
        _fchannel, wstart, _wcount, data = self._frozen_window(slot)
        lo = start - wstart
        holes = self._frozen_holes(slot, start, start + count)
        runs, sub_holes = _runs_and_holes(data[lo:lo + count], start, count,
                                          holes)
        return Window(tuple(runs), tuple(sub_holes))

    def clock_at(self, channel, index):
        valid_channel(channel)
        if not _plain_int(index) or index < 0 or index > LAST_INDEX:
            raise CaptureError('invalid sample index')
        self._require_clock_channel(channel)
        # The position must lie inside one declared window of this channel.
        self._locate(channel, index, 1)
        _check_not_retired(self._retired_lower, channel, index, 1)
        row = self._workspace.execute(
            'SELECT start, tick, period FROM frozen_clock WHERE channel=? '
            'AND start<=? AND start+count>?',
            (channel, index, index)).fetchone()
        if row is None:
            return None
        seg_start, tick, period = row
        return tick + (index - seg_start) * period

    def match(self, left, right, tolerance):
        if type(left) is not tuple or type(right) is not tuple \
                or len(left) != 3 or len(right) != 3:
            raise CaptureError('match windows must be (channel, start, count) triples')
        left_channel, left_start, left_count = left
        right_channel, right_start, right_count = right
        valid_channel(left_channel)
        valid_channel(right_channel)
        if left_channel == right_channel:
            raise CaptureError('match requires two distinct channels')
        _match_bounds(left_start, left_count)
        _match_bounds(right_start, right_count)
        if not _plain_int(tolerance) or tolerance < 0 or tolerance > MAX_TICK:
            raise CaptureError('tolerance must be between 0 and 2**63-1')
        self._locate(left_channel, left_start, left_count)
        self._locate(right_channel, right_start, right_count)
        _check_not_retired(self._retired_lower, left_channel, left_start, left_count)
        _check_not_retired(self._retired_lower, right_channel, right_start, right_count)
        left_candidates = self._match_candidates(
            left_channel, left_start, left_count)
        right_candidates = self._match_candidates(
            right_channel, right_start, right_count)
        return _optimal_matching(left_candidates, right_candidates, tolerance)

    def _match_candidates(self, channel, start, count):
        slot = self._locate(channel, start, count)
        _channel, wstart, _wcount, data = self._frozen_window(slot)
        lo = start - wstart
        holes = self._frozen_holes(slot, start, start + count)
        gap = {}
        for gap_lo, gap_hi in holes:
            for idx in range(gap_lo, gap_hi):
                gap[idx] = True
        candidates = []
        for offset in range(count):
            idx = start + offset
            if idx in gap:
                continue
            tick = self.clock_at(channel, idx)
            if tick is not None:
                candidates.append((idx, tick, data[lo + offset]))
        return tuple(candidates)


class Editor:
    def __init__(self, conn, retired_lower=None, path=None):
        self.conn = conn
        self._retired_lower = dict(retired_lower or ())
        self._path = path

    def record(self, channel, start, data):
        valid_channel(channel)
        if type(data) is not bytes:
            raise CaptureError('samples must be bytes')
        bounds(start, len(data))
        _check_not_retired(self._retired_lower, channel, start, len(data))
        end = start + len(data)
        conn = self.conn
        # A write that touches a damaged protected tile is rejected wholesale,
        # even when its bytes equal the corrupted bytes: matching the damage is
        # not a successful resend.  Healthy tiles of the same protected window
        # stay fully readable and writable.
        _assert_packed_healthy(conn, channel, start, end)
        # One merged view of legacy rows and packed extents gives the exact
        # overlap contract: a stored zero is an existing value, a bitmap gap
        # is missing, and the first differing index is reported.
        existing = dict(_merged_sample_rows(conn, channel, start, end))
        for offset, value in enumerate(data):
            idx = start + offset
            if idx in existing and existing[idx] != value:
                raise SampleConflict(idx)
        # Packed positions (including real gaps inside a compacted extent) are
        # updated in place; only indices outside every extent become rows.
        packed_new, packed_covered = _apply_record_packed(
            conn, channel, start, data)
        inserts = [
            (channel, idx, data[idx - start])
            for idx in range(start, end)
            if idx not in packed_covered and idx not in existing
        ]
        if inserts:
            conn.executemany('INSERT INTO sample VALUES (?,?,?)', inserts)
        return packed_new + len(inserts)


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


class _RetainedSession:
    """Handle yielded by ``Capture.session(retain=windows)``.

    Exposes the frozen reader and the one-way ``handoff`` that drops the
    session's claim on reclamation without changing the reader's viewpoint.
    """

    def __init__(self, store, reader, context, token, workspace_path):
        self._store = store
        self._reader = reader
        self._context = context
        self._token = token
        self._workspace_path = workspace_path

    def window(self, channel, start, count):
        return self._reader.window(channel, start, count)

    def clock_at(self, channel, index):
        return self._reader.clock_at(channel, index)

    def match(self, left, right, tolerance):
        return self._reader.match(left, right, tolerance)

    def handoff(self, *, checkpoint=None):
        """Stop blocking ``reclaim`` while keeping the frozen viewpoint.

        The retained declaration is materialized outside the library and its
        snapshot connection was already closed, so this is a durable in-process
        decision: no WAL space is held and the reader keeps serving the entry
        bytes, real gaps, ticks and retirement boundary.  Repeated calls
        return ``None``.  ``checkpoint('handoff_pending')`` pauses before the
        claim is dropped; a callback error propagates and the session keeps
        serving and may retry.
        """
        if checkpoint is not None:
            if not callable(checkpoint):
                raise CaptureError('checkpoint must be callable')
            checkpoint('handoff_pending')
        with _STATE_LOCK:
            if not self._context.handed:
                self._context.handed = True
                _unregister_read_session(self._store._key, self._token)
        return None

    def close(self):
        """Release the analysis workspace; the session cannot be used again."""
        self._store._close_retained(self._token)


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
    def session(self, *, write=False, retain=None):
        if retain is not None:
            if write:
                raise CaptureError('retain is only available on a read session')
            with self._retained_session(retain) as retained:
                yield retained
            return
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

    @contextmanager
    def _retained_session(self, retain):
        """Enter a retained read session and materialize its declared windows."""
        windows = _validate_retain_windows(retain)
        channel_set = frozenset(channel for channel, _s, _c in windows)
        # Claim the single retained slot before reading, so two declarations
        # cannot race for the same path.
        token = _register_retained(self._key)
        context = _retained_context(self._key)
        workspace_path = self._workspace_path()
        conn = None
        workspace = None
        handed_reader_closed = False
        try:
            conn = self._connect_with_state()
            conn.execute('BEGIN')
            retired = _load_retired(conn, self._key)
            _check_retired_windows(windows, retired)
            # The frozen workspace replaces any stale content from a previous
            # session on this database path.
            workspace = _workspace_create(workspace_path)
            _rematerialize_windows(workspace, conn, windows, retired)
            _materialize_clock(workspace, conn, channel_set, retired)
            conn.commit()
            conn.close()
            conn = None
            # The library snapshot is fully released: no WAL frames are pinned
            # from here on, even though the analyst keeps the session open.
            reader = _RetainedReader(workspace, windows, retired, channel_set)
            context.workspace = workspace
            context.reader = reader
            session_handle = _RetainedSession(
                self, reader, context, token, workspace_path)
        except BaseException:
            if conn is not None:
                safe_rollback(conn)
                conn.close()
            if workspace is not None:
                workspace.close()
                try:
                    workspace_path.unlink()
                except OSError:
                    pass
            _unregister_retained(self._key, token)
            raise
        try:
            yield session_handle
        finally:
            self._close_retained(token, workspace_path)

    def _workspace_path(self):
        return self.path.parent / f'.{self.path.name}.analysis'

    def _close_retained(self, token, workspace_path=None):
        """Close a retained session: drop its registration and workspace."""
        with _STATE_LOCK:
            entry = _RETAINED_SESSIONS.get(self._key)
            if entry is None or entry[1] != id(token):
                return
            context = entry[0]
            _RETAINED_SESSIONS.pop(self._key, None)
        workspace = context.workspace
        context.workspace = None
        reader = context.reader
        context.reader = None
        if reader is not None:
            reader.close()
        if workspace_path is None:
            workspace_path = self._workspace_path()
        if workspace is not None:
            try:
                workspace.close()
            except sqlite3.Error:
                pass
        for target in (workspace_path, Path(str(workspace_path) + '-wal'),
                       Path(str(workspace_path) + '-shm')):
            try:
                target.unlink()
            except OSError:
                pass

    def record_limited(self, channel, start, data, *, wal_limit):
        """Durably record one packet inside a WAL byte budget.

        ``wal_limit`` is an integer byte count in ``[128 KiB, 16 MiB]``.
        Parameter, conflict and retirement validation, and the resulting
        samples, are exactly ``record``'s.  On success the packet is committed
        to the original library and its newly filled byte count is returned.
        No commit may grow the library's WAL beyond ``wal_limit`` logical bytes;
        a packet that does not fit raises ``WalSpaceError`` (a
        ``CaptureError``), the whole packet is rolled back and every earlier
        commit stays valid.  An already over-limit WAL refuses without growth.
        A refused packet can be resent unchanged.  Open analysis sessions never
        block a packet that fits in free space.
        """
        valid_channel(channel)
        if type(data) is not bytes:
            raise CaptureError('samples must be bytes')
        bounds(start, len(data))
        if not _plain_int(wal_limit) or not WAL_LIMIT_MIN <= wal_limit <= WAL_LIMIT_MAX:
            raise CaptureError(
                f'wal_limit must be an integer between {WAL_LIMIT_MIN} and '
                f'{WAL_LIMIT_MAX} bytes')
        conn = self._connect_with_state()
        try:
            # Start from a small base so the packet's own frames are the only
            # thing growing the file.  If read sessions keep the WAL from being
            # truncated, the checkpoint leaves whatever length is already
            # committed; ``free`` below then accounts for that.
            _checkpoint_wal(conn)
            # Hold the write lock before measuring free space: another writer
            # cannot then append frames between the measurement and this
            # packet's commit, so the only growth considered is this packet's.
            conn.execute('BEGIN IMMEDIATE')
            try:
                retired = _load_retired(conn, self._key)
                _check_not_retired(retired, channel, start, len(data))
                end = start + len(data)
                _assert_packed_healthy(conn, channel, start, end)
                existing = dict(_merged_sample_rows(conn, channel, start, end))
                for offset, value in enumerate(data):
                    idx = start + offset
                    if idx in existing and existing[idx] != value:
                        raise SampleConflict(idx)
                base = _wal_length(self.path)
                free = wal_limit - base
                if free <= 0:
                    # Already at or over the limit: refuse without any growth.
                    raise WalSpaceError()
                # Refuse before writing a single byte unless the upper-bound
                # frame cost fits the remaining budget.  Frames are the unit of
                # WAL growth; the bound counts every page whose committed
                # image changes, so committing within the bound can never
                # grow the file past the limit, even transiently.
                page = _page_size(conn)
                bound = _packet_frame_bound(
                    conn, channel, start, data, existing)
                if bound * (page + WAL_FRAME_OVERHEAD) > free:
                    raise WalSpaceError()
                # A page cache large enough to hold every page this packet
                # dirties keeps them resident until commit, so each page is
                # written to the WAL exactly once and never spilled early.
                self._retain_cache_for(conn, channel, start, data, existing,
                                       bound, page)
                packed_new, _covered = _apply_record_packed(
                    conn, channel, start, data)
                inserts = [
                    (channel, idx, data[idx - start])
                    for idx in range(start, end)
                    if idx not in existing and idx not in _covered
                ]
                if inserts:
                    conn.executemany(
                        'INSERT INTO sample VALUES (?,?,?)', inserts)
                conn.commit()
            except BaseException:
                safe_rollback(conn)
                raise
            return packed_new + len(inserts)
        finally:
            conn.close()

    def _retain_cache_for(self, conn, channel, start, data, existing, bound,
                          page):
        """Size the page cache so this packet's dirty pages stay resident.

        SQLite writes a dirty page to the WAL when it is evicted.  If the cache
        cannot hold every page the packet touches, a page could be evicted and
        later re-dirtied, adding frames the precomputed bound does not allow.
        The cache is sized from the reserved frame count scaled by the actual
        page size (``PRAGMA cache_size`` is in KiB), with head-room for the
        schema/freelist pages the bound also covers.
        """
        cache_kib = max(1024, bound * (page // 1024) * 2)
        try:
            conn.execute(f'PRAGMA cache_size=-{cache_kib}')
        except sqlite3.Error:
            pass


    def window(self, channel, start, count):
        with self.session() as view:
            return view.window(channel, start, count)

    def holes(self, channel, start, count):
        return self.window(channel, start, count).holes

    def compact_samples(self, channel, start, count, *, checkpoint=None,
                        protect=False):
        """Compact one legal window of one channel into packed extents.

        The channel and interval use exactly the ``window`` validation and the
        current retirement boundary.  On success every logical sample value,
        real gap, quarantine marker and clock mapping is unchanged: the
        window's row-per-sample bytes are folded into a compact
        ``sample_packed`` extent (one byte per index plus a presence bitmap),
        the legacy rows for the merged span are removed, and both changes
        commit atomically.  Returns ``None``.

        ``protect=True`` additionally enables a protection window over the
        request.  Each channel keeps at most one protection window; both the
        start and the length must be multiples of 512 positions and the window
        keeps this original interval upper bound.  Re-enabling the exact same
        range is allowed (idempotent); requesting a different range while one
        is already protected raises ``CaptureError`` and leaves the existing
        protection untouched.  Protection is judged per 512-position tile and
        persists with the commit; ordinary compactions, backfills, quarantine
        corrections and retirement can neither remove it nor make an
        un-repaired corruption trustworthy.  Old databases and windows without
        protection behave exactly as before.

        ``checkpoint('prepared')`` is called after the window's original
        samples and gaps have been acquired and before the conversion commits
        anything.  No write transaction or connection is held across the
        callback, so it may block indefinitely while another process finishes
        an ordinary ``session(write=True)`` capture (even one filling a gap in
        the prepared window).  When the callback returns the final phase takes
        the write lock and re-reads the current committed window, so writes
        that landed at the pause are folded into the packed result.  A
        force-kill at the pause leaves the previous layout fully usable; the
        same window can simply be compacted again.
        """
        valid_channel(channel)
        bounds(start, count)
        if checkpoint is not None and not callable(checkpoint):
            raise CaptureError('checkpoint must be callable')
        if type(protect) is not bool:
            raise CaptureError('protect must be a boolean')
        end = start + count
        if protect and (start % PROTECT_TILE or count % PROTECT_TILE):
            raise CaptureError(
                f'protected window start and length must align to '
                f'{PROTECT_TILE} positions')
        key = self._key
        with _maintenance_lock(key):
            # Phase 1: acquire the window as it is right now in a short read
            # transaction.  The resulting Window materialises the original
            # bytes and the real gaps; the connection is closed (ending the
            # snapshot) before the callback so the pause holds no locks.
            prep = self._connect_with_state()
            try:
                prep.execute('BEGIN')
                try:
                    retired = _load_retired(prep, key)
                    _check_not_retired(retired, channel, start, count)
                    # A protected window must not be enabled over an already
                    # damaged range, so existing corruption can never be
                    # accepted as new normal content.
                    if protect:
                        _assert_packed_healthy(prep, channel, start, end)
                        existing = _protection_rows(prep, channel)
                        if existing is not None and existing != (start, end):
                            raise CaptureError(
                                'channel already protects a different range')
                    Reader(prep, retired).window(channel, start, count)
                except BaseException:
                    safe_rollback(prep)
                    raise
                else:
                    prep.commit()
            finally:
                prep.close()

            if checkpoint is not None:
                checkpoint('prepared')

            # Phase 2: serialise with every other writer through BEGIN
            # IMMEDIATE and convert the CURRENT committed state.  Re-reading
            # inside the write transaction makes the conversion linearisable
            # with capture writes that completed during the prepared pause.
            conn = self._connect_with_state()
            try:
                conn.execute('BEGIN IMMEDIATE')
                try:
                    retired = _load_retired(conn, key)
                    _check_not_retired(retired, channel, start, count)
                    extents = _packed_extents(conn, channel, start, end)
                    # Merge the requested window with any existing packed
                    # extents it overlaps (including partial overlaps), so
                    # repeated and overlapping compactions stay one coherent
                    # packed span.
                    mstart, mend = start, end
                    for pstart, pcnt, _blob, _bits in extents:
                        mstart = min(mstart, pstart)
                        mend = max(mend, pstart + pcnt)

                    if not protect:
                        # An unprotected compaction never disturbs an existing
                        # protected window: rebuild only the unprotected head
                        # and tail, leaving protected tile rows and evidence
                        # exactly as they were confirmed.
                        window = _protection_rows(conn, channel)
                        if window is not None:
                            self._compact_unprotected_parts(
                                conn, channel, mstart, mend, window)
                        else:
                            self._write_merged_extent(
                                conn, channel, mstart, mend, extents)
                    else:
                        # Re-check under the write lock: a different protection
                        # range or damage appearing during the pause is refused
                        # without touching the previously confirmed state.
                        existing = _protection_rows(conn, channel)
                        if existing is not None and existing != (start, end):
                            raise CaptureError(
                                'channel already protects a different range')
                        _assert_packed_healthy(conn, channel, start, end)
                        self._compact_protected_window(
                            conn, channel, mstart, mend, start, end, extents)
                    conn.commit()
                except BaseException:
                    safe_rollback(conn)
                    raise
            finally:
                conn.close()
        return None

    @staticmethod
    def _write_merged_extent(conn, channel, mstart, mend, extents):
        """Fold ``[mstart, mend)`` into one ordinary (unprotected) extent."""
        rows = _merged_sample_rows(conn, channel, mstart, mend)
        values = dict(rows)
        span = mend - mstart
        data = bytes(values.get(mstart + offset, 0) for offset in range(span))
        present = _bitmap_build((idx - mstart for idx in values), span)
        for pstart, _pcnt, _blob, _bits in extents:
            conn.execute(
                'DELETE FROM sample_packed WHERE channel=? AND start=?',
                (channel, pstart))
        conn.execute('''
            DELETE FROM sample
            WHERE channel=? AND idx>=? AND idx<?''',
                     (channel, mstart, mend))
        conn.execute('''
            INSERT INTO sample_packed
                (channel, start, count, data, present)
            VALUES (?, ?, ?, ?, ?)''',
                     (channel, mstart, span, data, bytes(present)))

    def _compact_unprotected_parts(self, conn, channel, mstart, mend, window):
        """Compact an unprotected request while preserving protected tiles.

        The protected span is skipped wholesale; the unprotected head and tail
        of the merged interval are each folded into their own ordinary extent.
        """
        pstart, pend = window
        head_hi = min(mend, pstart)
        tail_lo = max(mstart, pend)
        if mstart < head_hi:
            self._rebuild_plain_span(conn, channel, mstart, head_hi)
        if tail_lo < mend:
            self._rebuild_plain_span(conn, channel, tail_lo, mend)

    @staticmethod
    def _rebuild_plain_span(conn, channel, lo, hi):
        """Replace the packed storage of a wholly unprotected ``[lo, hi)``."""
        window = _protection_rows(conn, channel)
        if window is not None:
            pstart, pend = window
            if lo < pend and hi > pstart:
                # Internal invariant: callers split the merged span so a plain
                # rebuild never overlaps a protected tile.  Hitting this means
                # a programming error rather than recoverable corruption.
                raise CaptureError(
                    'unprotected compaction would touch a protected window')
        extents = _packed_extents(conn, channel, lo, hi)
        for pstart, _pcnt, _blob, _bits in extents:
            conn.execute(
                'DELETE FROM sample_packed WHERE channel=? AND start=?',
                (channel, pstart))
        rows = _merged_sample_rows(conn, channel, lo, hi)
        values = dict(rows)
        span = hi - lo
        data = bytes(values.get(lo + offset, 0) for offset in range(span))
        present = _bitmap_build((idx - lo for idx in values), span)
        conn.execute('''
            DELETE FROM sample WHERE channel=? AND idx>=? AND idx<?''',
                     (channel, lo, hi))
        conn.execute('''
            INSERT INTO sample_packed
                (channel, start, count, data, present)
            VALUES (?, ?, ?, ?, ?)''',
                     (channel, lo, span, data, bytes(present)))

    def _compact_protected_window(self, conn, channel, mstart, mend,
                                  protect_start, protect_end, extents):
        """Build tile-aligned protected extents plus local recovery evidence.

        The protected range ``[protect_start, protect_end)`` is stored as one
        512-position packed extent per tile, each mirrored by a confirmed
        ``sample_evidence`` row.  Any unprotected head/tail of the merged
        interval becomes an ordinary extent.
        """
        # Capture the current merged logical view BEFORE removing any row, so
        # every byte and presence bit is preserved through the rebuild.
        values = dict(_merged_sample_rows(conn, channel, mstart, mend))
        # Remove the old overlapping extents; everything is rebuilt below from
        # the captured view, so no byte or presence bit is lost.
        for pstart, _pcnt, _blob, _bits in extents:
            conn.execute(
                'DELETE FROM sample_packed WHERE channel=? AND start=?',
                (channel, pstart))
        conn.execute('''
            DELETE FROM sample
            WHERE channel=? AND idx>=? AND idx<?''',
                     (channel, mstart, mend))
        # Unprotected head and tail (empty for a fully aligned request).
        if mstart < protect_start:
            self._insert_plain_extent(conn, channel, mstart, protect_start,
                                      values)
        if protect_end < mend:
            self._insert_plain_extent(conn, channel, protect_end, mend, values)
        # Register the protection window first so every protected tile upsert
        # below also writes its confirmed evidence in the same transaction.
        conn.execute('''
            INSERT INTO packed_protection(channel, start, end)
            VALUES (?, ?, ?)
            ON CONFLICT(channel) DO UPDATE SET
                start=excluded.start, end=excluded.end''',
                     (channel, protect_start, protect_end))
        # Protected tiles, each with its confirmed evidence.
        tile = protect_start
        while tile < protect_end:
            data = bytearray(PROTECT_TILE)
            offsets = []
            for offset in range(PROTECT_TILE):
                idx = tile + offset
                if idx in values:
                    data[offset] = values[idx]
                    offsets.append(offset)
            present = _bitmap_build(offsets, PROTECT_TILE)
            _upsert_packed_tile(conn, channel, tile, data, present)
            tile += PROTECT_TILE

    @staticmethod
    def _insert_plain_extent(conn, channel, lo, hi, values):
        span = hi - lo
        offsets = [idx - lo for idx in range(lo, hi) if idx in values]
        data = bytes(values.get(lo + offset, 0) for offset in range(span))
        present = _bitmap_build(offsets, span)
        conn.execute('''
            INSERT INTO sample_packed
                (channel, start, count, data, present)
            VALUES (?, ?, ?, ?, ?)''',
                     (channel, lo, span, data, bytes(present)))

    def repair_samples(self, channel, start, count, *, checkpoint=None):
        """Restore corrupted protected packed tiles from local evidence.

        Channel, interval and retirement validation are the same as
        ``window``'s.  Every protected tile the request touches is checked
        against its confirmed ``sample_evidence``; damaged tiles are restored
        to the last confirmed bytes and real gaps, including the part of a
        tile that lies outside the request while still online.  The return
        value is the number of tiles actually recovered (``0`` when nothing
        was damaged).  Healthy tiles are read and written normally throughout.

        If the evidence needed to confirm a tile's original content is itself
        missing or corrupted, ``PackedDamage`` is raised and no sample is
        changed.  ``checkpoint('repair_prepared')`` is an observation point
        after the repair basis has been gathered and before anything is
        committed; while it is paused an independent capture process can fill
        and commit healthy tiles.  A process force-killed at the pause leaves
        every damaged tile still refused and every healthy backfill intact,
        and a later successful repair never withdraws a confirmed fill and
        never alters quarantine markers or the clock.
        """
        valid_channel(channel)
        bounds(start, count)
        if checkpoint is not None and not callable(checkpoint):
            raise CaptureError('checkpoint must be callable')
        end = start + count
        key = self._key
        with _maintenance_lock(key):
            # Phase 1: gather the repair basis in a short read transaction and
            # verify the evidence itself is sufficient.  No write lock or
            # connection is held across the callback, so healthy capture writes
            # can commit while the repair is paused.
            prep = self._connect_with_state()
            try:
                prep.execute('BEGIN')
                try:
                    retired = _load_retired(prep, key)
                    _check_not_retired(retired, channel, start, count)
                    if not _table_exists(prep, 'sample_evidence') or \
                            _protection_rows(prep, channel) is None:
                        # Nothing protected here: there is no repairable damage.
                        planned = []
                    else:
                        planned = list(self._repair_plan(
                            prep, channel, start, end))
                except BaseException:
                    safe_rollback(prep)
                    raise
                else:
                    prep.commit()
            finally:
                prep.close()

            if checkpoint is not None:
                checkpoint('repair_prepared')

            if not planned:
                return 0

            # Phase 2: take the write lock and re-detect against the current
            # committed state: a tile may already have been repaired, a healthy
            # fill may have landed during the pause, or new damage may have
            # appeared.  Every tile that is still damaged is restored from its
            # confirmed evidence; healthy tiles are never rewritten.
            conn = self._connect_with_state()
            try:
                conn.execute('BEGIN IMMEDIATE')
                try:
                    retired = _load_retired(conn, key)
                    _check_not_retired(retired, channel, start, count)
                    if _protection_rows(conn, channel) is None or \
                            not _table_exists(conn, 'sample_evidence'):
                        conn.commit()
                        return 0
                    # Rebuild the plan under the write lock so the return
                    # value counts exactly the tiles restored by this commit.
                    damaged_tiles = list(
                        self._repair_plan(conn, channel, start, end))
                    restored = 0
                    for tile in damaged_tiles:
                        evidence = _evidence_payload(conn, channel, tile)
                        if evidence is None:
                            raise PackedDamage(tile)
                        # Restore the full tile: both the bytes and the real
                        # gap bitmap come from the last confirmed evidence.
                        data, present = evidence
                        _upsert_packed_tile(conn, channel, tile, data, present)
                        restored += 1
                    # Re-verify the whole requested span before committing, so
                    # a repair never leaves behind a tile it could not confirm.
                    damaged = _first_damaged_tile(conn, channel, start, end)
                    if damaged is not None:
                        raise PackedDamage(damaged)
                    conn.commit()
                except BaseException:
                    safe_rollback(conn)
                    raise
            finally:
                conn.close()
        return restored

    @staticmethod
    def _repair_plan(conn, channel, start, end):
        """Yield damaged protected tile starts, validating evidence sufficiency.

        A tile whose evidence is missing cannot be confirmed and is reported
        as damage; the caller then refuses to modify any sample.
        """
        for tile in _protected_tiles(conn, channel, start, end):
            evidence = _evidence_payload(conn, channel, tile)
            current = _packed_tile_payload(conn, channel, tile)
            if evidence is None:
                raise PackedDamage(tile)
            if current is None or current != evidence:
                yield tile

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
            _assert_packed_healthy(conn, channel, start, end)
            present = conn.execute('''
                SELECT COUNT(*) FROM sample
                WHERE channel=? AND idx>=? AND idx<?
                ''', (channel, start, end)).fetchone()[0]
            for extent in _packed_extents(conn, channel, start, end):
                present += _packed_present_count(extent, start, end)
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
            _assert_packed_healthy(conn, channel, start, end)
            quarantined = conn.execute('''
                SELECT COUNT(*) FROM quarantine
                WHERE channel=? AND idx>=? AND idx<?
                ''', (channel, start, end)).fetchone()[0]
            if quarantined != count:
                raise CaptureError('correct requires every covered position to be quarantined')
            # Replace the bytes wherever they live.  The row-table UPDATE is a
            # no-op for indices migrated into packed extents; the packed
            # helper rewrites those blob bytes (and keeps presence bits).
            conn.executemany(
                'UPDATE sample SET val=? WHERE channel=? AND idx=?',
                ((value, channel, idx) for idx, value in enumerate(data, start)))
            _apply_correct_packed(conn, channel, start, data)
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

    def set_clock(self, channel, segments, *, checkpoint=None):
        """Replace the whole clock calibration of one channel.

        ``segments`` is a 1..64 item list/tuple of
        ``(start, count, tick, period)`` tuples; validation runs before any
        write, so an illegal payload leaves the previous calibration untouched.
        The replacement (segments plus the expanded index->tick mapping) is
        committed atomically and survives reopening.  When given,
        ``checkpoint('clock_committed')`` runs after the commit is durable and
        before this call returns.  Returns ``None``.
        """
        valid_channel(channel)
        spec = _validate_clock_segments(segments)
        if checkpoint is not None and not callable(checkpoint):
            raise CaptureError('checkpoint must be callable')
        conn = self._connect_with_state()
        try:
            try:
                conn.execute('BEGIN IMMEDIATE')
                # Whole-channel replacement in a single transaction.
                conn.execute('DELETE FROM clock_segment WHERE channel=?',
                             (channel,))
                conn.execute('DELETE FROM clock_mapping WHERE channel=?',
                             (channel,))
                conn.executemany(
                    'INSERT INTO clock_segment VALUES (?, ?, ?, ?, ?, ?)',
                    ((channel, seg, start, count, tick, period)
                     for seg, (start, count, tick, period) in enumerate(spec)))

                def mapping_rows():
                    for start, count, tick, period in spec:
                        for offset in range(count):
                            yield (channel, start + offset,
                                   tick + offset * period)

                # Stream the expanded mapping instead of materializing every
                # calibrated position in a Python list.
                conn.executemany(
                    'INSERT INTO clock_mapping VALUES (?, ?, ?)', mapping_rows())
                conn.commit()
            except BaseException:
                safe_rollback(conn)
                raise
            # Durable now; the callback can terminate this process while the
            # calibration already survives a reopen.
            if checkpoint is not None:
                checkpoint('clock_committed')
        finally:
            conn.close()
        return None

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
                        # Never archive corrupted readings or phantom gaps.
                        _assert_packed_healthy(conn, channel, lower, upper)
                        # One snapshot transaction fixes samples, holes and
                        # quarantine markers at the same read viewpoint.
                        conn.execute('''
                            INSERT INTO archive.sample
                            SELECT channel, idx, val FROM main.sample
                            WHERE channel=? AND idx>=? AND idx<?''',
                                     (channel, lower, upper))
                        # Compacted extents are expanded back into the
                        # archive's original row-per-sample format so an
                        # archive is byte-identical to a pre-compaction dump
                        # and stays readable by the standalone archive reader.
                        packed_rows = []
                        for extent in _packed_extents(conn, channel, lower, upper):
                            packed_rows.extend(
                                (channel, idx, value)
                                for idx, value in _packed_rows(extent, lower, upper))
                        if packed_rows:
                            conn.executemany(
                                'INSERT INTO archive.sample VALUES (?,?,?)',
                                packed_rows)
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
                                # This covers both the row table and compacted
                                # extents (which may cross the boundary and are
                                # trimmed to their surviving tail).
                                conn.execute(
                                    'DELETE FROM sample WHERE channel=? '
                                    'AND idx>=? AND idx<?', (channel, lower, upper))
                                _remove_packed_range(conn, channel, lower, upper)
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
        """Compare archived prefixes with current online bytes and quarantine.

        Online bytes are the merged logical view of the legacy ``sample``
        table and compacted ``sample_packed`` extents; a temp table presents
        that union as rows so the archive's original row format joins exactly
        as it did before compaction.
        """
        conn.execute('''CREATE TEMP TABLE IF NOT EXISTS _compact_logical_sample (
            channel TEXT NOT NULL, idx INTEGER NOT NULL, val INTEGER NOT NULL,
            PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
        conn.execute('DELETE FROM temp._compact_logical_sample')
        for channel, lower, upper in prefixes:
            _assert_packed_healthy(conn, channel, lower, upper)
            conn.execute('''
                INSERT INTO temp._compact_logical_sample(channel, idx, val)
                SELECT channel, idx, val FROM main.sample
                WHERE channel=? AND idx>=? AND idx<?''',
                (channel, lower, upper))
            for extent in _packed_extents(conn, channel, lower, upper):
                conn.executemany(
                    'INSERT INTO temp._compact_logical_sample VALUES (?,?,?)',
                    ((channel, idx, value)
                     for idx, value in _packed_rows(extent, lower, upper)))
        for channel, lower, upper in prefixes:
            # COALESCE the joined key so a row present on only one side is not
            # dropped by the range/channel predicates.
            sample_diff = conn.execute('''
                SELECT COALESCE(a.idx, m.idx) FROM archive.sample AS a
                FULL OUTER JOIN temp._compact_logical_sample AS m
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

        Requires every ordinary read session opened in this process to be
        closed.  A retained analysis session no longer blocks this once it has
        handed off: its frozen windows live in a file workspace, not a library
        snapshot, so ``reclaim`` can truncate the WAL and rewrite the library
        while the analyst keeps reading.  Un-handed retained sessions still
        block, because their claim is deliberate until ``handoff`` is called.
        The checkpoint ``'reclaimed'`` fires after the space has been handed
        back and before the call returns; a capture write session may still
        finish while the callback is paused.  Returns ``None`` and may be rerun.
        """
        key = self._key
        with _maintenance_lock(key):
            if _has_open_read_sessions(key):
                raise CaptureError(
                    'cannot reclaim while an original read session is still open')
            context = _retained_context(key)
            if context is not None and not context.handed:
                raise CaptureError(
                    'cannot reclaim while a retained read session has not '
                    'handed off')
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
