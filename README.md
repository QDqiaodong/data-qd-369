# Durable sample backfill

A recorder preserves raw unsigned 8-bit samples by channel and index even if transport delivers chunks late. `Capture.holes(channel, start, count)` returns missing half-open intervals. `Capture.window()` returns contiguous byte runs as well as holes, so zero is distinguishable from missing. A write session can record several chunks atomically. Identical overlaps are idempotent, and a differing overlap raises `SampleConflict` with its exact sample index. An exception leaving the write session rolls back the full batch. Read sessions keep one SQLite WAL snapshot across writer commits. Each read or write is capped at 65,536 samples.

Use Python 3.11 on POSIX with standard-library SQLite. The demo uses synthetic samples and a real short-lived writer. A process exit after staging a backfill preserves the original gap across reopening.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo prints missing interval `[102,104)`, fills two samples to get `ABCDEF`, and rejects a conflicting repeat at index 103.

## In-place window compaction

A long-lived recorder keeps receiving late packets, so a library built from one row per sample is much larger than its 8-bit payload (8 channels × 65,536 bytes is 512 KiB of samples but about 8 MiB of SQLite rows). `Capture.compact_samples` compresses one legal window on the original database path while capture keeps running:

```python
store.compact_samples(channel, start, count, *, checkpoint=None)  # None
```

Channel and interval validation are exactly `window`'s (`valid_channel` + `bounds`, count ≤ 65,536) and a request touching a retired prefix raises `RetiredSample` at the first retired index. The window's bytes are folded atomically into a packed `sample_packed` extent — one byte per index plus an LSB-first presence bitmap, so a stored zero stays a real byte and a late gap stays a gap — and the migrated rows are removed from the legacy `sample` table in the same commit. Repeated or overlapping compactions merge into one coherent extent. Old databases written by the original schema open directly; the packed table is created lazily.

Compaction changes no logical value, hole, quarantine marker or clock mapping, and every existing entry point stays on the same contract across the converted range: `window`/`holes` merge legacy rows and packed extents, `session(write=True).record` checks overlaps against the merged view and routes fills into the extent bitmap (a same-value resend returns `0`; a differing overlap raises `SampleConflict` at the exact index and rolls the batch back; the return counts only newly filled bytes), `quarantine`/`correct` count and rewrite packed positions, `set_clock`/`match` join packed samples to the frozen clock, `archive_prefix` expands extents back into the original row-format archive byte for byte, and `retire_prefix` verifies against the merged view and trims extents crossing the retirement boundary.

Read sessions opened before a compaction keep their entry-time WAL snapshot (their `window()` still reports the original runs and gaps); sessions opened afterwards see the committed compacted state. The checkpoint is called with `"prepared"` only after the window's original samples and current gaps have been acquired and before the conversion commits anything; no write transaction or connection is held across the callback, so it may block indefinitely while another process completes an ordinary `session(write=True)` capture — even one filling a gap inside the prepared window. On release the final phase takes `BEGIN IMMEDIATE`, re-reads the current committed window and folds those pause-time writes into the extent. A process force-killed at the pause (or anywhere before the atomic commit) leaves the previous layout usable on the original path, with all committed capture writes intact, and the same window can be compacted again.

After compaction, `reclaim()` still rewrites the database in place once every original read session in the process has closed, returning the freed row pages to the filesystem. The disk acceptance compacts eight `waveform_input_00`..`07` channels over `[0,65536)` after 49,152 preloaded samples, fills the remaining 16,384 by ordinary capture, calls `reclaim()`, reads all 65,536 bytes per channel back, and measures the on-line directory's regular-file logical total (database, WAL and auxiliaries) at about 0.6 MiB, under the 2 MiB limit, with every persistent file inside that directory.

```sh
python3 -B acceptance_compact.py                 # fresh workspace under /tmp
python3 -B acceptance_compact.py /path/to/dir     # use an explicit empty local directory
```

The focused regression suite is `test_compact_samples.py` (also collected by `python3 -B -m unittest -v`); it includes the SIGKILL-at-`prepared` plus independent backfill process, the conflict/suffix sequence, snapshot and threading checks, and the quarantine/clock/archive/retire compatibility fixture.

## Protected packed windows and local repair

Equal-length damage to a compacted extent — a flipped sample byte or a flipped presence bit — is otherwise invisible to SQLite: the library still opens, but `window()` could report the wrong byte as a reading or a flipped bit as a missing sample, and `record()` would then accept a rewrite built on that mistake. A protection window makes that damage detectable and locally recoverable.

```python
store.compact_samples(channel, start, count, *, protect=True)
store.repair_samples(channel, start, count, *, checkpoint=None)  # recovered tile count
```

`protect=True` is a keyword-only option of `compact_samples` (it defaults to `False`, so old callers and old databases behave exactly as before). Each channel keeps at most one protected window: the start and the length must both be multiples of 512 positions, and the window keeps this original interval upper bound. Re-enabling the exact same range is idempotent; an unaligned request or a different range while one is already protected raises `CaptureError` and leaves the existing protection untouched. A window is judged independently per 512-position tile. Protection is committed durably, so later ordinary compactions, backfills, quarantine corrections and retirement can neither remove it nor make an unrepaired corruption trustworthy; retirement trims the window to its surviving online tiles, which stay protected.

When protection is enabled each tile is stored as its own tile-aligned `sample_packed` extent, mirrored by a confirmed row in `sample_evidence` holding that tile's last committed bytes and presence bitmap. Every later confirmed change to a protected tile (a true-gap fill or a correction) updates its evidence in the same transaction. If a tile's packed bytes or presence bitmap are changed with an equal-length edit while the database structure, the other tiles and the evidence stay intact, any request touching that tile raises `PackedDamage` (a `CaptureError` subclass whose `.start` is the beginning of the first damaged tile the request touches). `window()`, `holes()`, clock matching, review windows and on-line archiving never hand out the corrupted reading or the phantom gap, and `record()` rejects a write that touches the damaged tile as a whole — even when the payload equals the corrupted bytes — while healthy tiles of the same window keep the ordinary same-value resend, differing-value conflict and true-gap fill rules. A read session opened before the corruption keeps its entry-time WAL snapshot and never reaches the damaged rows.

`repair_samples(channel, start, count)` uses the same channel, interval and retirement validation as `window()`. It returns the number of tiles the request touched that were actually restored (`0` when nothing is damaged); restoring a tile restores its full 512 positions, including any part outside the request that is still online, to the last confirmed bytes and real gaps. If the evidence cannot confirm a tile's original content (for example the evidence row is missing), it raises `PackedDamage` and changes no sample. `checkpoint('repair_prepared')` fires after the repair basis is gathered and before anything is committed; while it is paused an independent capture process can fill and commit healthy tiles. A process force-killed at that pause leaves damaged tiles still refused and every healthy backfill intact, and a later successful repair never withdraws a fill confirmed before or during the pause and never changes quarantine markers or the clock.

The focused regression suite is `test_packed_protection.py` and the end-to-end scenarios (including a SIGKILL at the first `repair_prepared` and the 4 MiB disk budget) live in `acceptance_protect.py`, both collected by `python3 -B -m unittest -v`.

```sh
python3 -B acceptance_protect.py                 # fresh workspace under /tmp
python3 -B acceptance_protect.py /path/to/dir     # use an explicit empty local directory
```

## Quarantine, correction and review delivery

A segment judged to use the wrong calibration is quarantined by exact index range and later corrected at the same indices. Quarantine state is separate from the raw sample table: the original `window()`/`holes()` and long-lived read sessions keep reporting the stored bytes and the real gaps, so forensic reads never rewrite history.

```python
store.quarantine(channel, start, count)          # None; whole range present and unquarantined
store.correct(channel, start, data, *,          # None; every covered index must be quarantined
              checkpoint=None)                   # bytes may equal the old bytes; lifts the range
```

Both calls validate channel, interval and `bytes` exactly like `record`. A failed check raises `CaptureError` (or a subclass) and leaves samples and quarantine state unchanged. Ordinary `record` keeps the original overlap rules over quarantined samples: a same-value resend returns `0` and never lifts quarantine.

`checkpoint(phase)` observes the commit boundary inside `correct`: it is called with `"before_commit"` after the replacement/delete are staged but before commit (other readers still see the old bytes and quarantine), and with `"after_commit"` once the correction is durable and readable while the call has not returned. A callback may block; readers and review views on other connections continue because the database runs in WAL mode. Killing the process at either pause and reopening preserves the committed side of the boundary (rollback at `before_commit`, durable correction at `after_commit`) and never loses an earlier committed quarantine.

Auditors open frozen review views with a context manager; at most two views may be held per database path, and a third entry raises `CaptureError`. A view is only usable inside its context.

```python
with store.review(channel, start, count) as view:
    frozen = view.window()          # Window fixed at entry, including quarantined original bytes
    payload = view.release(start, count)   # bytes from the frozen view, for a legal sub-range
```

`release` accepts only a legal sub-interval of the entered window. It raises `ReleaseBlocked` (a `CaptureError` subclass) with `.index` set to the first blocked absolute index when any covered position was missing or quarantined at entry, or was quarantined at any time between entry and the delivery judgment. Quarantine history is append-only, so correcting the segment back to identical bytes does not reopen an old view. Isolation of other channels or disjoint ranges does not block a release. After the old views close, a fresh `review` releases the current (corrected, unquarantined) readings.

Old databases created by the original schema open directly: the quarantine tables and event log are created lazily (and by `Capture.initialize` for new databases).

## Prefix archiving, retirement and disk reclamation

Once a segment has been handed to the field, its on-line storage can be retired against a standalone sample archive. The archive is itself a single SQLite file that can be read without the on-line library, and only an archive whose prefix still matches the live bytes is allowed to retire anything.

```python
store.archive_prefix({'ch0': 57344, 'ch1': 57344}, 'archives/run.sqlite')  # None
window = Capture.archived_window('archives/run.sqlite', 'ch0', 0, 4096)   # Window
```

`archive_prefix(cuts, destination)` takes a mapping of 1 to 8 channel names to an exclusive prefix end. Each prefix starts at the channel's current on-line lower bound (initially zero); its length stays within the 65,536 window cap, and the destination must be a local path that does not exist yet. Raw samples, real holes and quarantine markers are fixed under one read viewpoint in a single transaction, so quarantined values are saved as their original bytes. The result is one plain database file in another directory. `archived_window(destination, channel, start, count)` is a class method that reconstructs an original-format `Window` from the archive alone; a missing archive, an out-of-range request, or a malformed file raises `CaptureError`.

```python
store.retire_prefix('archives/run.sqlite')                    # None
store.retire_prefix('archives/run.sqlite', checkpoint=cb)     # cb('retired') pauses
store.reclaim(checkpoint=cb)                                  # cb('reclaimed') pauses
```

`retire_prefix` only succeeds when every archived prefix still begins at the channel's current lower bound and the current raw bytes and quarantine markers match the archive byte for byte. If the field's older copy still contains a hole that has since been backfilled (or any channel changed), the whole request raises `CaptureError` and no lower bound moves. On success the new lower bounds and the removal of the retired rows commit atomically, are enforced on reopen, and `checkpoint('retired')` pauses once that state is durable but before the call returns. A process killed at that pause leaves the retirement and the archive fully intact.

After retirement, read sessions already open keep their original viewpoint. Newly opened `window`, `holes`, `review`, `record`, `quarantine` and `correct` requests that include any retired position fail wholesale with `RetiredSample` (a `CaptureError` subclass); `.index` is the first retired position in the request. Requests that never touch the boundary behave exactly as before, including writes of late packets to live indices. A late packet that straddles the boundary is rejected as a whole.

`reclaim()` returns the retired data's on-line disk space to the filesystem once every original read session in the process has closed (it raises `CaptureError` otherwise). It rewrites the database in place, so the path and inode stay valid and idle connections keep working; it is safe to rerun. `checkpoint('reclaimed')` fires after the space has been handed back and before the call returns, and a capture write can still finish while the callback is paused. Killing the process there survives reopen: current samples, quarantine and lower bounds remain usable and the reclaim can simply be redone. The store always reopens from its original path.

## Retained analysis sessions and handoff

A forensic analyst reviews dozens of waveforms at once, so a single `Capture.session()` may stay open for a few hours. A retained session declares exactly the windows it needs, freezes them at entry, and then stops pinning the library's WAL — letting a capture machine keep confirming late packets while the analyst stays on screen.

```python
with store.session(retain=[(channel, start, count), ...]) as view:   # 1..32 windows
    view.window(...), view.clock_at(...), view.match(...)
    view.handoff(checkpoint=None)                                 # None; repeatable
```

`retain` is a keyword-only alternative to `write=False`; it accepts 1 to 32 `(channel, start, count)` triples with exactly `window()`'s parameter rules (`valid_channel` + `bounds`, count ≤ 65,536), and windows of the same channel must not overlap. At most one retained session may be open per database path at a time. Entering it fixes one read point. Its `window()`, `clock_at()` and `match()` accept only queries whose whole range falls inside a declared window (each sub-window of a declared window is legal), and raise `CaptureError` otherwise; retirement and packed damage are reported by the same rules as at the entry point. A true stored zero stays a reading, and real gaps stay gaps.

Each retained session materializes only its declared windows, stores them in one file-backed SQLite *analysis workspace* next to the library (never in Python memory), and closes its library snapshot connection once that copy is complete. It therefore no longer pins the WAL. `view.handoff(checkpoint=None)` returns `None` (repeatable) and drops the session's claim on `reclaim()`, after which the original object still serves the entry bytes, true gaps, ticks and retirement boundary on its first read of any declared window or position. `reclaim()` refuses while a retained session exists that has not handed off, but succeeds with a handed-off one even though it stays open; the analysis workspace is released only when the retained session closes, and a closed session cannot be used again.

`checkpoint('handoff_pending')` pauses a handoff before the claim is dropped, so a separate process's budgeted backfill can confirm while it pauses. If the callback raises, the exception propagates and the old session keeps reading and can retry the handoff.

## WAL-limited backfill

The capture machine confirms late packets one at a time within an explicit WAL budget:

```python
store.record_limited(channel, start, data, *, wal_limit)   # newly filled byte count
```

`wal_limit` is an integer number of bytes between 128 KiB and 16 MiB. Parameter, conflict and retirement validation, and the resulting samples, are exactly `record()`'s; success is durably committed to the original library and returns the number of newly filled bytes. At no point may the commit grow the WAL file's logical length past the budget. When the packet does not fit, `WalSpaceError` (a `CaptureError` subclass) is raised, the whole packet is rolled back with no sample left behind, and every earlier confirmation stays valid. If the WAL is already over the limit at entry the packet is refused without growing it. A refused packet may be resent unchanged, and a packet that fits is never refused merely because a retained analysis session is open. Ordinary unlimited `record()` remains available, and its WAL growth is never retroactively charged to already-confirmed limited packets.

The acceptance script `acceptance_retain.py` reproduces the end-to-end behavior with incompressible samples: 32 channels each declaring one 65,536-position compacted window plus 12 channels of 65,536 uncompressed library samples that are not declared, a separate analysis process whose Python heap peak grows by about 0.3 MiB (< 768 KiB) and RSS by about 0.5 MiB (< 6 MiB) from entry to handoff, and one shared local directory whose regular-file logical total (including held deleted files) rises by about 2.3 MiB (< 3 MiB). It backfills a declared gap and recalibrates another position before handoff, holds an extra old read session so a budgeted packet is refused whole and remains absent, then closes that session and lets `reclaim()` empty the WAL while the handed-off analyst stays open — after which the same packet with the same budget succeeds and reopens from the original path. The analyst's first read still shows the original gap, the original true zero and the original calibration, while the current read session shows the confirmed backfill and new calibration.

```sh
python3 -B acceptance_retain.py                 # fresh workspace under /tmp
python3 -B acceptance_retain.py /path/to/dir     # use an explicit empty local directory
```

The focused regression suite is `test_retain_handoff.py` (also collected by `python3 -B -m unittest -v`).

## Dual-channel clock calibration and sample matching

Each channel can carry its own clock calibration mapping stored sample indices to a unified clock tick. The calibration is durable, independent of whether a position actually holds a sample, and is frozen per read session.

```python
store.set_clock(channel, segments, *, checkpoint=None)   # None; whole-channel replace
```

`segments` is a list/tuple of one to 64 `(start, count, tick, period)` tuples. `tick` is the unified-clock tick of the first position (a non-negative integer) and `period` the positive integer tick difference between adjacent positions; the last position's tick must not exceed 2⁶³−1. Segments must be index-sorted and non-overlapping, and the ticks of every calibrated position in index order must be strictly increasing (uncalibrated gaps between segments are allowed). Every illegal payload raises `CaptureError` before any write, so the previous calibration stays intact. The replacement commits atomically and survives reopening. `checkpoint('clock_committed')` fires once the new calibration is durable but before the call returns, so a process force-killed there leaves the committed calibration in place.

Original read sessions expose two more readers:

```python
with store.session() as view:
    view.clock_at(channel, index)          # tick at one position, or None
    view.match((left_channel, start, count),
               (right_channel, start, count), tolerance)
```

`clock_at` answers from the calibration alone, even where no sample was captured, and still raises `RetiredSample` for a retired position. `match` takes two distinct channels, each a 1..4,096-position window, plus a non-negative absolute-tick-difference `tolerance` (up to 2⁶³−1). Only positions that carry both a stored byte and a calibrated tick participate; quarantined bytes are used for drift analysis like any other raw value. Every position joins at most one pair, both sides stay strictly index-increasing, and each pair's tick difference stays within the tolerance. The result first maximizes the pair count and then minimizes the sum of absolute tick differences (any optimum is acceptable on a remaining tie), returning a tuple ordered by left index of `(left_index, right_index, left_tick, right_tick, left_value, right_value)`, or `()` when nothing pairs. The clock and samples a session sees are fixed at entry, so backfills and recalibrations from other processes never change an open session's pairing.

## Clock/match acceptance scenario

`acceptance_clock.py` reproduces the end-to-end behavior: an initial two-pair match over ten missing samples, a fresh session that re-pairs after the holes are backfilled while an already-open session keeps its original pairs, a separate calibration process killed at the durable `clock_committed` checkpoint whose new clock is then used after reopen (the original session still using its entry clock), and the 3,072-position window producing 1,536 pairs with total tick distance 4,608 at both tolerance 4 and 128. Each large `match` call's Python heap peak, measured with `tracemalloc` across the full call including its result, stays at or below 3 MiB (the observed peaks are about 0.8–1.7 MiB).

```sh
python3 -B acceptance_clock.py                 # fresh workspace under /tmp
python3 -B acceptance_clock.py /path/to/dir    # use an explicit empty local directory
```

The focused regression suite is `test_clock_match.py` (also collected by `python3 -B -m unittest -v`).

## Retirement acceptance scenario

`acceptance_retire.py` reproduces the end-to-end retirement acceptance: eight channels of 65,536 samples with the first position of one channel missing, an archive of the first 57,344 positions, backfilling the hole so the earlier archive fails retirement as a whole, then a fresh archive that retires the prefixes. A separate long-lived read process keeps its pre-retirement viewpoint while a maintenance process is killed at the `retired` pause; a live write still completes and a boundary-straddling late packet is rejected. After reopen, a reclaim process is killed twice at the `reclaimed` pause; including deleted regular files still held open by related processes, the on-line directory's regular-file logical total stays at or below 40% of the pre-archive baseline (the observed result is about 12%), while the archive in the other directory remains independently readable.

```sh
python3 -B acceptance_retire.py                 # fresh workspace under /tmp
python3 -B acceptance_retire.py /path/to/dir    # use an explicit empty local directory
```

The focused regression suite for this behavior is `test_archive_retire.py` (also collected by `python3 -B -m unittest -v`).

## Acceptance scenario

`acceptance.py` reproduces the space and forensic acceptance: eight channels of 65,536 samples in a Linux local directory, a baseline measured from regular-file logical lengths after all connections close, two overlapping review views held across 24 alternating quarantine/correct rounds on one 32,768-sample segment, space checks after every operation and at both checkpoint pauses and SIGKILL-reopen points (counting directory files plus deleted files held by related processes, each inode once; the observed peak excess is about 1.4 MiB against the 6 MiB limit), plus the two kill/reopen checks and the old-view/fresh-view delivery assertions.

```sh
python3 -B acceptance.py                 # fresh workspace under /tmp
python3 -B acceptance.py /path/to/dir    # use an explicit empty local directory
```

The focused regression suite for the new behavior is `test_review_quarantine.py` (also collected by `python3 -B -m unittest -v`).
