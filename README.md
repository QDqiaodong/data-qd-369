# Durable sample backfill

A recorder preserves raw unsigned 8-bit samples by channel and index even if transport delivers chunks late. `Capture.holes(channel, start, count)` returns missing half-open intervals. `Capture.window()` returns contiguous byte runs as well as holes, so zero is distinguishable from missing. A write session can record several chunks atomically. Identical overlaps are idempotent, and a differing overlap raises `SampleConflict` with its exact sample index. An exception leaving the write session rolls back the full batch. Read sessions keep one SQLite WAL snapshot across writer commits. Each read or write is capped at 65,536 samples.

Use Python 3.11 on POSIX with standard-library SQLite. The demo uses synthetic samples and a real short-lived writer. A process exit after staging a backfill preserves the original gap across reopening.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo prints missing interval `[102,104)`, fills two samples to get `ABCDEF`, and rejects a conflicting repeat at index 103.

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

## Acceptance scenario

`acceptance.py` reproduces the space and forensic acceptance: eight channels of 65,536 samples in a Linux local directory, a baseline measured from regular-file logical lengths after all connections close, two overlapping review views held across 24 alternating quarantine/correct rounds on one 32,768-sample segment, space checks after every operation and at both checkpoint pauses and SIGKILL-reopen points (counting directory files plus deleted files held by related processes, each inode once; the observed peak excess is about 1.4 MiB against the 6 MiB limit), plus the two kill/reopen checks and the old-view/fresh-view delivery assertions.

```sh
python3 -B acceptance.py                 # fresh workspace under /tmp
python3 -B acceptance.py /path/to/dir    # use an explicit empty local directory
```

The focused regression suite for the new behavior is `test_review_quarantine.py` (also collected by `python3 -B -m unittest -v`).
