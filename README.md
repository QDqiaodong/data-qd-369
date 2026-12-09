# Durable sample backfill

A recorder preserves raw unsigned 8-bit samples by channel and index even if transport delivers chunks late. `Capture.holes(channel, start, count)` returns missing half-open intervals. `Capture.window()` returns contiguous byte runs as well as holes, so zero is distinguishable from missing. A write session can record several chunks atomically. Identical overlaps are idempotent, and a differing overlap raises `SampleConflict` with its exact sample index. An exception leaving the write session rolls back the full batch. Read sessions keep one SQLite WAL snapshot across writer commits. Each read or write is capped at 65,536 samples.

Use Python 3.11 on POSIX with standard-library SQLite. The demo uses synthetic samples and a real short-lived writer. A process exit after staging a backfill preserves the original gap across reopening.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo prints missing interval `[102,104)`, fills two samples to get `ABCDEF`, and rejects a conflicting repeat at index 103.
