"""End-to-end acceptance for dual-channel clock calibration and sample matching.

Reproduces the scenario from the task specification:

* a small window initially pairs left ticks 5 and 9 with right ticks 1 and 6
  (ten missing samples), yielding two pairs at tolerance 4;
* after the ten holes are backfilled, a fresh read session instead chooses
  right ticks 6 and 10, while a session opened before the backfill keeps
  pairing the original two;
* the right channel is recalibrated to ticks 4, 8 and 20 by a separate process
  that is killed at the durable ``clock_committed`` checkpoint; after reopen a
  fresh session pairs right ticks 4 and 8, while the original session still
  uses its entry-time clock and readings;
* the large 3,072-position window (samples repeating in groups of four, tick
  spacing 4, right one tick later) produces 1,536 pairs with total absolute
  tick distance 4,608 at both tolerance 4 and 128, and the Python heap peak of
  each ``match`` call stays at or below 3 MiB as measured by ``tracemalloc``.

Usage:
    python3 -B acceptance_clock.py [DATA_ROOT]
    python3 -B acceptance_clock.py calibrate <db> <channel> <segments-json>
"""
from pathlib import Path
import json
import os
import select
import subprocess
import sys
import tempfile
import tracemalloc

from capture_store import Capture, CaptureError

PROJECT = Path(__file__).resolve().parent
LEFT = 'left'
RIGHT = 'right'
MAX_TICK = (1 << 63) - 1
HEAP_BUDGET = 3 * 1024 * 1024
LARGE_WINDOW = 3072


class AcceptanceFailure(RuntimeError):
    pass


def log(msg):
    print(f'[clock] {msg}', flush=True)


def read_line(stream_fd, timeout=20.0):
    ready, _, _ = select.select([stream_fd], [], [], timeout)
    if not ready:
        raise AcceptanceFailure('timed out waiting for worker output')
    data = os.read(stream_fd, 4096)
    if not data:
        raise AcceptanceFailure('worker closed stdout early')
    return data.decode()


def spawn(cmd):
    return subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, cwd=str(PROJECT))


def hard_kill(child):
    child.kill()
    rc = child.wait(timeout=15)
    try:
        if child.stdin:
            child.stdin.close()
    except OSError:
        pass
    err = child.stderr.read().decode(errors='replace') if child.stderr else ''
    return rc, err


def calibrate_worker(db, channel, segments_json):
    store = Capture(db)
    segments = [tuple(seg) for seg in json.loads(segments_json)]

    def checkpoint(phase):
        if phase == 'clock_committed':
            sys.stdout.write('PAUSE clock_committed\n')
            sys.stdout.flush()
            # Block until the orchestrator kills us or closes stdin.
            os.read(sys.stdin.fileno(), 1)

    store.set_clock(channel, segments, checkpoint=checkpoint)
    sys.stdout.write('DONE set_clock\n')
    sys.stdout.flush()
    return 0


def small_scenario(db):
    store = Capture.initialize(db)
    # Left window [0,2): ticks 5 and 9, both sampled.
    with store.session(write=True) as edit:
        edit.record(LEFT, 0, b'\x10\x20')
        # Right window [0,12): only indices 0 (tick 1) and 1 (tick 6) sampled;
        # indices 2..11 are the ten missing samples.
        edit.record(RIGHT, 0, b'\x30\x40')
    store.set_clock(LEFT, [(0, 2, 5, 4)])
    # Two segments so index 2 carries tick 10 once it is backfilled.
    store.set_clock(RIGHT, [(0, 2, 1, 5), (2, 10, 10, 4)])

    # A read session opened first and held across every later change.
    with store.session() as original:
        first = original.match((LEFT, 0, 2), (RIGHT, 0, 12), 4)
        if len(first) != 2:
            raise AcceptanceFailure(f'expected two initial pairs, got {first}')
        if [(p[2], p[3]) for p in first] != [(5, 1), (9, 6)]:
            raise AcceptanceFailure(f'initial pairing wrong: {first}')
        log('initial match pairs left 5,9 with right 1,6 (ten holes)')

        # Backfill the ten right-side missing samples.
        with store.session(write=True) as edit:
            edit.record(RIGHT, 2, bytes(range(50, 60)))
        with Capture(db).session() as fresh_session:
            second = fresh_session.match((LEFT, 0, 2), (RIGHT, 0, 12), 4)
        if [(p[2], p[3]) for p in second] != [(5, 6), (9, 10)]:
            raise AcceptanceFailure(
                f'fresh session should choose right 6,10, got {second}')
        log('fresh session after backfill chooses right 6,10')

        # The already-open session still reports the original two pairs and
        # its entry-time readings.
        unchanged = original.match((LEFT, 0, 2), (RIGHT, 0, 12), 4)
        if unchanged != first:
            raise AcceptanceFailure(
                f'open session changed after backfill: {unchanged} != {first}')
        if original.window(RIGHT, 0, 12).holes != ((2, 12),):
            raise AcceptanceFailure('open session lost its frozen holes')
        log('open session keeps the original pairs and readings')

        # Recalibrate the right channel to ticks 4, 8, 20 in a separate
        # process, killed at the durable clock_committed checkpoint.
        segments = [(0, 1, 4, 1), (1, 1, 8, 1), (2, 1, 20, 1)]
        worker = spawn([sys.executable, '-B', str(PROJECT / 'acceptance_clock.py'),
                        'calibrate', str(db), RIGHT, json.dumps(segments)])
        try:
            line = read_line(worker.stdout.fileno())
            if 'PAUSE clock_committed' not in line:
                err = worker.stderr.read().decode(errors='replace')
                raise AcceptanceFailure(
                    f'worker did not reach clock_committed: {line!r} {err}')
            # Durable while paused: another connection already sees new ticks.
            with Capture(db).session() as probe:
                if probe.clock_at(RIGHT, 0) != 4 or probe.clock_at(RIGHT, 2) != 20:
                    raise AcceptanceFailure('new clock not durable at pause')
        finally:
            rc, err = hard_kill(worker)
        log(f'calibration process killed at clock_committed, exit={rc}')
        if err.strip():
            log(f'worker stderr: {err.strip()[:200]}')

        # Reopen: the committed calibration survives the hard kill.
        reopened = Capture(db)
        with reopened.session() as fresh:
            third = fresh.match((LEFT, 0, 2), (RIGHT, 0, 12), 4)
        if [(p[2], p[3]) for p in third] != [(5, 4), (9, 8)]:
            raise AcceptanceFailure(
                f'after reopen should pair right 4,8, got {third}')
        log('reopened session pairs left 5,9 with right 4,8')

        # The very first session still uses its original clock and readings.
        still_original = original.match((LEFT, 0, 2), (RIGHT, 0, 12), 4)
        if still_original != first:
            raise AcceptanceFailure(
                f'original session changed after recalibration: {still_original}')
        if original.clock_at(RIGHT, 1) != 6:
            raise AcceptanceFailure('original session lost its entry clock')
        log('original session still uses the first clock and readings')


def large_scenario(db):
    store = Capture.initialize(db)
    left_indices, right_indices = [], []
    left_values, right_values = bytearray(), bytearray()
    for i in range(LARGE_WINDOW):
        if i % 4 in (1, 2):
            left_indices.append(i)
            left_values.append((i * 7) & 0xFF)
        if i % 4 in (0, 1, 3):
            right_indices.append(i)
            right_values.append((i * 13) & 0xFF)

    def record_runs(channel, indices, values):
        run_start = None
        run = bytearray()
        for pos, idx in enumerate(indices):
            if run_start is None:
                run_start, run = idx, bytearray([values[pos]])
            elif idx == indices[pos - 1] + 1:
                run.append(values[pos])
            else:
                with store.session(write=True) as edit:
                    edit.record(channel, run_start, bytes(run))
                run_start, run = idx, bytearray([values[pos]])
        if run:
            with store.session(write=True) as edit:
                edit.record(channel, run_start, bytes(run))

    record_runs(LEFT, left_indices, left_values)
    record_runs(RIGHT, right_indices, right_values)
    store.set_clock(LEFT, [(0, LARGE_WINDOW, 0, 4)])
    store.set_clock(RIGHT, [(0, LARGE_WINDOW, 1, 4)])

    with store.session() as reader:
        for tolerance in (4, 128):
            tracemalloc.start()
            pairs = reader.match((LEFT, 0, LARGE_WINDOW),
                                 (RIGHT, 0, LARGE_WINDOW), tolerance)
            _current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            total = sum(abs(p[2] - p[3]) for p in pairs)
            log(f'large window tol={tolerance}: pairs={len(pairs)} '
                f'total_distance={total} peak={peak / 1024 / 1024:.3f} MiB')
            if len(pairs) != 1536:
                raise AcceptanceFailure(
                    f'expected 1536 pairs at tol {tolerance}, got {len(pairs)}')
            if total != 4608:
                raise AcceptanceFailure(
                    f'expected total distance 4608, got {total}')
            if peak > HEAP_BUDGET:
                raise AcceptanceFailure(
                    f'heap peak {peak} exceeds 3 MiB at tol {tolerance}')
            if [p[0] for p in pairs] != sorted(p[0] for p in pairs):
                raise AcceptanceFailure('result not ordered by left index')
            if any(not (0 <= p[4] <= 255 and 0 <= p[5] <= 255) for p in pairs):
                raise AcceptanceFailure('values outside the byte range')


def run(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    small_db = root / 'small.sqlite'
    large_db = root / 'large.sqlite'
    if small_db.exists() or large_db.exists():
        raise AcceptanceFailure(f'refusing to reuse non-empty root {root}')

    small_scenario(small_db)
    large_scenario(large_db)
    log('CLOCK/MATCH ACCEPTANCE PASS')
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == 'calibrate':
        try:
            return calibrate_worker(argv[2], argv[3], argv[4])
        except Exception:
            import traceback
            traceback.print_exc()
            return 2
    root = argv[1] if len(argv) > 1 else tempfile.mkdtemp(
        prefix='qd-clock-', dir='/tmp')
    try:
        return run(root)
    except AcceptanceFailure as exc:
        print(f'[clock] FAIL: {exc}', file=sys.stderr, flush=True)
        return 1
    except Exception:
        import traceback
        traceback.print_exc()
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
