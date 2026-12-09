"""End-to-end acceptance for archived sample retirement and space reclamation.

Reproduces the scenario from the task specification:

* eight channels of 65,536 samples, with the first position of one channel
  initially missing;
* an archive of the first 57,344 positions of every channel;
* backfilling the missing sample makes the earlier archive fail retirement as
  a whole, while a fresh archive retires the prefixes;
* an original read session (a separate long-lived process) keeps its original
  viewpoint across a maintenance process killed at the ``retired`` pause;
* at that pause an online write to live indices still completes and a late
  packet crossing the retirement boundary is rejected wholesale;
* after the maintenance process is killed, the store reopens from the original
  path with its boundaries, live data, quarantine and lower bounds intact;
* ``reclaim()`` (a second maintenance process), killed twice at the
  ``reclaimed`` pause, keeps the on-line regular-file logical total at or below
  40% of the pre-archive baseline, counting deleted regular files still held
  open by related processes; the archive living in a separate directory is not
  counted.

Usage:
    python3 -B acceptance_retire.py [DATA_ROOT]
    python3 -B acceptance_retire.py maintenance <db> <archive> <phase>
    python3 -B acceptance_retire.py reader <db> <channel> <start> <count>
"""
from contextlib import closing
from pathlib import Path
import os
import select
import sqlite3
import subprocess
import sys
import tempfile
import time

from capture_store import Capture, CaptureError, RetiredSample, Window

PROJECT = Path(__file__).resolve().parent
CHANNELS = [f'ch{i}' for i in range(8)]
SAMPLES_PER_CHANNEL = 65536
RETIRE_COUNT = 57344
HOLE_CHANNEL = CHANNELS[0]
SPACE_RATIO = 0.40


class AcceptanceFailure(RuntimeError):
    pass


def log(msg):
    print(f'[retire] {msg}', flush=True)


def measure_directory(root, pids=()):
    """Logical bytes of regular files under root plus held deleted/open files.

    Deduplicated by (device, inode), so a database file seen both in the
    directory walk and via a process fd is counted once.
    """
    import stat as stat_mod
    seen: dict[tuple[int, int], int] = {}
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if stat_mod.S_ISREG(st.st_mode):
                seen.setdefault((st.st_dev, st.st_ino), st.st_size)
    for pid in pids:
        fd_dir = f'/proc/{pid}/fd'
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                st = os.stat(f'{fd_dir}/{fd}')
            except OSError:
                continue
            if stat_mod.S_ISREG(st.st_mode):
                seen.setdefault((st.st_dev, st.st_ino), st.st_size)
    return sum(seen.values()), len(seen)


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


def await_line(child, needle):
    chunk = read_line(child.stdout.fileno())
    if needle not in chunk:
        err = child.stderr.read().decode(errors='replace') if child.stderr else ''
        child.kill()
        child.wait(timeout=10)
        raise AcceptanceFailure(f'expected {needle!r}, got {chunk!r}; stderr={err}')
    return chunk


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


# --------------------------------------------------------------------------
# Worker entry points
# --------------------------------------------------------------------------

def maintenance_worker(db, archive, phase):
    store = Capture(db)

    def checkpoint(ph):
        if ph == phase:
            sys.stdout.write(f'PAUSE {ph}\n')
            sys.stdout.flush()
            # Block until the orchestrator kills us or closes stdin.
            os.read(sys.stdin.fileno(), 1)

    store.retire_prefix(archive, checkpoint=checkpoint)
    sys.stdout.write('DONE retired\n')
    sys.stdout.flush()
    return 0


def reclaim_worker(db, phase):
    store = Capture(db)

    def checkpoint(ph):
        if ph == phase:
            sys.stdout.write(f'PAUSE {ph}\n')
            sys.stdout.flush()
            os.read(sys.stdin.fileno(), 1)

    store.reclaim(checkpoint=checkpoint)
    sys.stdout.write('DONE reclaimed\n')
    sys.stdout.flush()
    return 0


def reader_worker(db, channel, start, count):
    """Long-lived original read session serving its frozen viewpoint."""
    store = Capture(db)
    with store.session() as view:
        window = view.window(channel, start, count)
        # Report the run/hole shape and a checksum of the raw bytes.
        total = sum(len(blob) for _, blob in window.runs)
        checksum = sum(b for _, blob in window.runs for b in blob) & 0xFFFFFFFF
        sys.stdout.write(
            f'READY holes={list(window.holes)} bytes={total} sum={checksum}\n')
        sys.stdout.flush()
        # Keep the snapshot open until told to stop or stdin closes.
        while True:
            line = sys.stdin.readline()
            if not line:
                break
            command = line.strip()
            if command == 'window':
                again = view.window(channel, start, count)
                total2 = sum(len(blob) for _, blob in again.runs)
                sum2 = sum(b for _, blob in again.runs for b in blob) & 0xFFFFFFFF
                sys.stdout.write(f'WINDOW holes={list(again.holes)} '
                                 f'bytes={total2} sum={sum2}\n')
                sys.stdout.flush()
            elif command == 'stop':
                break
    return 0


def worker_main(argv):
    role = argv[0]
    if role == 'maintenance':
        _, db, archive, phase = argv
        return maintenance_worker(db, archive, phase)
    if role == 'reclaim':
        _, db, phase = argv
        return reclaim_worker(db, phase)
    if role == 'reader':
        _, db, channel, start_s, count_s = argv
        return reader_worker(db, channel, int(start_s), int(count_s))
    raise AcceptanceFailure(f'unknown worker role {role}')


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def run(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    online = root / 'online'
    archive_dir = root / 'archives'
    online.mkdir(exist_ok=True)
    archive_dir.mkdir(exist_ok=True)
    db = online / 'capture.sqlite'
    if db.exists():
        raise AcceptanceFailure(f'refusing to reuse non-empty root {root}')

    log(f'preloading {len(CHANNELS)} channels x {SAMPLES_PER_CHANNEL} samples')
    store = Capture.initialize(db)
    patterns = {}
    for ci, channel in enumerate(CHANNELS):
        pattern = bytes((i * 37 + ci * 13 + 11) & 0xFF
                        for i in range(SAMPLES_PER_CHANNEL))
        patterns[channel] = pattern
        if channel == HOLE_CHANNEL:
            # First position is temporarily missing.
            with store.session(write=True) as edit:
                edit.record(channel, 1, pattern[1:])
        else:
            with store.session(write=True) as edit:
                edit.record(channel, 0, pattern)

    # One quarantined segment inside the to-be-archived prefix proves the
    # archive keeps its original raw bytes and quarantine markers; a second one
    # in the live region must survive retirement and reclamation online.
    store.quarantine(CHANNELS[1], 1000, 256)
    store.quarantine(CHANNELS[1], 60000, 256)

    def db_quarantine(channel, start, count):
        return sqlite3.connect(db).execute(
            'SELECT COUNT(*) FROM quarantine WHERE channel=? AND idx>=? AND idx<?',
            (channel, start, start + count)).fetchone()[0]

    # Baseline after every connection has closed.
    time.sleep(0.2)
    baseline, base_inodes = measure_directory(online)
    budget = int(baseline * SPACE_RATIO)
    log(f'baseline={baseline} ({baseline / 1024 / 1024:.3f} MiB), '
        f'40% budget={budget}, inodes={base_inodes}')

    cuts = {channel: RETIRE_COUNT for channel in CHANNELS}

    # 1) First archive while the hole still exists.
    stale_archive = archive_dir / 'stale.sqlite'
    assert store.archive_prefix(cuts, stale_archive) is None
    stale_window = Capture.archived_window(
        stale_archive, HOLE_CHANNEL, 0, 16)
    if stale_window.holes != ((0, 1),):
        raise AcceptanceFailure('stale archive did not preserve the hole')
    log('stale archive preserves the missing first position')

    # Archive is a single standalone file readable without the online library.
    if sorted(p.name for p in archive_dir.iterdir()) != ['stale.sqlite']:
        raise AcceptanceFailure('archive must be one plain file')

    # 2) Backfill the missing sample; old archive must now fail wholesale.
    with store.session(write=True) as edit:
        edit.record(HOLE_CHANNEL, 0, patterns[HOLE_CHANNEL][0:1])
    if store.holes(HOLE_CHANNEL, 0, 8) != ():
        raise AcceptanceFailure('backfill did not close the hole')
    before = dict(sqlite3.connect(db).execute(
        'SELECT channel, lower_bound FROM retired_prefix').fetchall())
    try:
        store.retire_prefix(stale_archive)
    except CaptureError as exc:
        log(f'stale archive rejected as a whole: {exc}')
    else:
        raise AcceptanceFailure('stale archive was allowed to retire')
    after = dict(sqlite3.connect(db).execute(
        'SELECT channel, lower_bound FROM retired_prefix').fetchall())
    if before != after or before:
        raise AcceptanceFailure(f'lower bounds changed on failed retire: {after}')

    # 3) Fresh archive from the now-complete online data.
    fresh_archive = archive_dir / 'fresh.sqlite'
    assert store.archive_prefix(cuts, fresh_archive) is None
    fresh_window = Capture.archived_window(
        fresh_archive, HOLE_CHANNEL, 0, RETIRE_COUNT)
    if fresh_window.holes or sum(len(b) for _, b in fresh_window.runs) != RETIRE_COUNT:
        raise AcceptanceFailure('fresh archive does not cover the full prefix')
    # Quarantined bytes are stored as their original raw bytes.
    q_window = Capture.archived_window(
        fresh_archive, CHANNELS[1], 1000, 256)
    if q_window.runs[0][1] != patterns[CHANNELS[1]][1000:1256]:
        raise AcceptanceFailure('archive lost quarantined original bytes')
    # The quarantine marker itself is fixed in the archive.
    with closing(sqlite3.connect(str(fresh_archive))) as arc_conn:
        arc_q = arc_conn.execute(
            'SELECT COUNT(*) FROM quarantine WHERE channel=? AND idx>=? AND idx<?',
            (CHANNELS[1], 1000, 1256)).fetchone()[0]
    if arc_q != 256:
        raise AcceptanceFailure(f'archive lost quarantine markers: {arc_q}')
    log('fresh archive captures complete prefixes and quarantined raw bytes')

    # 4) Original read session in a separate, long-lived process.
    reader = spawn([sys.executable, '-B', str(PROJECT / 'acceptance_retire.py'),
                    'reader', str(db), HOLE_CHANNEL, '0', str(SAMPLES_PER_CHANNEL)])
    try:
        ready = await_line(reader, 'READY')
        if f'holes=[] bytes={SAMPLES_PER_CHANNEL}' not in ready:
            raise AcceptanceFailure(f'original reader unexpected state: {ready}')
        log('original read session opened and pinned its viewpoint')

        # 5) Maintenance process retired, paused at the durable checkpoint.
        maintenance = spawn([
            sys.executable, '-B', str(PROJECT / 'acceptance_retire.py'),
            'maintenance', str(db), str(fresh_archive), 'retired'])
        try:
            await_line(maintenance, 'PAUSE retired')
            log('maintenance paused at retired (lower bounds already durable)')

            # Lower bounds are already persisted even though the call has not
            # returned.
            durables = dict(sqlite3.connect(db).execute(
                'SELECT channel, lower_bound FROM retired_prefix').fetchall())
            if durables != {c: RETIRE_COUNT for c in CHANNELS}:
                raise AcceptanceFailure(f'durable bounds wrong at pause: {durables}')

            # An online write to un-retired indices still completes.
            tail = bytes([0xA5]) * 32
            with store.session(write=True) as edit:
                added = edit.record(HOLE_CHANNEL, SAMPLES_PER_CHANNEL, tail)
            if added != 32:
                raise AcceptanceFailure('live write during pause did not complete')
            log('online write to live indices completes during retired pause')

            # A late packet crossing the boundary is rejected as a whole,
            # naming the first retired position.
            try:
                with store.session(write=True) as edit:
                    edit.record(HOLE_CHANNEL, RETIRE_COUNT - 8, bytes([0x33]) * 16)
            except RetiredSample as exc:
                if exc.index != RETIRE_COUNT - 8:
                    raise AcceptanceFailure(
                        f'cross-boundary rejection index {exc.index}')
                log(f'cross-boundary late packet rejected at {exc.index}')
            else:
                raise AcceptanceFailure('cross-boundary packet was accepted')

            # New reads/reviews touching the retired prefix are rejected.
            for label, call in (
                ('window', lambda: store.window(HOLE_CHANNEL, 0, 4)),
                ('holes', lambda: store.holes(HOLE_CHANNEL, RETIRE_COUNT - 1, 2)),
                ('review', lambda: store.review(HOLE_CHANNEL, 0, 1).__enter__()),
            ):
                try:
                    call()
                except RetiredSample as exc:
                    pass
                else:
                    raise AcceptanceFailure(f'{label} touched retired prefix')
            # Reads entirely in the live region keep working.
            live = store.window(HOLE_CHANNEL, SAMPLES_PER_CHANNEL, 32)
            if live.runs[0][1] != tail:
                raise AcceptanceFailure('live region read changed during pause')

            # The original reader still reports the pre-retirement viewpoint,
            # including the bytes that have since been retired online.
            reader.stdin.write(b'window\n')
            reader.stdin.flush()
            held = await_line(reader, 'WINDOW')
            if f'holes=[] bytes={SAMPLES_PER_CHANNEL}' not in held:
                raise AcceptanceFailure(f'old reader lost its snapshot: {held}')
            log('original read session still reads pre-retirement bytes')
        finally:
            rc, err = hard_kill(maintenance)
        log(f'maintenance process killed at retired pause, exit={rc}')
        if err.strip():
            log(f'maintenance stderr: {err.strip()[:200]}')

        # 6) Reopen from the original entry path after the hard kill.
        reopened = Capture(db)
        durables = dict(sqlite3.connect(db).execute(
            'SELECT channel, lower_bound FROM retired_prefix').fetchall())
        if durables != {c: RETIRE_COUNT for c in CHANNELS}:
            raise AcceptanceFailure(f'bounds lost after kill/reopen: {durables}')
        # Live data, quarantine (in the non-retired region) and boundaries are
        # all usable.
        if reopened.window(HOLE_CHANNEL, SAMPLES_PER_CHANNEL, 32).runs[0][1] != tail:
            raise AcceptanceFailure('live tail lost after reopen')
        q_count = db_quarantine(CHANNELS[1], 60000, 256)
        if q_count != 256:
            raise AcceptanceFailure(
                f'live-region quarantine lost after reopen: {q_count}')
        # The retired region's quarantine markers retired with its data.
        if db_quarantine(CHANNELS[1], 1000, 256) != 0:
            raise AcceptanceFailure('retired quarantine markers were not removed')
        with reopened.session(write=True) as edit:
            edit.record(CHANNELS[3], SAMPLES_PER_CHANNEL + 64, b'zz')
        try:
            reopened.window(HOLE_CHANNEL, 0, 1)
        except RetiredSample:
            pass
        else:
            raise AcceptanceFailure('retired boundary not enforced after reopen')
        log('reopen from original path: bounds, live data, quarantine intact')

        # The original reader process still serves the archived viewpoint.
        reader.stdin.write(b'window\n')
        reader.stdin.flush()
        held = await_line(reader, 'WINDOW')
        if f'holes=[] bytes={SAMPLES_PER_CHANNEL}' not in held:
            raise AcceptanceFailure(f'old reader changed after reopen: {held}')
        log('original reader still holds its snapshot after maintenance kill/reopen')
    finally:
        reader.stdin.write(b'stop\n')
        reader.stdin.flush()
        reader.wait(timeout=10)

    # 7) Reclaim in a separate process; two hard stops at the reclaimed pause.
    def check_space(point, pids=()):
        total, inodes = measure_directory(online, pids)
        ratio = total / baseline if baseline else 0.0
        log(f'{point}: total={total} ({total / 1024 / 1024:.3f} MiB) '
            f'ratio={ratio:.3f} inodes={inodes}')
        if total > budget:
            listing = sorted((p.name, p.stat().st_size)
                             for p in online.rglob('*') if p.is_file())
            raise AcceptanceFailure(
                f'space over 40% at {point}: total={total} budget={budget} '
                f'files={listing}')
        return total

    for attempt in (1, 2):
        reclaim = spawn([
            sys.executable, '-B', str(PROJECT / 'acceptance_retire.py'),
            'reclaim', str(db), 'reclaimed'])
        try:
            await_line(reclaim, 'PAUSE reclaimed')
            # A capture write can still finish while the callback is paused.
            with Capture(db).session(write=True) as edit:
                edit.record(CHANNELS[4], SAMPLES_PER_CHANNEL + 128 + attempt * 8,
                            bytes([attempt]) * 4)
            check_space(f'reclaim attempt {attempt} at reclaimed pause',
                        pids=[reclaim.pid])
        finally:
            rc, err = hard_kill(reclaim)
        log(f'reclaim process {attempt} killed at reclaimed pause, exit={rc}')
        if err.strip():
            log(f'reclaim stderr: {err.strip()[:200]}')
        # Before reopening, the space bound must still hold (deleted held
        # files included).
        check_space(f'reclaim attempt {attempt} after kill, before reopen')

        # Reopen and prove the store is fully usable and reclaim can be redone.
        again = Capture(db)
        durables = dict(sqlite3.connect(db).execute(
            'SELECT channel, lower_bound FROM retired_prefix').fetchall())
        if durables != {c: RETIRE_COUNT for c in CHANNELS}:
            raise AcceptanceFailure(f'bounds lost after reclaim kill: {durables}')
        if again.window(HOLE_CHANNEL, SAMPLES_PER_CHANNEL, 32).runs[0][1] != tail:
            raise AcceptanceFailure('live tail lost after reclaim kill')
        try:
            again.window(HOLE_CHANNEL, 0, 1)
        except RetiredSample:
            pass
        else:
            raise AcceptanceFailure('boundary not enforced after reclaim kill')
        with again.session(write=True) as edit:
            edit.record(CHANNELS[5], SAMPLES_PER_CHANNEL + 200 + attempt, b'qq')
        log(f'reopen after reclaim kill {attempt}: samples, quarantine, bounds usable')

    # A clean reclaim after the kills confirms the operation is rerunnable.
    Capture(db).reclaim()
    check_space('final clean reclaim')

    # 8) After both hard stops, the field still reads the archive standalone.
    for channel in CHANNELS:
        window = Capture.archived_window(
            fresh_archive, channel, 0, RETIRE_COUNT)
        expected = patterns[channel][:RETIRE_COUNT]
        if window.holes or b''.join(blob for _, blob in window.runs) != expected:
            raise AcceptanceFailure(f'archive no longer readable for {channel}')
        # Sub-ranges and boundary validation.
        sub = Capture.archived_window(
            fresh_archive, channel, RETIRE_COUNT - 16, 16)
        if sub.runs[0][1] != expected[RETIRE_COUNT - 16:]:
            raise AcceptanceFailure(f'archive sub-range mismatch for {channel}')
    try:
        Capture.archived_window(fresh_archive, CHANNELS[0], 0, RETIRE_COUNT + 1)
    except CaptureError:
        pass
    else:
        raise AcceptanceFailure('out-of-range archive read was accepted')
    log('archive independently readable after both hard stops')

    log('RETIREMENT ACCEPTANCE PASS')
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] in ('maintenance', 'reclaim', 'reader'):
        try:
            return worker_main(argv[1:])
        except AcceptanceFailure as exc:
            print(f'[retire] FAIL: {exc}', file=sys.stderr, flush=True)
            return 1
        except Exception:
            import traceback
            traceback.print_exc()
            return 2
    root = argv[1] if len(argv) > 1 else tempfile.mkdtemp(prefix='qd-retire-', dir='/tmp')
    try:
        return run(root)
    except AcceptanceFailure as exc:
        print(f'[retire] FAIL: {exc}', file=sys.stderr, flush=True)
        return 1
    except Exception:
        import traceback
        traceback.print_exc()
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
