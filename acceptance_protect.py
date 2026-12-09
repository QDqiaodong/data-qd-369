"""End-to-end acceptance for protected packed samples and local repair.

Reproduces the two scenarios from the task specification.

Forensic scenario on ``wave_0``'s first tile:
* the tile keeps a real zero (index 0) and a real gap (index 2), then a new
  value is backfilled into another gap (index 5) before the window is
  compacted and protected;
* the tile's value bytes and presence bitmap are corrupted with equal-length
  changes while the database structure, the neighbouring tile and the
  recovery evidence stay intact;
* ``window``/``holes``, archiving and both same-value and differing writes to
  the damaged tile are refused, while the adjacent healthy tile keeps serving;
* two repairs pause at ``repair_prepared``, each with an independent healthy
  backfill landing at the pause; the first repair process is force-killed and
  the second released;
* after reopen the originally damaged tile is still refused after the kill and
  fully restored after the second repair: the real zero, the real gap and the
  new value are all back, neither healthy backfill is withdrawn, quarantine
  markers and the clock are unchanged, and a read session opened before the
  corruption keeps its entry viewpoint throughout.

Disk scenario (Linux):
* eight channels of 65,536 incompressible samples, each with 32 scattered
  single-byte gaps; the whole window is compacted and protected and space may
  be reclaimed before backfilling starts;
* keeping one old read session open, the 256 gaps are committed one at a time;
  the old session still sees the original gaps while a fresh viewpoint reads
  every byte back;
* the on-line directory's regular-file logical total (including the WAL and
  deleted regular files still held by related processes, each file counted
  once) never exceeds 4 MiB, measured after every commit and at read-back.

Usage:
    python3 -B acceptance_protect.py [DATA_ROOT]
    python3 -B acceptance_protect.py repair-worker <db> <channel> <start> <count>
    python3 -B acceptance_protect.py write-worker <db> <channel> <start> <hex>
"""
from pathlib import Path
import os
import select
import sqlite3
import subprocess
import sys
import tempfile
import time

from capture_store import (
    Capture, CaptureError, PackedDamage, SampleConflict, Window, PROTECT_TILE)

PROJECT = Path(__file__).resolve().parent
MIB = 1024 * 1024
DISK_BUDGET = 4 * MIB
CHANNELS = 8
SAMPLES_PER_CHANNEL = 65536
GAPS_PER_CHANNEL = 32


class ProtectAcceptanceFailure(RuntimeError):
    pass


def log(msg):
    print(f'[protect] {msg}', flush=True)


def read_line(fd, timeout=30.0):
    ready, _, _ = select.select([fd], [], [], timeout)
    if not ready:
        raise ProtectAcceptanceFailure('timed out waiting for worker output')
    data = os.read(fd, 4096)
    if not data:
        raise ProtectAcceptanceFailure('worker closed stdout early')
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


def release(child):
    assert child.stdin is not None
    child.stdin.write(b'x')
    child.stdin.flush()


def run_write_worker(db, channel, index, value):
    child = spawn([sys.executable, '-B', str(PROJECT / 'acceptance_protect.py'),
                   'write-worker', str(db), channel, str(index),
                   bytes([value]).hex()])
    try:
        line = read_line(child.stdout.fileno())
        rc = child.wait(timeout=30)
    except Exception:
        child.kill()
        child.wait(timeout=10)
        raise ProtectAcceptanceFailure('write worker failed')
    err = child.stderr.read().decode(errors='replace') if child.stderr else ''
    if rc != 0 or 'WROTE 1' not in line:
        raise ProtectAcceptanceFailure(
            f'write worker rc={rc} line={line!r} stderr={err!r}')


# --------------------------------------------------------------------------
# Worker entry points
# --------------------------------------------------------------------------

def repair_worker_main(argv):
    db, channel, start_s, count_s = argv

    def checkpoint(phase):
        if phase == 'repair_prepared':
            sys.stdout.write('PAUSE repair_prepared\n')
            sys.stdout.flush()
            # Block until released or force-killed.
            os.read(sys.stdin.fileno(), 1)

    restored = Capture(Path(db)).repair_samples(
        channel, int(start_s), int(count_s), checkpoint=checkpoint)
    sys.stdout.write(f'DONE repair {restored}\n')
    sys.stdout.flush()
    return 0


def write_worker_main(argv):
    db, channel, start_s, hex_data = argv
    store = Capture(Path(db))
    with store.session(write=True) as editor:
        added = editor.record(channel, int(start_s), bytes.fromhex(hex_data))
    sys.stdout.write(f'WROTE {added}\n')
    sys.stdout.flush()
    return 0


# --------------------------------------------------------------------------
# Scenario A: forensic damage, kill/reopen and local repair
# --------------------------------------------------------------------------

def run_forensic(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    db = root / 'forensic.sqlite'
    if db.exists():
        raise ProtectAcceptanceFailure(f'refusing to reuse {root}')
    store = Capture.initialize(db)
    ch = 'wave_0'
    zero_index = 0
    true_gap = 2
    new_value_index = 5
    # First tile [0,512): index 0 is a real zero, index 2 stays a real gap,
    # index 5 begins as a gap and receives the new value; the rest are filled.
    with store.session(write=True) as editor:
        editor.record(ch, 0, b'\x00\x41')                 # 0 zero, 1 = A
        editor.record(ch, 3, b'\x43\x44')                 # 3,4 filled
        # index 5 gap filled below; 6..511 filled now.
        editor.record(ch, 6, bytes((i * 17 + 9) & 0xFF for i in range(506)))
    # A second, fully healthy tile so adjacent service can be demonstrated.
    # Positions 700, 800 and 900 start as natural gaps: 700 is filled before
    # the damage while 800 and 900 receive the two repair-pause backfills.
    with store.session(write=True) as editor:
        editor.record(ch, 512, bytes((i * 29 + 3) & 0xFF for i in range(188)))  # 512..699
        editor.record(ch, 701, bytes((i * 29 + 3) & 0xFF for i in range(99)))   # 701..799
        editor.record(ch, 801, bytes((i * 29 + 3) & 0xFF for i in range(99)))   # 801..899
        editor.record(ch, 901, bytes((i * 29 + 3) & 0xFF for i in range(123)))  # 901..1023
    # Backfill one new value into the gap at index 5.
    with store.session(write=True) as editor:
        added = editor.record(ch, new_value_index, b'\x4E')
    if added != 1:
        raise ProtectAcceptanceFailure(f'new-value backfill counted {added}')
    # A quarantine marker and a clock mapping must survive every repair.
    store.quarantine(ch, 32, 16)
    store.set_clock(ch, [(0, 1024, 0, 1)])

    expected_tile0 = bytearray(512)
    expected_tile0[0] = 0x00
    expected_tile0[1] = 0x41
    expected_tile0[3] = 0x43
    expected_tile0[4] = 0x44
    expected_tile0[5] = 0x4E
    # The [6,512) run was recorded as ``(i-6)*17+9`` for offset i in 0..505.
    for idx in range(6, 512):
        expected_tile0[idx] = ((idx - 6) * 17 + 9) & 0xFF
    expected_tile0 = bytes(expected_tile0)
    expected_window = Window(
        runs=((0, b'\x00A'), (3, expected_tile0[3:16])),
        holes=((2, 3),))
    # The full-tile expectation is used for the post-repair read-back.
    expected_full_window = Window(
        runs=((0, b'\x00A'), (3, expected_tile0[3:])),
        holes=((2, 3),))

    store.compact_samples(ch, 0, 1024, protect=True)
    log('two-tile window compacted and protected; zero at 0, gap at 2, new value at 5')
    if store.window(ch, 0, 16) != expected_window:
        raise ProtectAcceptanceFailure('protected window does not preserve the fixture')

    # A read session opened before any corruption keeps this viewpoint.
    with store.session() as old_view:
        if old_view.window(ch, 0, 16) != expected_window:
            raise ProtectAcceptanceFailure('old session did not see the fixture')

        # Corrupt the first tile's value byte and presence bitmap, equal
        # length, while leaving structure, the other tile and evidence intact.
        with sqlite3.connect(db) as conn:
            data, present = conn.execute(
                'SELECT data, present FROM sample_packed '
                'WHERE channel=? AND start=?', (ch, 0)).fetchone()
            corrupted_data = bytearray(data)
            corrupted_present = bytearray(present)
            corrupted_data[zero_index] ^= 0xFF          # break the real zero
            corrupted_present[true_gap >> 3] |= 1 << (true_gap & 7)  # fake a byte
            corrupted_present[new_value_index >> 3] &= ~(1 << (new_value_index & 7))
            conn.execute(
                'UPDATE sample_packed SET data=?, present=? '
                'WHERE channel=? AND start=?',
                (bytes(corrupted_data), bytes(corrupted_present), ch, 0))
            conn.commit()
        log('first tile value bytes and presence bitmap corrupted out of band')

        # Every read of the damaged tile is refused and names tile start 0.
        for label, call in (
            ('window', lambda: store.window(ch, 0, 16)),
            ('holes', lambda: store.holes(ch, 0, 16)),
        ):
            try:
                call()
                raise ProtectAcceptanceFailure(f'{label} served damaged tile')
            except PackedDamage as exc:
                if exc.start != 0:
                    raise ProtectAcceptanceFailure(
                        f'{label} reported wrong tile start {exc.start}')
        # Clock pairing, review and on-line archiving all refuse as well.
        # A second protected channel gives ``match`` two distinct inputs.
        with store.session(write=True) as editor:
            editor.record('wave_1', 0, b'\x11' * 32)
        store.compact_samples('wave_1', 0, 512, protect=True)
        store.set_clock('wave_1', [(0, 512, 0, 1)])
        with store.session() as view:
            try:
                view.match((ch, 0, 8), ('wave_1', 0, 8), 0)
                raise ProtectAcceptanceFailure('match served damaged tile')
            except PackedDamage:
                pass
        try:
            with store.review(ch, 0, 16) as audit:
                audit.window()
            raise ProtectAcceptanceFailure('review served damaged tile')
        except PackedDamage:
            pass
        try:
            store.archive_prefix({ch: 16}, root / 'bad-arc.sqlite')
            raise ProtectAcceptanceFailure('archive served damaged tile')
        except PackedDamage:
            pass
        log('window, holes, match, review and archive all refuse the damaged tile')

        # Same-value (matching the corrupted bytes) and differing writes are
        # both rejected wholesale.
        for payload in (
            bytes(corrupted_data[:16]),
            b'\x01' + bytes(corrupted_data[1:16]),
        ):
            try:
                with store.session(write=True) as editor:
                    editor.record(ch, 0, payload)
                raise ProtectAcceptanceFailure('record accepted damaged tile')
            except PackedDamage:
                pass
        log('record rejects damaged-tile writes, even bytes equal to the damage')

        # The adjacent healthy tile still serves and accepts a natural fill.
        healthy = store.window(ch, 512, 16)
        if healthy.holes or healthy.runs[0][1] != bytes(
                (i * 29 + 3) & 0xFF for i in range(16)):
            raise ProtectAcceptanceFailure('adjacent healthy tile changed')
        run_write_worker(db, ch, 700, (700 * 29 + 3) & 0xFF)
        if store.window(ch, 700, 1).runs[0][1] != bytes([(700 * 29 + 3) & 0xFF]):
            raise ProtectAcceptanceFailure('healthy tile fill not visible')
        log('adjacent healthy tile keeps serving and accepts a gap fill')

        # ---- First repair: pause, healthy backfill, then SIGKILL ----------
        first_fill_index = 800
        worker = spawn([sys.executable, '-B',
                        str(PROJECT / 'acceptance_protect.py'),
                        'repair-worker', str(db), ch, '0', '16'])
        try:
            chunk = read_line(worker.stdout.fileno())
            if 'PAUSE repair_prepared' not in chunk:
                raise ProtectAcceptanceFailure(f'unexpected worker line {chunk!r}')
            log('first repair paused at repair_prepared')
            # An independent capture process fills a healthy position while
            # the repair holds no write lock.
            run_write_worker(db, ch, first_fill_index,
                             (first_fill_index * 29 + 3) & 0xFF)
        finally:
            rc, err = hard_kill(worker)
        if rc != -9:
            raise ProtectAcceptanceFailure(f'expected SIGKILL (-9), got {rc}')
        log(f'first repair force-killed (rc={rc}); stderr={err.strip()[:120]!r}')

        # Reopen: the damaged tile is still refused and the healthy fill is in.
        reopened = Capture(db)
        try:
            reopened.window(ch, 0, 16)
            raise ProtectAcceptanceFailure('damaged tile trusted after kill')
        except PackedDamage as exc:
            if exc.start != 0:
                raise ProtectAcceptanceFailure(
                    f'post-kill damage start wrong: {exc.start}')
        if reopened.window(ch, first_fill_index, 1).runs[0][1] != \
                bytes([(first_fill_index * 29 + 3) & 0xFF]):
            raise ProtectAcceptanceFailure('first healthy backfill lost after kill')
        log('reopen: damaged tile still refused, first healthy backfill present')
        if old_view.window(ch, 0, 16) != expected_window:
            raise ProtectAcceptanceFailure('old session viewpoint changed after kill')

        # ---- Second repair: pause, another fill, then release -------------
        second_fill_index = 900
        worker = spawn([sys.executable, '-B',
                        str(PROJECT / 'acceptance_protect.py'),
                        'repair-worker', str(db), ch, '0', '16'])
        try:
            chunk = read_line(worker.stdout.fileno())
            if 'PAUSE repair_prepared' not in chunk:
                raise ProtectAcceptanceFailure(f'unexpected worker line {chunk!r}')
            log('second repair paused at repair_prepared')
            run_write_worker(db, ch, second_fill_index,
                             (second_fill_index * 29 + 3) & 0xFF)
            release(worker)
            done = read_line(worker.stdout.fileno(), timeout=60)
            rc = worker.wait(timeout=60)
            err = worker.stderr.read().decode(errors='replace')
            if 'DONE repair 1' not in done or rc != 0:
                raise ProtectAcceptanceFailure(
                    f'second repair failed: {done!r} rc={rc} stderr={err!r}')
        finally:
            if worker.poll() is None:
                hard_kill(worker)
        log('second repair released and restored one tile')

    # Fresh viewpoint: zero, real gap and new value are all restored.
    fresh = Capture(db)
    restored_window = fresh.window(ch, 0, 16)
    if restored_window != expected_window:
        raise ProtectAcceptanceFailure(
            f'restored window wrong: {restored_window} != {expected_window}')
    full = fresh.window(ch, 0, PROTECT_TILE)
    if full != expected_full_window:
        raise ProtectAcceptanceFailure(
            f'restored tile bytes/gaps differ from evidence: '
            f'{full.holes} vs {expected_full_window.holes}')
    # Both healthy backfills are still present.
    for fill_index in (800, 900):
        if fresh.window(ch, fill_index, 1).runs[0][1] != \
                bytes([(fill_index * 29 + 3) & 0xFF]):
            raise ProtectAcceptanceFailure(
                f'healthy backfill at {fill_index} was withdrawn')
    # Quarantine markers and the clock survived both repairs.
    with sqlite3.connect(db) as conn:
        q = conn.execute(
            'SELECT COUNT(*) FROM quarantine '
            'WHERE channel=? AND idx>=32 AND idx<48', (ch,)).fetchone()[0]
    if q != 16:
        raise ProtectAcceptanceFailure(f'quarantine markers changed: {q}')
    with fresh.session() as view:
        if view.clock_at(ch, 10) != 10:
            raise ProtectAcceptanceFailure('clock mapping changed by repair')
    # Re-running a repair on the now-healthy window reports zero.
    if fresh.repair_samples(ch, 0, 16) != 0:
        raise ProtectAcceptanceFailure('healthy repair did not return 0')
    log('zero, real gap and new value restored; both fills, quarantine and clock intact')
    log('FORENSIC PROTECTION SCENARIO PASS')
    return db


# --------------------------------------------------------------------------
# Scenario B: the 4 MiB disk budget with a pinned old read session
# --------------------------------------------------------------------------

def measure_directory(root, pids=()):
    """Regular-file logical bytes under root plus held deleted/open files.

    Deduplicated by (device, inode), so a database counted both in the
    directory walk and through a process file descriptor is counted once.
    """
    import stat as stat_mod
    seen = {}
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
    return sum(seen.values())


def incompressible(channel_index, length):
    """Deterministic high-entropy, incompressible byte stream."""
    state = 0x9E3779B9 ^ (channel_index * 0x85EBCA6B)
    out = bytearray(length)
    for i in range(length):
        # xorshift32 gives a full-period, uncompressible byte sequence.
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        state &= 0xFFFFFFFF
        out[i] = (state ^ (state >> 16)) & 0xFF
    return bytes(out)


def scattered_gaps(channel_index, length):
    """32 well-spread single-byte gap positions for one channel."""
    gaps = []
    for k in range(GAPS_PER_CHANNEL):
        gap = (k * 2053 + channel_index * 131 + 17) % length
        while gap in gaps:
            gap = (gap + 1) % length
        gaps.append(gap)
    return sorted(gaps)


def run_disk(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    db = root / 'waveform.sqlite'
    if db.exists():
        raise ProtectAcceptanceFailure(f'refusing to reuse {root}')
    store = Capture.initialize(db)
    names = [f'waveform_input_{i:02d}' for i in range(CHANNELS)]
    patterns = {}
    gap_sets = {}
    for ci, name in enumerate(names):
        pattern = incompressible(ci, SAMPLES_PER_CHANNEL)
        patterns[name] = pattern
        gaps = scattered_gaps(ci, SAMPLES_PER_CHANNEL)
        gap_sets[name] = gaps
        present = bytearray(b'\x01' * SAMPLES_PER_CHANNEL)
        for gap in gaps:
            present[gap] = 0
        with store.session(write=True) as editor:
            run_start = None
            run = bytearray()
            for idx in range(SAMPLES_PER_CHANNEL):
                if present[idx]:
                    if run_start is None:
                        run_start = idx
                    run.append(pattern[idx])
                else:
                    if run:
                        editor.record(name, run_start, bytes(run))
                        run = bytearray()
                        run_start = None
            if run:
                editor.record(name, run_start, bytes(run))
    log(f'disk fixture: {CHANNELS} channels x {SAMPLES_PER_CHANNEL} '
        f'incompressible samples, {GAPS_PER_CHANNEL} gaps each')

    # Whole-window compaction with protection.
    for name in names:
        store.compact_samples(name, 0, SAMPLES_PER_CHANNEL, protect=True)
    log('every channel compacted over [0,65536) and protected')

    # Space may be reclaimed before backfilling starts.
    store.reclaim()
    time.sleep(0.2)
    baseline = measure_directory(root)
    log(f'post-reclaim baseline {baseline} bytes ({baseline / MIB:.3f} MiB)')

    # One old read session pins the pre-backfill viewpoint.  It is held open in
    # a separate long-lived process, like the field deployment.
    reader = spawn([sys.executable, '-B', str(PROJECT / 'acceptance_protect.py'),
                    'reader', str(db)])
    try:
        ready = read_line(reader.stdout.fileno())
        if 'READY' not in ready:
            raise ProtectAcceptanceFailure(f'reader did not start: {ready!r}')
        log('old read session opened and pinned its viewpoint')

        # Commit the 256 gap fills one at a time; measure after every commit.
        fill_order = [(name, gap)
                      for name in names for gap in gap_sets[name]]
        if len(fill_order) != CHANNELS * GAPS_PER_CHANNEL:
            raise ProtectAcceptanceFailure('gap accounting mismatch')
        peak = baseline
        for step, (name, gap) in enumerate(fill_order):
            run_write_worker(db, name, gap, patterns[name][gap])
            total = measure_directory(root, pids=[reader.pid])
            if total > peak:
                peak = total
            if total > DISK_BUDGET:
                listing = sorted(
                    (p.name, p.stat().st_size) for p in root.rglob('*')
                    if p.is_file())
                raise ProtectAcceptanceFailure(
                    f'over budget after commit {step}: {total} '
                    f'({total / MIB:.3f} MiB) files={listing}')
        log(f'all {len(fill_order)} gaps committed one at a time; '
            f'peak {peak} bytes ({peak / MIB:.3f} MiB)')

        # The old session still sees the original gaps.
        reader.stdin.write(b'holes\n')
        reader.stdin.flush()
        old_line = read_line(reader.stdout.fileno())
        if 'GAPS 256' not in old_line:
            raise ProtectAcceptanceFailure(
                f'old session lost its gap viewpoint: {old_line!r}')
        log('old read session still reports all 256 original gaps')

        # A fresh viewpoint reads every byte back, gaps all closed.
        fresh = Capture(db)
        for name in names:
            window = fresh.window(name, 0, SAMPLES_PER_CHANNEL)
            if window.holes:
                raise ProtectAcceptanceFailure(
                    f'{name} still has holes after backfill: {window.holes[:3]}')
            got = b''.join(b for _, b in window.runs)
            if got != patterns[name]:
                first = next(
                    (i for i in range(SAMPLES_PER_CHANNEL)
                     if got[i] != patterns[name][i]), None)
                raise ProtectAcceptanceFailure(
                    f'{name} read-back mismatch first_diff={first}')
        readback_total = measure_directory(root, pids=[reader.pid])
        if readback_total > DISK_BUDGET:
            raise ProtectAcceptanceFailure(
                f'read-back over budget: {readback_total}')
        log(f'fresh viewpoint reads all {CHANNELS * SAMPLES_PER_CHANNEL} '
            f'bytes back; total {readback_total} ({readback_total / MIB:.3f} MiB)')
    finally:
        try:
            reader.stdin.write(b'stop\n')
            reader.stdin.flush()
            reader.wait(timeout=10)
        except OSError:
            hard_kill(reader)

    # Every persistent file stays inside the one local directory.
    for path in root.rglob('*'):
        if path.is_file() and not path.resolve().is_relative_to(root.resolve()):
            raise ProtectAcceptanceFailure(f'file escaped the directory: {path}')
    log('DISK PROTECTION SCENARIO PASS (total never above 4 MiB, files local)')
    return db


def reader_main(argv):
    """Long-lived read session that keeps its entry-time viewpoint."""
    (db,) = argv
    store = Capture(Path(db))
    total_gaps = 0
    with store.session() as view:
        for ci in range(CHANNELS):
            name = f'waveform_input_{ci:02d}'
            total_gaps += len(view.window(name, 0, SAMPLES_PER_CHANNEL).holes)
        sys.stdout.write(f'READY gaps={total_gaps}\n')
        sys.stdout.flush()
        while True:
            line = sys.stdin.readline()
            if not line:
                break
            if line.strip() == 'holes':
                gaps = 0
                for ci in range(CHANNELS):
                    name = f'waveform_input_{ci:02d}'
                    gaps += len(view.window(
                        name, 0, SAMPLES_PER_CHANNEL).holes)
                sys.stdout.write(f'GAPS {gaps}\n')
                sys.stdout.flush()
            elif line.strip() == 'stop':
                break
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == 'repair-worker':
        return repair_worker_main(argv[2:])
    if len(argv) >= 2 and argv[1] == 'write-worker':
        return write_worker_main(argv[2:])
    if len(argv) >= 2 and argv[1] == 'reader':
        return reader_main(argv[2:])
    root = argv[1] if len(argv) > 1 else \
        tempfile.mkdtemp(prefix='qd-protect-', dir='/tmp')
    try:
        run_forensic(Path(root) / 'forensic')
        run_disk(Path(root) / 'disk')
        log('ACCEPTANCE PROTECT PASS')
        return 0
    except ProtectAcceptanceFailure as exc:
        print(f'[protect] FAIL: {exc}', file=sys.stderr, flush=True)
        return 1
    except Exception:
        import traceback
        traceback.print_exc()
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
