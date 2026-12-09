"""End-to-end acceptance for in-place sample window compaction.

Reproduces the scenario from the task specification:

* Forensic concurrency: an old library has channel ``probe`` on ``[100,105)``
  with index 100 a real zero byte, 102 and 104 missing and the other
  positions valued.  A read session opened before the first conversion keeps
  its two original gaps forever.  The first ``compact_samples`` is killed at
  the ``prepared`` pause after an independent capture process fills 102; the
  reopen reads the new value while 104 stays missing.  The second conversion
  is released after a capture process fills 104 and succeeds; the old session
  still sees the original gaps while new reads see both fills and the zero.
* Overlap contract after conversion: resending the identical window returns
  0; a differing overwrite of the stored zero carrying a new suffix raises
  ``SampleConflict`` with index 100 and leaves the suffix as a gap; the
  same-value overlap carrying that suffix succeeds and counts only the new
  bytes.  The same rules hold outside the converted interval.
* Compatibility fixture on a separate filled small window: quarantine/correct
  touch only the error range, set_clock/match include the stored packed
  values, archive_prefix bytes equal the pre-compaction dump and
  retire_prefix succeeds with the old boundary contract enforced.
* Disk acceptance on a clean library with ``waveform_input_00``..``07``:
  49,152 samples first, compact ``[0,65536)`` per channel, ordinary capture
  of the remaining 16,384, ``reclaim()``, full read-back, then the sum of
  regular-file logical sizes in the online directory stays at or below 2 MiB.

Usage:
    python3 -B acceptance_compact.py [DATA_ROOT]
    python3 -B acceptance_compact.py compact-worker <db> <channel> <start> <count>
    python3 -B acceptance_compact.py write-worker <db> <channel> <start> <hex>
"""
from pathlib import Path
import os
import select
import subprocess
import sys
import tempfile
import time

from capture_store import Capture, CaptureError, SampleConflict, Window

PROJECT = Path(__file__).resolve().parent
MIB = 1024 * 1024
DISK_BUDGET = 2 * MIB


class CompactAcceptanceFailure(RuntimeError):
    pass


def log(msg):
    print(f'[compact] {msg}', flush=True)


def window_bytes(window, start, count):
    end = start + count
    out = bytearray()
    for run_start, blob in window.runs:
        run_end = run_start + len(blob)
        if run_end <= start or run_start >= end:
            continue
        lo = max(run_start, start)
        hi = min(run_end, end)
        out.extend(blob[lo - run_start:hi - run_start])
    if len(out) != count:
        raise CompactAcceptanceFailure(
            f'window does not fully cover [{start},{end}): got {len(out)}')
    return bytes(out)


def read_line(fd, timeout=20.0):
    ready, _, _ = select.select([fd], [], [], timeout)
    if not ready:
        raise CompactAcceptanceFailure('timed out waiting for worker output')
    data = os.read(fd, 4096)
    if not data:
        raise CompactAcceptanceFailure('worker closed stdout early')
    return data.decode()


def spawn(cmd):
    return subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, cwd=str(PROJECT))


def await_pause(child, phase):
    chunk = read_line(child.stdout.fileno())
    if f'PAUSE {phase}' not in chunk:
        err = child.stderr.read().decode(errors='replace') if child.stderr else ''
        child.kill()
        child.wait(timeout=10)
        raise CompactAcceptanceFailure(
            f'worker did not pause at {phase}: {chunk!r} stderr={err!r}')


def release(child):
    assert child.stdin is not None
    child.stdin.write(b'x')
    child.stdin.flush()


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


def run_write_worker(db, channel, index, value):
    """Run an independent capture process writing one byte at ``index``."""
    child = spawn([sys.executable, '-B', str(PROJECT / 'acceptance_compact.py'),
                   'write-worker', str(db), channel, str(index),
                   bytes([value]).hex()])
    try:
        line = read_line(child.stdout.fileno(), timeout=30)
        rc = child.wait(timeout=30)
    except Exception:
        err = child.stderr.read().decode(errors='replace') if child.stderr else ''
        child.kill()
        child.wait(timeout=10)
        raise CompactAcceptanceFailure(f'write worker failed: {err}')
    err = child.stderr.read().decode(errors='replace') if child.stderr else ''
    if rc != 0 or 'WROTE 1' not in line:
        raise CompactAcceptanceFailure(
            f'write worker rc={rc} line={line!r} stderr={err!r}')
    return line.strip()


# --------------------------------------------------------------------------
# Worker entry points
# --------------------------------------------------------------------------

def compact_worker_main(argv):
    db, channel, start_s, count_s = argv
    store = Capture(Path(db))

    def checkpoint(phase):
        if phase == 'prepared':
            sys.stdout.write('PAUSE prepared\n')
            sys.stdout.flush()
            # Block until the orchestrator releases us or kills the process.
            os.read(sys.stdin.fileno(), 1)

    store.compact_samples(channel, int(start_s), int(count_s),
                          checkpoint=checkpoint)
    sys.stdout.write('DONE compact\n')
    sys.stdout.flush()
    return 0


def write_worker_main(argv):
    db, channel, start_s, hex_data = argv
    data = bytes.fromhex(hex_data)
    store = Capture(Path(db))
    with store.session(write=True) as editor:
        added = editor.record(channel, int(start_s), data)
    sys.stdout.write(f'WROTE {added}\n')
    sys.stdout.flush()
    return 0


# --------------------------------------------------------------------------
# Scenario A: the kill / concurrent-backfill acceptance
# --------------------------------------------------------------------------

def run_forensic(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    db = root / 'forensic.sqlite'
    if db.exists():
        raise CompactAcceptanceFailure(f'refusing to reuse {root}')
    store = Capture.initialize(db)
    ch = 'probe'
    v101 = 0x41  # 'A'
    v102 = 0x44  # 'D' filled at the first pause
    v103 = 0x43  # 'C'
    v104 = 0x45  # 'E' filled at the second pause
    # [100,105): 100 = real zero, 101 = A, 102 missing, 103 = C, 104 missing.
    with store.session(write=True) as editor:
        assert editor.record(ch, 100, b'\x00' + bytes([v101])) == 2
        assert editor.record(ch, 103, bytes([v103])) == 1
    original = store.window(ch, 100, 5)
    expected_original = Window(
        runs=((100, b'\x00A'), (103, b'C')),
        holes=((102, 103), (104, 105)))
    if original != expected_original:
        raise CompactAcceptanceFailure(f'fixture window wrong: {original}')
    log('forensic fixture ready: 100=0x00, 101=A, 103=C; gaps at 102 and 104')

    # The original read session stays open for the whole campaign.
    with store.session() as old_view:
        w_before = old_view.window(ch, 100, 5)
        if w_before != expected_original:
            raise CompactAcceptanceFailure('old session did not see fixture')

        # ---- First conversion: pause at prepared, fill 102, then SIGKILL --
        worker = spawn([sys.executable, '-B',
                        str(PROJECT / 'acceptance_compact.py'),
                        'compact-worker', str(db), ch, '100', '5'])
        try:
            await_pause(worker, 'prepared')
            log('first compact paused at prepared')
            run_write_worker(db, ch, 102, v102)
            log('independent capture process committed fill of 102')
            # A fresh in-process read already sees the committed fill; 104
            # is still a real gap.
            mid = store.window(ch, 100, 5)
            if mid.runs != ((100, bytes([0x00, v101, v102, v103])),) \
                    or mid.holes != ((104, 105),):
                raise CompactAcceptanceFailure(f'post-fill read wrong: {mid}')
        finally:
            rc, err = hard_kill(worker)
        log(f'first compact killed (rc={rc}); stderr={err.strip()[:160]!r}')
        if rc != -9:
            raise CompactAcceptanceFailure(f'expected SIGKILL (-9), got {rc}')

        # Reopen from the original path: the fill survives, 104 is still a gap.
        reopened = Capture(db)
        after_kill = reopened.window(ch, 100, 5)
        if after_kill.runs != ((100, bytes([0x00, v101, v102, v103])),) \
                or after_kill.holes != ((104, 105),):
            raise CompactAcceptanceFailure(
                f'after kill reopen wrong: {after_kill}')
        log('reopen after kill: 102 filled, 100 still zero, 104 still missing')

        # The pre-conversion session is untouched by the writer commit.
        if old_view.window(ch, 100, 5) != expected_original:
            raise CompactAcceptanceFailure(
                'original read session changed after first kill/fill')

        # ---- Second conversion: pause, fill 104, release and wait success -
        worker = spawn([sys.executable, '-B',
                        str(PROJECT / 'acceptance_compact.py'),
                        'compact-worker', str(db), ch, '100', '5'])
        try:
            await_pause(worker, 'prepared')
            log('second compact paused at prepared')
            run_write_worker(db, ch, 104, v104)
            log('independent capture process committed fill of 104')
            release(worker)
            line = read_line(worker.stdout.fileno(), timeout=60)
            rc = worker.wait(timeout=60)
            err = worker.stderr.read().decode(errors='replace') if worker.stderr else ''
            if 'DONE compact' not in line or rc != 0:
                raise CompactAcceptanceFailure(
                    f'second compact did not succeed: line={line!r} rc={rc} '
                    f'stderr={err!r}')
            log('second compact released and completed successfully')
        finally:
            if worker.poll() is None:
                hard_kill(worker)

        # The original session keeps its entry-time two gaps and bytes.
        old_after = old_view.window(ch, 100, 5)
        if old_after != expected_original:
            raise CompactAcceptanceFailure(
                f'original session viewpoint changed: {old_after} != {expected_original}')
        log('original read session still sees both original gaps and the zero')

    # New sessions see both fills and the preserved real zero.
    fresh = Capture(db)
    final_window = fresh.window(ch, 100, 5)
    expected_final = Window(
        runs=((100, bytes([0x00, v101, v102, v103, v104])),), holes=())
    if final_window != expected_final:
        raise CompactAcceptanceFailure(
            f'fresh read after compact wrong: {final_window} != {expected_final}')
    log('new read sees [100,105) = 00 41 44 43 45 with no gaps')

    # ---- Overlap / conflict contract on the compacted window --------------
    full5 = bytes([0x00, v101, v102, v103, v104])
    with fresh.session(write=True) as editor:
        again = editor.record(ch, 100, full5)
    if again != 0:
        raise CompactAcceptanceFailure(f'identical resend returned {again}, want 0')
    log('identical resend of compacted content returns 0')

    # A differing overwrite of the stored zero with a new suffix must fail at
    # index 100 and roll the whole batch back, leaving the suffix as gaps.
    bad_payload = bytes([0x01]) + b'Q' * 7  # [100,108)
    try:
        with fresh.session(write=True) as editor:
            editor.record(ch, 100, bad_payload)
    except SampleConflict as exc:
        if exc.index != 100:
            raise CompactAcceptanceFailure(
                f'conflict index {exc.index} != 100')
        log('conflicting zero overwrite raised SampleConflict at index 100')
    else:
        raise CompactAcceptanceFailure('conflicting overwrite was accepted')
    after_conflict = fresh.window(ch, 100, 9)
    if after_conflict.runs != ((100, full5),) \
            or after_conflict.holes != ((105, 109),):
        raise CompactAcceptanceFailure(
            f'failed write left wrong state: {after_conflict}')
    log('failed conflict write rolled back: zero preserved, suffix [105,109) gap')

    # Same-value overlap plus that suffix succeeds; only new bytes count.
    suffix = b'WXYZ'  # indices 105..108
    overlap_payload = full5 + suffix
    with fresh.session(write=True) as editor:
        added = editor.record(ch, 100, overlap_payload)
    if added != len(suffix):
        raise CompactAcceptanceFailure(
            f'same-value overlap+suffix returned {added}, want {len(suffix)}')
    extended = fresh.window(ch, 100, 9)
    if extended != Window(runs=((100, full5 + suffix),), holes=()):
        raise CompactAcceptanceFailure(f'extended read wrong: {extended}')
    log(f'same-value overlap with suffix succeeded, counted {added} new bytes')

    # The same rules apply outside the converted interval.
    outside = 'outside'
    with fresh.session(write=True) as editor:
        assert editor.record(outside, 200, b'hello') == 5
        assert editor.record(outside, 200, b'hello') == 0
    try:
        with fresh.session(write=True) as editor:
            editor.record(outside, 201, b'XELLO')  # 201: 'e' -> 'X'
    except SampleConflict as exc:
        if exc.index != 201:
            raise CompactAcceptanceFailure(f'outside conflict index {exc.index} != 201')
    else:
        raise CompactAcceptanceFailure('outside conflicting write accepted')
    outside_w = fresh.window(outside, 200, 8)
    if outside_w.holes != ((205, 208),) or window_bytes(outside_w, 200, 5) != b'hello':
        raise CompactAcceptanceFailure(f'outside rollback wrong: {outside_w}')
    with fresh.session(write=True) as editor:
        added = editor.record(outside, 200, b'hello' + b'world')
    if added != 5:
        raise CompactAcceptanceFailure(f'outside extension counted {added}, want 5')
    if fresh.window(outside, 200, 10).runs[0][1] != b'helloworld':
        raise CompactAcceptanceFailure('outside extension bytes wrong')
    log('overlap/idempotency/conflict rules hold outside the compact interval')
    log('FORENSIC SCENARIO PASS')
    return db


# --------------------------------------------------------------------------
# Scenario B: compatibility of every neighbouring feature
# --------------------------------------------------------------------------

def run_compat(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    db = root / 'compat.sqlite'
    arc_dir = root / 'archives'
    arc_dir.mkdir(exist_ok=True)
    store = Capture.initialize(db)
    ch = 'compat_ch'
    start, count = 0, 256
    pattern = bytes((i * 53 + 7) & 0xFF for i in range(count))
    with store.session(write=True) as editor:
        assert editor.record(ch, start, pattern) == count
    assert store.compact_samples(ch, start, count) is None
    log('compat fixture: filled [0,256) compacted')

    # --- quarantine / correct on a sub-range -----------------------------
    qs, qc = 32, 32  # [32,64)
    store.quarantine(ch, qs, qc)
    corrected = bytes((i * 11 + 0x80) & 0xFF for i in range(qc))
    assert store.correct(ch, qs, corrected) is None
    w = store.window(ch, start, count)
    got = window_bytes(w, start, count)
    if got[:qs] != pattern[:qs] or got[qs:qs + qc] != corrected \
            or got[qs + qc:] != pattern[qs + qc:]:
        raise CompactAcceptanceFailure('correct changed bytes outside its range')
    log('quarantine/correct on compacted window: only [32,64) changed')

    # --- set_clock / match includes packed stored values ------------------
    other = 'other_ch'
    other_pattern = bytes((i * 29 + 3) & 0xFF for i in range(256))
    with store.session(write=True) as editor:
        editor.record(other, 0, other_pattern)
    # Both channels share the same index->tick mapping 1:1.
    store.set_clock(ch, [(0, 256, 1000, 1)])
    store.set_clock(other, [(0, 256, 1000, 1)])
    with store.session() as view:
        pairs = view.match((ch, 0, 256), (other, 0, 256), 0)
    if len(pairs) != 256:
        raise CompactAcceptanceFailure(f'match paired {len(pairs)} != 256')
    for left_idx, right_idx, lt, rt, lv, rv in pairs:
        if (left_idx, right_idx, lt, rt) != (left_idx, left_idx,
                                              1000 + left_idx, 1000 + right_idx):
            raise CompactAcceptanceFailure(f'unexpected pair coordinates {pairs[:3]}')
        if lv != got[left_idx] or rv != other_pattern[right_idx]:
            raise CompactAcceptanceFailure(
                f'match values not the stored bytes at {left_idx}/{right_idx}')
    log('set_clock/match over compacted samples: 256 pairs with stored values')

    # --- archive_prefix bytes identical to the pre-compaction dump ---------
    archive = arc_dir / 'compat.sqlite'
    store.archive_prefix({ch: 256, other: 256}, archive)
    archived = Capture.archived_window(archive, ch, 0, 256)
    archived_bytes = window_bytes(archived, 0, 256)
    # The ch bytes now include the correction; compare against the current
    # logical bytes (the archive is taken after correction, like any dump).
    if archived_bytes != got:
        raise CompactAcceptanceFailure(
            'archived compacted-channel bytes differ from online bytes')
    archived_other = Capture.archived_window(archive, other, 0, 256)
    if window_bytes(archived_other, 0, 256) != other_pattern:
        raise CompactAcceptanceFailure('archived row-table channel bytes differ')
    if archived.holes != ():
        raise CompactAcceptanceFailure('archive reports holes in a filled window')
    names = sorted(p.name for p in arc_dir.iterdir())
    if names != ['compat.sqlite']:
        raise CompactAcceptanceFailure(f'archive sidecars left behind: {names}')
    log('archive_prefix materialised compacted bytes byte-identically')

    # --- retire_prefix succeeds and the old boundary contract applies -----
    assert store.retire_prefix(archive) is None
    reopened = Capture(db)
    import sqlite3
    with sqlite3.connect(f'file:{db}?mode=ro', uri=True) as conn:
        bounds = dict(conn.execute(
            'SELECT channel, lower_bound FROM retired_prefix').fetchall())
    if bounds.get(ch) != 256 or bounds.get(other) != 256:
        raise CompactAcceptanceFailure(f'retirement bounds wrong: {bounds}')
    for bad_start, bad_count, expected_index in ((255, 1, 255), (0, 256, 0), (250, 10, 250)):
        try:
            reopened.window(ch, bad_start, bad_count)
        except CaptureError as exc:
            if type(exc).__name__ != 'RetiredSample' or getattr(exc, 'index', None) != expected_index:
                raise CompactAcceptanceFailure(
                    f'retirement gating [{bad_start},{bad_start+bad_count}): '
                    f'{type(exc).__name__} {getattr(exc, "index", None)}')
        else:
            raise CompactAcceptanceFailure('retired request was served')
    # The boundary itself and beyond behave as before (no data there, but no
    # retirement error).
    tail_window = reopened.window(ch, 256, 16)
    if tail_window.holes != ((256, 272),):
        raise CompactAcceptanceFailure(f'post-boundary read wrong: {tail_window}')
    # Writes to live indices still work through the compact-aware entry.
    with reopened.session(write=True) as editor:
        added = editor.record(ch, 256, b'LIVE')
    if added != 4:
        raise CompactAcceptanceFailure(f'live write after retire counted {added}')
    if reopened.window(ch, 256, 4).runs[0][1] != b'LIVE':
        raise CompactAcceptanceFailure('live write after retire not readable')
    log('retire_prefix matched compacted archive; boundary gating and live writes hold')
    log('COMPAT SCENARIO PASS')
    return db


# --------------------------------------------------------------------------
# Scenario C: the 2 MiB disk budget
# --------------------------------------------------------------------------

def measure_regular_bytes(root):
    total = 0
    listing = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if os.path.isfile(path):
                total += st.st_size
                listing.append((os.path.relpath(path, root), st.st_size))
    return total, sorted(listing)


def run_disk(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    db = root / 'waveform_input.sqlite'
    if db.exists():
        raise CompactAcceptanceFailure(f'refusing to reuse {root}')
    store = Capture.initialize(db)
    channels = [f'waveform_input_{i:02d}' for i in range(8)]
    first_len = 49152
    total_len = 65536
    tail_len = total_len - first_len
    expected = {}
    for ci, ch in enumerate(channels):
        first = bytes((i * 37 + ci * 13 + 11) & 0xFF for i in range(first_len))
        tail = bytes((i * 19 + ci * 5 + 2) & 0xFF for i in range(tail_len))
        expected[ch] = first + tail
        with store.session(write=True) as editor:
            added = editor.record(ch, 0, first)
        if added != first_len:
            raise CompactAcceptanceFailure(f'{ch} preload added {added}')
    log('disk fixture: 8 channels x 49,152 samples written')

    for ch in channels:
        assert store.compact_samples(ch, 0, total_len) is None
    log('all 8 channels compacted over [0,65536)')

    for ci, ch in enumerate(channels):
        with store.session(write=True) as editor:
            added = editor.record(ch, first_len, expected[ch][first_len:])
        if added != tail_len:
            raise CompactAcceptanceFailure(f'{ch} tail fill added {added}')
    log('ordinary capture filled the remaining 16,384 samples per channel')

    time.sleep(0.2)
    before, listing = measure_regular_bytes(root)
    log(f'before reclaim: {before} bytes; files={listing}')
    # Every write session above is closed; no read session is held.
    store.reclaim()
    log('reclaim() returned released space')

    reopened = Capture(db)
    for ch in channels:
        w = reopened.window(ch, 0, total_len)
        if w.holes != ():
            raise CompactAcceptanceFailure(f'{ch} read-back has holes {w.holes}')
        got = window_bytes(w, 0, total_len)
        if got != expected[ch]:
            raise CompactAcceptanceFailure(
                f'{ch} read-back mismatch len={len(got)} '
                f'first_diff={next((i for i in range(total_len) if got[i] != expected[ch][i]), None)}')
    log('reopened from original path: all 8 x 65,536 bytes read back exactly')

    # All sessions used by window() are closed by the context manager; drop
    # any reference and let SQLite's last-close cleanup remove WAL/SHM.
    del reopened
    import gc
    gc.collect()
    time.sleep(0.3)
    total, listing = measure_regular_bytes(root)
    log(f'final directory regular-file total = {total} bytes '
        f'({total / MIB:.3f} MiB); files={listing}')
    for name, size in listing:
        if not (root / name).resolve().is_relative_to(root.resolve()):
            raise CompactAcceptanceFailure(f'online file escaped the directory: {name}')
    if total > DISK_BUDGET:
        raise CompactAcceptanceFailure(
            f'online directory total {total} ({total / MIB:.3f} MiB) exceeds '
            f'2 MiB budget; files={listing}')
    log('DISK SCENARIO PASS (total <= 2 MiB and all files inside the directory)')
    return db


def run(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    run_forensic(root / 'forensic')
    run_compat(root / 'compat')
    run_disk(root / 'disk')
    log('ACCEPTANCE COMPACT PASS')
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == 'compact-worker':
        return compact_worker_main(argv[2:])
    if len(argv) >= 2 and argv[1] == 'write-worker':
        return write_worker_main(argv[2:])
    root = argv[1] if len(argv) > 1 else tempfile.mkdtemp(prefix='qd-compact-', dir='/tmp')
    try:
        return run(root)
    except CompactAcceptanceFailure as exc:
        print(f'[compact] FAIL: {exc}', file=sys.stderr, flush=True)
        return 1
    except Exception:
        import traceback
        traceback.print_exc()
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
