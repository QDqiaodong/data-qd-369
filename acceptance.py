"""End-to-end acceptance for quarantine / review / delivery.

Implements the scenario from the task specification:

* 8 channels x 65,536 preloaded samples in a Linux local directory;
* baseline = logical total size of regular files after every connection closes;
* two overlapping review views held across 24 quarantine/correct rounds on a
  32,768-sample segment of one channel;
* space accounting after every operation, at both checkpoint pause points and
  after each force-kill before reopen (including deleted files still held by
  related processes, each inode counted once);
* two SIGKILL exits at ``before_commit`` / ``after_commit`` with reopen checks;
* old-view forensic content + delivery refusal, second view from after the
  first correction, restore to original bytes, then a fresh deliverable view.

Usage:
    python3 -B acceptance.py [DATA_ROOT]
    python3 -B acceptance.py worker <db> <channel> <start> <hex-data> <phase>
"""
from contextlib import closing
from pathlib import Path
import os
import select
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

from capture_store import Capture, CaptureError, ReleaseBlocked

PROJECT = Path(__file__).resolve().parent
MIB = 1024 * 1024
SPACE_BUDGET = 6 * MIB
CHANNELS = [f'ch{i}' for i in range(8)]
SAMPLES_PER_CHANNEL = 65536
SEG_START = 16384
SEG_COUNT = 32768
CH0 = CHANNELS[0]
B_START = 8192
B_COUNT = SAMPLES_PER_CHANNEL - B_START  # [8192, 65536)


class AcceptanceFailure(RuntimeError):
    pass


def log(msg):
    print(f'[accept] {msg}', flush=True)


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
        raise AcceptanceFailure(f'window does not fully cover [{start},{end}): got {len(out)}')
    return bytes(out)


def db_scalar(path, sql, params=()):
    with closing(sqlite3.connect(str(path), timeout=10)) as conn:
        return conn.execute(sql, params).fetchone()[0]


def db_quarantine_count(path, channel, start, count):
    return db_scalar(path,
                     'SELECT COUNT(*) FROM quarantine WHERE channel=? AND idx>=? AND idx<?',
                     (channel, start, start + count))


def measure_directory(root, pids=()):
    """Logical bytes of regular files in root plus held deleted/open files.

    Files are deduplicated by (device, inode), so a DB file seen both in the
    directory walk and via a process fd is counted once.
    """
    seen: dict[tuple[int, int], int] = {}
    import stat as stat_mod
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if stat_mod.S_ISREG(st.st_mode):
                key = (st.st_dev, st.st_ino)
                seen.setdefault(key, st.st_size)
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
                key = (st.st_dev, st.st_ino)
                seen.setdefault(key, st.st_size)
    return sum(seen.values()), len(seen)


class SpaceMeter:
    def __init__(self, root, baseline):
        self.root = root
        self.baseline = baseline
        self.peak = baseline
        self.peak_point = 'baseline'
        self.points = 0

    def check(self, point, pids=()):
        total, inodes = measure_directory(self.root, pids)
        self.points += 1
        extra = total - self.baseline
        if total > self.peak:
            self.peak = total
            self.peak_point = point
        if extra > SPACE_BUDGET:
            listing = sorted((p.name, p.stat().st_size) for p in self.root.iterdir() if p.is_file())
            raise AcceptanceFailure(
                f'space budget exceeded at {point}: total={total} baseline={self.baseline} '
                f'extra={extra} budget={SPACE_BUDGET} files={listing}')
        return total, extra, inodes


def read_line_timeout(stream_fd, timeout=15.0):
    ready, _, _ = select.select([stream_fd], [], [], timeout)
    if not ready:
        raise AcceptanceFailure('timed out waiting for worker output')
    data = os.read(stream_fd, 4096)
    if not data:
        raise AcceptanceFailure('worker closed stdout before sending a line')
    return data.decode()


def worker_main(argv):
    # acceptance.py worker <db> <channel> <start> <hex> <phase>
    db, channel, start_s, hex_data, phase = argv
    data = bytes.fromhex(hex_data)
    store = Capture(Path(db))

    def checkpoint(ph):
        if ph == phase:
            sys.stdout.write(f'PAUSE {ph}\n')
            sys.stdout.flush()
            # Block until the parent kills us (or closes stdin).
            os.read(sys.stdin.fileno(), 1)

    store.correct(channel, int(start_s), data, checkpoint=checkpoint)
    sys.stdout.write('DONE\n')
    sys.stdout.flush()
    return 0


def spawn_paused_worker(db, phase, payload):
    cmd = [sys.executable, '-B', str(PROJECT / 'acceptance.py'), 'worker',
           str(db), CH0, str(SEG_START), payload.hex(), phase]
    child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, cwd=str(PROJECT))
    try:
        chunk = read_line_timeout(child.stdout.fileno())
    except Exception:
        err = b''
        try:
            err = child.stderr.read() if child.stderr else b''
        except Exception:
            pass
        child.kill()
        child.wait(timeout=10)
        raise AcceptanceFailure(f'worker did not reach {phase}: {chunk!r} stderr={err!r}')
    if f'PAUSE {phase}' not in chunk:
        child.kill()
        child.wait(timeout=10)
        raise AcceptanceFailure(f'worker reported unexpected pause line {chunk!r}')
    return child


def kill_worker(child):
    child.kill()
    rc = child.wait(timeout=15)
    try:
        if child.stdin:
            child.stdin.close()
    except OSError:
        pass
    err = child.stderr.read().decode(errors='replace') if child.stderr else ''
    return rc, err


def assert_old_views_delivery(va, vb, wa, wb, original_full, p1, label):
    # Frozen forensic content is untouched.
    if va.window() is not wa and va.window() != wa:
        raise AcceptanceFailure(f'{label}: view A window changed')
    if vb.window() is not wb and vb.window() != wb:
        raise AcceptanceFailure(f'{label}: view B window changed')
    if window_bytes(va.window(), SEG_START, SEG_COUNT) != original_full[SEG_START:SEG_START + SEG_COUNT]:
        raise AcceptanceFailure(f'{label}: A no longer holds original segment bytes')
    if window_bytes(vb.window(), SEG_START, SEG_COUNT) != p1:
        raise AcceptanceFailure(f'{label}: B no longer holds first-correction bytes')
    # Both old views refuse every affected sub-interval.
    for view, name in ((va, 'A'), (vb, 'B')):
        for off, length in ((0, 4096), (123, 77), (SEG_COUNT - 16, 16)):
            idx = SEG_START + off
            try:
                view.release(idx, length)
            except ReleaseBlocked as exc:
                if exc.index != idx:
                    raise AcceptanceFailure(
                        f'{label}: {name} release [{idx},{idx + length}) blocked at '
                        f'{exc.index}, expected {idx}')
            else:
                raise AcceptanceFailure(f'{label}: {name} delivered affected interval [{idx},{idx + length})')
        # A spanning interval reports the first blocked absolute index.
        try:
            view.release(SEG_START - 1024, 2048)
        except ReleaseBlocked as exc:
            if exc.index != SEG_START:
                raise AcceptanceFailure(f'{label}: spanning block index {exc.index} != {SEG_START}')
        else:
            raise AcceptanceFailure(f'{label}: {name} delivered spanning affected interval')
    # Unaffected sub-ranges still deliver the frozen content.
    if va.release(0, 4096) != original_full[0:4096]:
        raise AcceptanceFailure(f'{label}: A prefix delivery mismatch')
    if va.release(49152, 4096) != original_full[49152:53248]:
        raise AcceptanceFailure(f'{label}: A suffix delivery mismatch')
    if vb.release(B_START, 4096) != original_full[B_START:B_START + 4096]:
        raise AcceptanceFailure(f'{label}: B early unaffected delivery mismatch')
    if vb.release(49152, 4096) != original_full[49152:53248]:
        raise AcceptanceFailure(f'{label}: B suffix delivery mismatch')
    log(f'{label}: old views keep forensic content; affected refused, unaffected delivered')


def run(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    db = root / 'capture.sqlite'
    if db.exists():
        raise AcceptanceFailure(f'refusing to reuse non-empty acceptance root {root}')

    # ---- Preload 8 channels x 65,536 samples ---------------------------
    log(f'preloading {len(CHANNELS)} channels x {SAMPLES_PER_CHANNEL} samples in {root}')
    store = Capture.initialize(db)
    patterns = {}
    for ci, channel in enumerate(CHANNELS):
        pattern = bytes((i * 37 + ci * 13 + 11) & 0xFF for i in range(SAMPLES_PER_CHANNEL))
        patterns[channel] = pattern
        with store.session(write=True) as edit:
            added = edit.record(channel, 0, pattern)
        assert added == SAMPLES_PER_CHANNEL, (channel, added)
    # Every connection above is closed by the session/initialize contexts.
    time.sleep(0.2)
    baseline, base_inodes = measure_directory(root)
    log(f'baseline regular-file logical total = {baseline} bytes ({baseline / MIB:.3f} MiB), '
        f'{base_inodes} inode(s): ' + ', '.join(f'{p.name}={p.stat().st_size}' for p in sorted(root.iterdir())))
    meter = SpaceMeter(root, baseline)
    meter.check('baseline')

    original_full = patterns[CH0]
    original_seg = original_full[SEG_START:SEG_START + SEG_COUNT]
    p1 = bytes((i * 3 + 0x40) & 0xFF for i in range(SEG_COUNT))

    # ---- Two overlapping views held across the whole correction campaign --
    with store.review(CH0, 0, SAMPLES_PER_CHANNEL) as va:
        wa = va.window()
        if wa != store.window(CH0, 0, SAMPLES_PER_CHANNEL):
            raise AcceptanceFailure('view A entry Window differs from raw window')

        # Round 1: quarantine then first correction; B is acquired after it.
        store.quarantine(CH0, SEG_START, SEG_COUNT)
        meter.check('round-1 quarantine closed')
        store.correct(CH0, SEG_START, p1)
        meter.check('round-1 correct closed')

        with store.review(CH0, B_START, B_COUNT) as vb:
            wb = vb.window()
            if window_bytes(wb, SEG_START, SEG_COUNT) != p1:
                raise AcceptanceFailure('view B did not freeze the first correction')
            try:
                store.review(CH0, 0, 10).__enter__()
            except CaptureError:
                log('third concurrent review correctly rejected')
            else:
                raise AcceptanceFailure('third review was allowed beyond the two-view cap')

            # Rounds 2..24: alternate quarantine and correction on the same segment.
            p_last = p1
            for r in range(2, 25):
                store.quarantine(CH0, SEG_START, SEG_COUNT)
                meter.check(f'round-{r} quarantine closed')
                payload = bytes((r * 17 + (i % 251) + (i // 251)) & 0xFF
                                for i in range(SEG_COUNT))
                store.correct(CH0, SEG_START, payload)
                p_last = payload
                meter.check(f'round-{r} correct closed')
            log('24 quarantine/correct rounds completed')

            assert_old_views_delivery(va, vb, wa, wb, original_full, p1, 'after-rounds')

            # ---- Kill scenario 1: force-exit at before_commit -------------
            store.quarantine(CH0, SEG_START, SEG_COUNT)
            meter.check('kill1 setup quarantine closed')
            k1_payload = bytes([0x11]) * SEG_COUNT
            child = spawn_paused_worker(db, 'before_commit', k1_payload)
            try:
                total, extra, _ = meter.check('kill1 before_commit pause', pids=[child.pid])
                log(f'kill1 paused at before_commit: total={total} extra={extra}')
                # Other readers complete and see the committed original-side bytes.
                seen = store.window(CH0, SEG_START, SEG_COUNT).runs[0][1]
                if seen != p_last:
                    raise AcceptanceFailure('before_commit reader saw uncommitted/wrong bytes')
                if db_quarantine_count(db, CH0, SEG_START, SEG_COUNT) != SEG_COUNT:
                    raise AcceptanceFailure('before_commit: quarantine not visible to readers')
                # Old view delivery paths still complete through fresh connections.
                if va.release(0, 64) != original_full[0:64]:
                    raise AcceptanceFailure('A unaffected release failed during before_commit pause')
                assert_old_views_delivery(va, vb, wa, wb, original_full, p1, 'kill1-pause')
            finally:
                rc, err = kill_worker(child)
            log(f'kill1 worker exit status {rc} (stderr={err.strip()[:200]!r})')
            meter.check('kill1 after SIGKILL before reopen')

            reopened = Capture(db)
            seen = reopened.window(CH0, SEG_START, SEG_COUNT).runs[0][1]
            if seen != p_last:
                raise AcceptanceFailure(
                    f'after before_commit kill: bytes rolled back wrong: '
                    f'first8={seen[:8].hex()} expected={p_last[:8].hex()}')
            qc = db_quarantine_count(db, CH0, SEG_START, SEG_COUNT)
            if qc != SEG_COUNT:
                raise AcceptanceFailure(f'after before_commit kill: quarantine lost ({qc})')
            log('kill1 reopen preserved pre-commit bytes and all quarantine rows')
            # Normalize: same-byte correct lifts the preserved quarantine.
            reopened.correct(CH0, SEG_START, p_last)
            meter.check('kill1 cleanup same-byte correct')
            assert_old_views_delivery(va, vb, wa, wb, original_full, p1, 'after-kill1-reopen')

            # ---- Kill scenario 2: force-exit at after_commit --------------
            store.quarantine(CH0, SEG_START, SEG_COUNT)
            meter.check('kill2 setup quarantine closed')
            k2_payload = bytes([0x22]) * SEG_COUNT
            child = spawn_paused_worker(db, 'after_commit', k2_payload)
            try:
                total, extra, _ = meter.check('kill2 after_commit pause', pids=[child.pid])
                log(f'kill2 paused at after_commit: total={total} extra={extra}')
                seen = store.window(CH0, SEG_START, SEG_COUNT).runs[0][1]
                if seen != k2_payload:
                    raise AcceptanceFailure('after_commit reader did not see durable correction')
                if db_quarantine_count(db, CH0, SEG_START, SEG_COUNT) != 0:
                    raise AcceptanceFailure('after_commit: quarantine was not lifted durably')
                if va.release(0, 64) != original_full[0:64]:
                    raise AcceptanceFailure('A unaffected release failed during after_commit pause')
                assert_old_views_delivery(va, vb, wa, wb, original_full, p1, 'kill2-pause')
            finally:
                rc, err = kill_worker(child)
            log(f'kill2 worker exit status {rc} (stderr={err.strip()[:200]!r})')
            meter.check('kill2 after SIGKILL before reopen')

            reopened = Capture(db)
            seen = reopened.window(CH0, SEG_START, SEG_COUNT).runs[0][1]
            if seen != k2_payload:
                raise AcceptanceFailure('after after_commit kill: committed bytes not preserved')
            qc = db_quarantine_count(db, CH0, SEG_START, SEG_COUNT)
            if qc != 0:
                raise AcceptanceFailure(f'after after_commit kill: quarantine still present ({qc})')
            log('kill2 reopen preserved committed bytes and lifted quarantine')
            assert_old_views_delivery(va, vb, wa, wb, original_full, p1, 'after-kill2-reopen')

            # ---- Restore the corrected segment to the very first bytes -----
            store.quarantine(CH0, SEG_START, SEG_COUNT)
            meter.check('restore quarantine closed')
            store.correct(CH0, SEG_START, original_seg)
            meter.check('restore correct-to-original closed')
            if store.window(CH0, SEG_START, SEG_COUNT).runs[0][1] != original_seg:
                raise AcceptanceFailure('restore did not bring original bytes back')

            # Isolation elsewhere must not affect this channel's delivery.
            with store.session(write=True) as edit:
                edit.record('ch1', 0, patterns['ch1'][0:1024])
            store.quarantine('ch1', 0, 1024)
            meter.check('extra channel quarantine closed')

            assert_old_views_delivery(va, vb, wa, wb, original_full, p1, 'final-old-views')

            # Invalid release parameters stay CaptureError.
            for bad in ((0, 0), (0, 65537), (-1, 10), (0, True), (65530, 10)):
                try:
                    va.release(*bad)
                except ReleaseBlocked:
                    raise AcceptanceFailure(f'invalid release {bad} raised ReleaseBlocked')
                except CaptureError:
                    pass
                else:
                    raise AcceptanceFailure(f'invalid release {bad} did not raise')

    # Both views are now closed; their slots are free and use is rejected.
    for view, name in ((va, 'A'), (vb, 'B')):
        try:
            view.window()
        except CaptureError:
            pass
        else:
            raise AcceptanceFailure(f'closed view {name} still serves window()')
        try:
            view.release(0, 1)
        except CaptureError:
            pass
        else:
            raise AcceptanceFailure(f'closed view {name} still serves release()')
    log('old views closed and rejected for further use')

    # The two slots are free again: a fresh review delivers current readings.
    with store.review(CH0, SEG_START, SEG_COUNT) as fresh:
        delivered = fresh.release(SEG_START, SEG_COUNT)
        if delivered != original_seg:
            raise AcceptanceFailure('fresh view did not deliver restored original segment')
        if fresh.window().runs[0][1] != original_seg:
            raise AcceptanceFailure('fresh view window mismatch')
    meter.check('fresh review delivery')

    final_total, final_inodes = measure_directory(root)
    peak_extra = meter.peak - baseline
    log(f'SPACE REPORT: baseline={baseline} ({baseline / MIB:.3f} MiB) '
        f'peak={meter.peak} ({meter.peak / MIB:.3f} MiB) at {meter.peak_point} '
        f'peak_extra={peak_extra} ({peak_extra / MIB:.3f} MiB), '
        f'final={final_total} ({final_total / MIB:.3f} MiB), checks={meter.points}, inodes={final_inodes}')
    if peak_extra > SPACE_BUDGET:
        raise AcceptanceFailure(f'peak space over baseline {peak_extra} exceeds 6 MiB')
    log('ACCEPTANCE PASS')
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == 'worker':
        return worker_main(argv[2:])
    root = argv[1] if len(argv) > 1 else tempfile.mkdtemp(prefix='qd-accept-', dir='/tmp')
    try:
        return run(root)
    except AcceptanceFailure as exc:
        print(f'[accept] FAIL: {exc}', file=sys.stderr, flush=True)
        return 1
    except Exception:
        import traceback
        traceback.print_exc()
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
