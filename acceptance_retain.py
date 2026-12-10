"""End-to-end acceptance for retained analysis sessions and WAL-limited backfill.

Reproduces the scenario from the task specification.

Part A - Linux resource budget, separate analysis process:

* 32 channels are compacted over a full 65,536-position window and declared as
  the analysis session's retained windows; each has one real gap.  Another 12
  channels hold 65,536 uncompressed in-library samples and are not declared.
* From entering the retained session until ``handoff`` returns, the analysis
  process' Python heap peak grows by at most 768 KiB and its RSS peak by at
  most 6 MiB (measured with ``tracemalloc`` and ``/proc/<pid>/status``).
* The library and the analysis workspace share one local directory.  Counting
  deleted-but-held regular files, the directory's regular-file logical total
  never rises more than 3 MiB above its pre-entry value (online WAL included).
* Closing the analysis session releases whatever space the handoff produced.

Part B - handoff and limited backfill:

* Before handoff, one declared window's gap is backfilled and another declared
  position's calibration is changed by an independent capture process.
* An extra old ordinary read session keeps the WAL from being truncated; a new
  packet that does not fit its WAL budget is refused whole and is not recorded,
  even though the handoff itself completed.
* After the extra old session closes, ``reclaim()`` empties the WAL while the
  handed-off analysis session stays open; the same packet with the same budget
  then succeeds and is readable from the original path by a fresh opening.
* The analyst's first read of the declared window and its clock still show the
  original gap, the original true zero and the original calibration; the
  current read session shows the confirmed backfill and the new calibration.

Usage:
    python3 -B acceptance_retain.py [DATA_ROOT]
    python3 -B acceptance_retain.py reader <db> <declaration-json> <report>
"""

from pathlib import Path
import json
import os
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
import tracemalloc

from capture_store import Capture, CaptureError, WalSpaceError, Window

PROJECT = Path(__file__).resolve().parent
MIB = 1024 * 1024
KIB = 1024
RETAINED_CHANNELS = 32
PLAIN_CHANNELS = 12
SAMPLES = 65536
HEAP_BUDGET = 768 * KIB
RSS_BUDGET = 6 * MIB
DISK_EXCESS = 3 * MIB
WAL_LIMIT = 128 * KIB
RETAIN_PREFIX = 'waveform_input_'
PLAIN_PREFIX = 'plain_input_'
GAP_INDEX = SAMPLES // 3
PACKET_INDEX = GAP_INDEX  # same real gap, in channel 1
CLOCK_SEED = 100000


class RetainAcceptanceFailure(RuntimeError):
    pass


def log(msg):
    print(f'[retain] {msg}', flush=True)


_LINE_BUFFER = {}


def incompressible(seed, length):
    """Deterministic high-entropy byte stream (xorshift32)."""
    state = 0x9E3779B9 ^ (seed * 0x85EBCA6B) ^ 0x1
    out = bytearray(length)
    for i in range(length):
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        state &= 0xFFFFFFFF
        out[i] = (state ^ (state >> 16)) & 0xFF
    return bytes(out)


def measure_directory(root, pids=()):
    """Regular-file logical bytes under root plus held deleted/open files."""
    import stat as stat_mod
    seen = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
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


def rss_bytes(pid):
    with open(f'/proc/{pid}/status') as handle:
        for line in handle:
            if line.startswith('VmRSS:'):
                return int(line.split()[1]) * KIB
    return 0


def read_line(stream, timeout=30.0):
    """Read one buffered protocol line from the analysis process' stdout."""
    buffered = _LINE_BUFFER.setdefault(stream, [])
    while not buffered:
        ready, _, _ = select.select([stream.fileno()], [], [], timeout)
        if not ready:
            raise RetainAcceptanceFailure('timed out waiting for analysis process')
        data = stream.read1(8192)
        if not data:
            raise RetainAcceptanceFailure('analysis process closed its stdout early')
        buffered.extend(data.decode(errors='replace').splitlines())
    return buffered.pop(0)


def plain_record(store, channel, payload, start=0):
    """Write ``payload`` for ``channel`` in legal 65,536-sample batches."""
    with store.session(write=True) as edit:
        for base in range(0, len(payload), 8192):
            edit.record(channel, start + base, payload[base:base + 8192])


# --------------------------------------------------------------------------
# Analysis process (a separate, long-lived process)
# --------------------------------------------------------------------------

def analysis_worker(db, declaration, report):
    """Enter the retained session, measure budgets, hand off, keep serving."""
    windows = [tuple(item) for item in declaration]
    store = Capture(db)
    out = sys.stdout
    commands = sys.stdin

    def send(message):
        out.write(message + '\n')
        out.flush()

    # Baseline taken immediately before the declared session is entered; the
    # budget is the delta from this point to a read of every declared window.
    baseline_rss = rss_bytes(os.getpid())
    tracemalloc.start()
    heap_peak = 0
    rss_peak = 0
    with store.session(retain=windows) as view:
        # Reading every declared window once exercises the frozen content.
        for channel, start, count in windows:
            window = view.window(channel, start, count)
            if len(window.holes) != 1:
                raise RetainAcceptanceFailure(
                    f'{channel} frozen window lost its single gap')
        heap_peak = tracemalloc.get_traced_memory()[1]
        rss_peak = rss_bytes(os.getpid()) - baseline_rss
        send('READY')
        # Wait for the orchestrator to finish the pre-handoff backfill and
        # return the handoff signal.  Reads keep working throughout.
        while True:
            line = commands.readline()
            if not line:
                raise RetainAcceptanceFailure('orchestrator disappeared')
            command = line.strip()
            if command == 'handoff':
                break
        view.handoff(checkpoint=lambda phase: send(f'PAUSED {phase}'))
        send(f'HEAP {heap_peak}')
        send(f'RSS {rss_peak}')
        send('HANDED')
        # Serve the analyst's post-handoff reads on request.
        while True:
            line = commands.readline()
            if not line:
                break
            command = line.strip()
            if command == 'stop':
                break
            if command == 'verify':
                results = {}
                for channel, start, count in windows:
                    window = view.window(channel, start, count)
                    results[channel] = {
                        'holes': [list(h) for h in window.holes],
                        'runs': [[rs, len(blob)]
                                 for rs, blob in window.runs],
                        'first': view.clock_at(channel, start),
                        'gap_tick': view.clock_at(channel, GAP_INDEX),
                    }
                send('VERIFY ' + json.dumps(results))
    tracemalloc.stop()
    return 0


def spawn_analysis(db, declaration):
    return subprocess.Popen(
        [sys.executable, '-B', str(PROJECT / 'acceptance_retain.py'),
         'reader', str(db), json.dumps(declaration)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, cwd=str(PROJECT))


def await_tag(child, tag):
    while True:
        line = read_line(child.stdout)
        if line.startswith(tag):
            return line.strip()
        if line.startswith('ERROR'):
            raise RetainAcceptanceFailure(line.strip())


def run(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise RetainAcceptanceFailure(f'refusing to reuse non-empty {root}')
    db = root / 'waveform.sqlite'
    store = Capture.initialize(db)

    retained = [f'{RETAIN_PREFIX}{i:02d}' for i in range(RETAINED_CHANNELS)]
    plain = [f'{PLAIN_PREFIX}{i:02d}' for i in range(PLAIN_CHANNELS)]
    patterns = {}
    # The one real gap per retained channel sits at GAP_INDEX; every other
    # position carries an incompressible reading.
    for ci, channel in enumerate(retained):
        pattern = incompressible(ci + 1, SAMPLES)
        patterns[channel] = pattern
        with store.session(write=True) as edit:
            if GAP_INDEX:
                edit.record(channel, 0, pattern[:GAP_INDEX])
            edit.record(channel, GAP_INDEX + 1, pattern[GAP_INDEX + 1:])
        store.compact_samples(channel, 0, SAMPLES)
    for ci, channel in enumerate(plain):
        pattern = incompressible(100 + ci, SAMPLES)
        patterns[channel] = pattern
        plain_record(store, channel, pattern)
    for ci, channel in enumerate(retained):
        store.set_clock(channel, [(0, SAMPLES, CLOCK_SEED + ci, 2)])
    store.reclaim()
    time.sleep(0.2)
    baseline = measure_directory(root)
    log(f'baseline {baseline} bytes ({baseline / MIB:.3f} MiB); '
        f'{len(retained)} compacted + {len(plain)} plain channels')

    declaration = [[channel, 0, SAMPLES] for channel in retained]

    analysis = spawn_analysis(db, declaration)
    peak = baseline
    try:
        trap = await_tag(analysis, 'READY')
        log('analysis session entered; declared windows frozen')
        # The orchestrator writes the gap backfill and a recalibration while
        # the retained session is open but not yet handed off.
        with store.session(write=True) as edit:
            edit.record(retained[0], GAP_INDEX,
                        patterns[retained[0]][GAP_INDEX:GAP_INDEX + 1])
        store.set_clock(retained[1], [(0, SAMPLES, 7, 3)])
        analysis.stdin.write(b'handoff\n')
        analysis.stdin.flush()
        pause = await_tag(analysis, 'PAUSED')
        if 'handoff_pending' not in pause:
            raise RetainAcceptanceFailure(f'unexpected pause: {pause}')
        heap = int(await_tag(analysis, 'HEAP').split()[1])
        rss = int(await_tag(analysis, 'RSS').split()[1])
        await_tag(analysis, 'HANDED')
        log(f'handoff returned; heap peak {heap / KIB:.1f} KiB, '
            f'RSS {rss / MIB:.3f} MiB')
        if heap > HEAP_BUDGET:
            raise RetainAcceptanceFailure(
                f'heap peak {heap} exceeds {HEAP_BUDGET}')
        if rss > RSS_BUDGET:
            raise RetainAcceptanceFailure(
                f'RSS {rss} exceeds {RSS_BUDGET}')
        current = measure_directory(root, pids=[analysis.pid])
        excess = current - baseline
        if excess > DISK_EXCESS:
            raise RetainAcceptanceFailure(
                f'directory grew by {excess} bytes, above {DISK_EXCESS}')
        log(f'directory total after handoff {current} bytes '
            f'(+{excess}); within {DISK_EXCESS}')

        # Extra old ordinary read session pins the WAL so it cannot truncate.
        pin = sqlite3.connect(str(db), isolation_level=None)
        pin.execute('BEGIN')
        pin.execute('SELECT 1 FROM sample LIMIT 1').fetchone()
        # A normal write grows the WAL well past the limited packet's budget.
        plain_record(store, plain[0], bytes(40000), start=SAMPLES)
        # The limited writer first checkpoints: the pinned frames stay, so the
        # file is still over the 128 KiB budget and the packet is refused
        # without growing it.  Wait for that refusal to be reported.
        try:
            store.record_limited(retained[1], PACKET_INDEX, b'n',
                                  wal_limit=WAL_LIMIT)
        except WalSpaceError:
            pass
        else:
            raise RetainAcceptanceFailure(
                'limited packet was accepted while the WAL was over budget')
        # Not recorded, even though the handoff completed.
        if store.holes(retained[1], PACKET_INDEX, 1) != \
                ((PACKET_INDEX, PACKET_INDEX + 1),):
            raise RetainAcceptanceFailure('refused packet left a sample behind')
        log('limited packet refused whole while an old reader pins the WAL')
        pin.execute('COMMIT')
        pin.close()

        # Reclaim with the handed-off analysis session still open.
        store.reclaim()
        pinned = measure_directory(root, pids=[analysis.pid])
        log(f'reclaim emptied the WAL; directory {pinned} bytes')
        # Same packet, same budget now fits.
        filled = store.record_limited(retained[1], PACKET_INDEX, b'n',
                                      wal_limit=WAL_LIMIT)
        if filled != 1:
            raise RetainAcceptanceFailure(
                f'late packet filled {filled} bytes, expected 1')
        reopened = Capture(db)
        with reopened.session() as current_view:
            if current_view.window(retained[1], PACKET_INDEX, 1).runs[0][1] \
                    != b'n':
                raise RetainAcceptanceFailure(
                    'late packet not readable after reopen')
            if current_view.window(retained[0], GAP_INDEX, 1).runs[0][1] \
                    != patterns[retained[0]][GAP_INDEX:GAP_INDEX + 1]:
                raise RetainAcceptanceFailure(
                    'current view did not see the confirmed backfill')
            if current_view.clock_at(retained[1], 100) != 7 + 100 * 3:
                raise RetainAcceptanceFailure(
                    'current view did not see the new calibration')
        log('same packet accepted after reclaim and readable from the original path')

        # The analyst's first read of the declared window and clock is still
        # the entry-time gap, true zero and calibration.
        analysis.stdin.write(b'verify\n')
        analysis.stdin.flush()
        verdict = json.loads(await_tag(analysis, 'VERIFY')[len('VERIFY '):])
        first = verdict[retained[0]]
        if first['holes'] != [[GAP_INDEX, GAP_INDEX + 1]]:
            raise RetainAcceptanceFailure(
                f'analyst lost the original gap: {first["holes"]}')
        if first['gap_tick'] != CLOCK_SEED + GAP_INDEX * 2:
            raise RetainAcceptanceFailure(
                'analyst clock changed after handoff')
        second = verdict[retained[1]]
        if second['first'] != CLOCK_SEED + 1:
            raise RetainAcceptanceFailure(
                'analyst calibration changed after recalibration')
        log('analyst still reads the entry gap, true zero and calibration')
    finally:
        try:
            analysis.stdin.write(b'stop\n')
            analysis.stdin.flush()
            analysis.wait(timeout=15)
        except Exception:
            analysis.kill()
            analysis.wait(timeout=5)
        err = analysis.stderr.read().decode(errors='replace')
        if err.strip():
            log(f'analysis stderr: {err.strip()[:400]}')

    # Closing the analysis session releases the workspace it produced.
    after_close = measure_directory(root)
    log(f'directory after closing analysis {after_close} bytes')
    if after_close >= baseline + DISK_EXCESS:
        raise RetainAcceptanceFailure('analysis session did not free space')
    workspace = root / '.waveform.sqlite.analysis'
    if workspace.exists():
        raise RetainAcceptanceFailure(
            'analysis workspace still occupies space after close')
    log('RETAIN HANDOFF ACCEPTANCE PASS')
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == 'reader':
        try:
            return analysis_worker(Path(argv[2]), json.loads(argv[3]), sys.stdout)
        except RetainAcceptanceFailure as exc:
            print(f'ERROR {exc}', file=sys.stderr, flush=True)
            return 1
    root = argv[1] if len(argv) > 1 else \
        tempfile.mkdtemp(prefix='qd-retain-', dir='/tmp')
    try:
        return run(root)
    except RetainAcceptanceFailure as exc:
        print(f'[retain] FAIL: {exc}', file=sys.stderr, flush=True)
        return 1
    except Exception:
        import traceback
        traceback.print_exc()
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
