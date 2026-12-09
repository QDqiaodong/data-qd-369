"""Tests for in-place compact_samples and its transparent storage merge."""
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

PROJECT = Path(__file__).resolve().parent
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from capture_store import (  # noqa: E402
    Capture, CaptureError, RetiredSample, SampleConflict, Window)
import acceptance_compact as ac  # noqa: E402


def forensic_store(path):
    """The task's [100,105) fixture: 100=zero, 101=A, 103=C; 102/104 holes."""
    store = Capture.initialize(path)
    with store.session(write=True) as editor:
        editor.record('probe', 100, b'\x00A')
        editor.record('probe', 103, b'C')
    return store


ORIGINAL_FORENSIC = Window(
    runs=((100, b'\x00A'), (103, b'C')),
    holes=((102, 103), (104, 105)))
FINAL_FORENSIC = bytes([0x00, 0x41, 0x44, 0x43, 0x45])


class CompactBasicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store = forensic_store(self.path)

    def test_compact_preserves_values_zero_and_holes(self):
        self.assertIsNone(self.store.compact_samples('probe', 100, 5))
        self.assertEqual(self.store.window('probe', 100, 5), ORIGINAL_FORENSIC)
        # The legacy rows for the migrated span are gone; the packed extent
        # carries the byte array and the presence bitmap.
        with sqlite3.connect(f'file:{self.path}?mode=ro', uri=True) as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM sample WHERE channel='probe' "
                    'AND idx BETWEEN 100 AND 104').fetchone()[0], 0)
            row = conn.execute(
                'SELECT start, count, data, present FROM sample_packed '
                "WHERE channel='probe'").fetchone()
        self.assertEqual(row[:2], (100, 5))
        # Exact packed bytes: [0x00, 'A', placeholder-at-gap, 'C', gap].
        self.assertEqual(row[2], bytes([0x00, 0x41, 0x00, 0x43, 0x00]))
        # Bitmap bits for offsets 0,1,3 -> 0b00001011 = 0x0b.
        self.assertEqual(row[3], b'\x0b')

    def test_repeat_compaction_is_stable(self):
        self.store.compact_samples('probe', 100, 5)
        self.store.compact_samples('probe', 100, 5)
        self.assertEqual(self.store.window('probe', 100, 5), ORIGINAL_FORENSIC)
        with sqlite3.connect(f'file:{self.path}?mode=ro', uri=True) as conn:
            rows = conn.execute(
                "SELECT start, count FROM sample_packed WHERE channel='probe'"
            ).fetchall()
        self.assertEqual(rows, [(100, 5)])

    def test_identical_resend_returns_zero_and_conflict_names_index(self):
        self.store.compact_samples('probe', 100, 5)
        with self.store.session(write=True) as editor:
            # Resending only the stored positions' exact bytes (holes omitted
            # is not possible in one contiguous call; resend the three stored
            # bytes as their own run via the two runs).
            self.assertEqual(editor.record('probe', 100, b'\x00A'), 0)
            self.assertEqual(editor.record('probe', 103, b'C'), 0)
            with self.assertRaises(SampleConflict) as fail:
                editor.record('probe', 100, b'\x01A')
            self.assertEqual(fail.exception.index, 100)
        # Rollback of the failed batch leaves the zero intact.
        self.assertEqual(self.store.window('probe', 100, 5), ORIGINAL_FORENSIC)

    def test_conflict_with_suffix_leaves_suffix_as_gap_then_extends(self):
        self.store.compact_samples('probe', 100, 5)
        with self.assertRaises(SampleConflict) as fail:
            with self.store.session(write=True) as editor:
                editor.record('probe', 100, b'\x01' + b'Q' * 7)
        self.assertEqual(fail.exception.index, 100)
        # The failed batch rolled back: the original two runs/gaps remain and
        # the new suffix [105,109) was never inserted.
        self.assertEqual(self.store.window('probe', 100, 5), ORIGINAL_FORENSIC)
        w = self.store.window('probe', 100, 9)
        self.assertEqual(w.runs, ((100, b'\x00A'), (103, b'C')))
        self.assertEqual(w.holes, ((102, 103), (104, 109)))
        # Same-value overlap carrying a new suffix counts only new bytes.
        payload = bytes([0x00, 0x41]) + b'D' + bytes([0x43, 0x45]) + b'WXYZ'
        with self.store.session(write=True) as editor:
            added = editor.record('probe', 100, payload)
        self.assertEqual(added, 6)  # fills 102, 104 (2) + suffix 105..108 (4)
        full = FINAL_FORENSIC + b'WXYZ'
        self.assertEqual(self.store.window('probe', 100, 9),
                         Window(((100, full),), ()))

    def test_overlapping_compactions_merge_into_one_span(self):
        with self.store.session(write=True) as editor:
            editor.record('other', 0, bytes(range(200)))
        self.store.compact_samples('other', 0, 100)
        self.store.compact_samples('other', 50, 100)
        with sqlite3.connect(f'file:{self.path}?mode=ro', uri=True) as conn:
            rows = conn.execute(
                "SELECT start, count FROM sample_packed WHERE channel='other'"
            ).fetchall()
        self.assertEqual(rows, [(0, 150)])
        w = self.store.window('other', 0, 200)
        self.assertEqual(w.holes, ())
        self.assertEqual(b''.join(b for _, b in w.runs), bytes(range(200)))

    def test_validation_matches_window_and_retirement(self):
        for channel in ('', 'bad name', 123, None):
            with self.assertRaises(CaptureError):
                self.store.compact_samples(channel, 0, 10)
        for start, count in ((-1, 1), (0, 65537), (True, 10), (2 ** 63 - 1, 1)):
            with self.assertRaises(CaptureError):
                self.store.compact_samples('probe', start, count)
        with self.assertRaises(CaptureError):
            self.store.compact_samples('probe', 100, 5, checkpoint=123)
        # Retirement boundary is enforced.
        arc = Path(self.tmp) / 'a.sqlite'
        self.store.archive_prefix({'probe': 105}, arc)
        self.store.retire_prefix(arc)
        with self.assertRaises(RetiredSample) as fail:
            self.store.compact_samples('probe', 100, 5)
        self.assertEqual(fail.exception.index, 100)
        # A window entirely at/after the new bound validates (empty of data).
        self.assertIsNone(self.store.compact_samples('probe', 105, 16))


class CompactSnapshotAndConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store = forensic_store(self.path)

    def test_open_read_session_keeps_entry_viewpoint(self):
        with self.store.session() as view:
            self.assertEqual(view.window('probe', 100, 5), ORIGINAL_FORENSIC)
            self.store.compact_samples('probe', 100, 5)
            # The session's pinned snapshot still shows the two original gaps.
            self.assertEqual(view.window('probe', 100, 5), ORIGINAL_FORENSIC)
            # A fresh session reflects the compacted layout (same logical view).
            self.assertEqual(self.store.window('probe', 100, 5), ORIGINAL_FORENSIC)
        # After the old session closes, new reads see the packed state too.
        self.assertEqual(self.store.window('probe', 100, 5), ORIGINAL_FORENSIC)

    def test_prepared_checkpoint_blocks_and_thread_write_is_preserved(self):
        entered = threading.Event()
        release = threading.Event()
        outcome = {}

        def checkpoint(phase):
            self.assertEqual(phase, 'prepared')
            entered.set()
            self.assertTrue(release.wait(15))

        def run_compact():
            try:
                outcome['ret'] = self.store.compact_samples(
                    'probe', 100, 5, checkpoint=checkpoint)
            except BaseException as exc:  # pragma: no cover - reported below
                outcome['exc'] = exc

        worker = threading.Thread(target=run_compact)
        worker.start()
        try:
            self.assertTrue(entered.wait(15), 'prepared checkpoint never fired')
            # While the conversion is paused, another connection/thread writes
            # into a gap inside the prepared window.
            with self.store.session(write=True) as editor:
                added = editor.record('probe', 102, b'D')
            self.assertEqual(added, 1)
            release.set()
            worker.join(20)
            self.assertFalse(worker.is_alive())
            self.assertIsNone(outcome.get('exc'))
            self.assertIsNone(outcome.get('ret'))
        finally:
            release.set()
            worker.join(5)
        w = self.store.window('probe', 100, 5)
        self.assertEqual(w, Window(
            runs=((100, bytes([0x00, 0x41, 0x44, 0x43])),),
            holes=((104, 105),)))

    def test_subprocess_kill_at_prepared_then_reconvert(self):
        db = self.path
        worker = subprocess.Popen(
            [sys.executable, '-B', str(PROJECT / 'acceptance_compact.py'),
             'compact-worker', str(db), 'probe', '100', '5'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=str(PROJECT))
        try:
            chunk = ac.read_line(worker.stdout.fileno(), timeout=30)
            self.assertIn('PAUSE prepared', chunk)
            ac.run_write_worker(db, 'probe', 102, 0x44)
            rc, err = ac.hard_kill(worker)
            self.assertEqual(rc, -9, err)
        finally:
            if worker.poll() is None:
                ac.hard_kill(worker)
        reopened = Capture(db)
        self.assertEqual(reopened.window('probe', 100, 5), Window(
            runs=((100, bytes([0x00, 0x41, 0x44, 0x43])),),
            holes=((104, 105),)))
        # Reconvert and let the pause-time fill of 104 land, then release.
        worker = subprocess.Popen(
            [sys.executable, '-B', str(PROJECT / 'acceptance_compact.py'),
             'compact-worker', str(db), 'probe', '100', '5'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=str(PROJECT))
        try:
            chunk = ac.read_line(worker.stdout.fileno(), timeout=30)
            self.assertIn('PAUSE prepared', chunk)
            ac.run_write_worker(db, 'probe', 104, 0x45)
            ac.release(worker)
            done = ac.read_line(worker.stdout.fileno(), timeout=60)
            rc = worker.wait(timeout=60)
            err = worker.stderr.read().decode(errors='replace')
            self.assertIn('DONE compact', done)
            self.assertEqual(rc, 0, err)
        finally:
            if worker.poll() is None:
                ac.hard_kill(worker)
        self.assertEqual(Capture(db).window('probe', 100, 5),
                         Window(((100, FINAL_FORENSIC),), ()))


class CompactIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.path = self.root / 'capture.sqlite'
        self.store = Capture.initialize(self.path)
        self.ch = 'wave'
        self.pattern = bytes((i * 53 + 7) & 0xFF for i in range(256))
        with self.store.session(write=True) as editor:
            editor.record(self.ch, 0, self.pattern)
        self.store.compact_samples(self.ch, 0, 256)

    def test_quarantine_correct_and_review_on_compacted(self):
        self.store.quarantine(self.ch, 32, 32)
        corrected = bytes([0x7E]) * 32
        self.assertIsNone(self.store.correct(self.ch, 32, corrected))
        got = b''.join(b for _, b in self.store.window(self.ch, 0, 256).runs)
        self.assertEqual(got[:32], self.pattern[:32])
        self.assertEqual(got[32:64], corrected)
        self.assertEqual(got[64:], self.pattern[64:])
        with self.store.review(self.ch, 0, 256) as view:
            self.assertEqual(view.release(0, 16), self.pattern[:16])
            self.assertEqual(view.release(200, 10), self.pattern[200:210])
            # The corrected range is no longer quarantined, so delivery works.
            self.assertEqual(view.release(32, 32), corrected)

    def test_clock_match_uses_compacted_values(self):
        other = 'other'
        other_pattern = bytes((i * 29 + 3) & 0xFF for i in range(256))
        with self.store.session(write=True) as editor:
            editor.record(other, 0, other_pattern)
        self.store.set_clock(self.ch, [(0, 256, 0, 1)])
        self.store.set_clock(other, [(0, 256, 0, 1)])
        with self.store.session() as view:
            pairs = view.match((self.ch, 0, 256), (other, 0, 256), 0)
        self.assertEqual(len(pairs), 256)
        self.assertEqual(pairs[0], (0, 0, 0, 0, self.pattern[0], other_pattern[0]))
        self.assertEqual(pairs[-1], (255, 255, 255, 255,
                                     self.pattern[255], other_pattern[255]))

    def test_archive_and_retire_compacted_window(self):
        arc_dir = self.root / 'archives'
        arc_dir.mkdir()
        archive = arc_dir / 'a.sqlite'
        self.store.archive_prefix({self.ch: 256}, archive)
        archived = Capture.archived_window(archive, self.ch, 0, 256)
        self.assertEqual(b''.join(b for _, b in archived.runs), self.pattern)
        self.assertEqual(archived.holes, ())
        self.assertIsNone(self.store.retire_prefix(archive))
        with self.assertRaises(RetiredSample) as fail:
            self.store.window(self.ch, 255, 1)
        self.assertEqual(fail.exception.index, 255)
        # Live writes just past the boundary still work.
        with self.store.session(write=True) as editor:
            self.assertEqual(editor.record(self.ch, 256, b'live'), 4)
        self.assertEqual(self.store.window(self.ch, 256, 4).runs[0][1], b'live')
        # Reopen keeps the boundary.
        with self.assertRaises(RetiredSample):
            Capture(self.path).window(self.ch, 0, 1)
        self.store.reclaim()
        self.assertEqual(
            Capture(self.path).window(self.ch, 256, 4).runs[0][1], b'live')

    def test_old_raw_schema_database_opens_and_compacts(self):
        old_path = self.root / 'old.sqlite'
        conn = sqlite3.connect(old_path)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('''CREATE TABLE sample (
            channel TEXT, idx INTEGER, val INTEGER NOT NULL
            CHECK(val BETWEEN 0 AND 255),
            PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
        conn.executemany('INSERT INTO sample VALUES (?,?,?)',
                         [('legacy', i, i & 0xFF)
                          for i in range(64) if i != 7])
        conn.commit()
        conn.close()
        store = Capture(old_path)
        self.assertEqual(store.holes('legacy', 0, 64), ((7, 8),))
        self.assertIsNone(store.compact_samples('legacy', 0, 64))
        self.assertEqual(store.holes('legacy', 0, 64), ((7, 8),))
        with store.session(write=True) as editor:
            self.assertEqual(editor.record('legacy', 7, bytes([7])), 1)
        self.assertEqual(store.window('legacy', 0, 64).holes, ())


class CompactAcceptanceScriptTests(unittest.TestCase):
    """The repository's end-to-end compact acceptance script passes."""

    def test_all_acceptance_scenarios(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.assertEqual(ac.run_forensic(root / 'forensic') is not None, True)
        self.assertEqual(ac.run_compat(root / 'compat') is not None, True)
        db = ac.run_disk(root / 'disk')
        total = sum(p.stat().st_size
                    for p in (root / 'disk').rglob('*') if p.is_file())
        self.assertLessEqual(total, ac.DISK_BUDGET)
        self.assertTrue(Path(db).exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
