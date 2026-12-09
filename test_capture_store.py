from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from capture_store import Capture, CaptureError, SampleConflict, Window
from scenario import interrupted, seed


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / 'capture.sqlite'
        self.store = seed(self.path)

    def test_sparse_windows_and_zero_sample(self):
        self.assertEqual(self.store.window('probe', 99, 8), Window(((100, b'AB'), (104, b'EF')), ((99, 100), (102, 104), (106, 107))))
        with self.store.session(write=True) as edit:
            self.assertEqual(edit.record('probe', 101, b'B\0DE'), 2)
            self.assertEqual(edit.record('probe', 101, b'B\0DE'), 0)
        self.assertEqual(self.store.window('probe', 100, 6), Window(((100, b'AB\0DEF'),), ()))

    def test_conflict_aborts_batch_and_names_offset(self):
        with self.assertRaises(SampleConflict) as fail, self.store.session(write=True) as edit:
            edit.record('probe', 102, b'CD')
            edit.record('probe', 103, b'X')
        self.assertEqual(fail.exception.index, 103)
        self.assertEqual(self.store.holes('probe', 100, 6), ((102, 104),))

    def test_real_reader_snapshot_and_writer_crash(self):
        self.assertEqual(interrupted(self.path), (((102, 104),), -9))
        reopened = Capture(self.path)
        with reopened.session() as old:
            with reopened.session(write=True) as edit:
                edit.record('probe', 102, b'CD')
            self.assertEqual(old.window('probe', 100, 6).holes, ((102, 104),))
            self.assertEqual(reopened.window('probe', 100, 6), Window(((100, b'ABCDEF'),), ()))

    def test_explicit_bounds_and_channel_isolation(self):
        self.assertEqual(self.store.holes('other', 100, 6), ((100, 106),))
        for start, count in ((-1, 1), (0, 65537), (True, 10), (2**63 - 1, 1)):
            with self.assertRaisesRegex(CaptureError, 'invalid sample interval'):
                self.store.window('probe', start, count)
