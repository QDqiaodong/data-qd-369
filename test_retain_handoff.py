"""Tests for retained read sessions, handoff and WAL-limited backfill."""
import contextlib
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from capture_store import (
    Capture, CaptureError, PackedDamage, RetiredSample, SampleConflict, Window,
    WalSpaceError)


def wal_bytes(path):
    target = Path(str(path) + '-wal')
    return target.stat().st_size if target.exists() else 0


def seed(path, channels=('a', 'b'), length=256):
    store = Capture.initialize(path)
    with store.session(write=True) as edit:
        for ci, channel in enumerate(channels):
            pattern = bytes((i * 31 + ci * 17 + 5) & 0xFF for i in range(length))
            edit.record(channel, 0, pattern)
    return store


class RetainDeclarationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.db = self.root / 'capture.sqlite'
        self.store = seed(self.db)

    def test_invalid_declarations_rejected(self):
        bad = [
            [],
            [('a', 0, 10)] * 33,
            [('a', 0, 10), ('a', 5, 10)],
            [('a', 0, 70000)],
            [('a', 0, 0)],
            [('a', -1, 5)],
            [('a', 0, 10, 1)],
            'a',
        ]
        for declaration in bad:
            with self.assertRaises(CaptureError):
                with self.store.session(retain=declaration):
                    pass

    def test_retain_rejected_on_write_session(self):
        with self.assertRaises(CaptureError):
            with self.store.session(write=True, retain=[('a', 0, 10)]):
                pass

    def test_only_one_retained_session_per_store(self):
        with self.store.session(retain=[('a', 0, 10)]) as held:
            self.assertEqual(len(held.window('a', 0, 10).runs), 1)
            with self.assertRaises(CaptureError):
                with self.store.session(retain=[('a', 0, 10)]):
                    pass
        # After the first closes a new one may be entered again.
        with self.store.session(retain=[('a', 0, 10)]):
            pass

    def test_declared_queries_only(self):
        with self.store.session(retain=[('a', 0, 100), ('b', 10, 20)]) as view:
            self.assertEqual(view.window('a', 0, 100).holes, ())
            self.assertEqual(view.window('b', 25, 5).runs[0][0], 25)
            for call in (
                lambda: view.window('a', 50, 60),   # straddles the end
                lambda: view.window('a', 100, 1),   # outside a declared window
                lambda: view.window('b', 0, 5),     # channel declared, range not
            ):
                with self.assertRaises(CaptureError):
                    call()


class RetainViewpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.db = self.root / 'capture.sqlite'
        self.store = Capture.initialize(self.db)
        with self.store.session(write=True) as edit:
            edit.record('a', 0, b'ABCD')
            edit.record('a', 6, b'\x00GH')  # a real zero and a real gap at 4,5
            edit.record('b', 0, b'nop')
        self.store.set_clock('a', [(0, 10, 100, 2)])

    def test_entry_viewpoint_survives_backfill_and_reclock(self):
        with self.store.session(retain=[('a', 0, 10)]) as view:
            before = view.window('a', 0, 10)
            self.assertEqual(before.holes, ((4, 6), (9, 10)))
            with self.store.session(write=True) as edit:
                edit.record('a', 4, b'EF')
            self.store.set_clock('a', [(0, 10, 500, 3)])
            self.assertEqual(view.window('a', 0, 10), before)
            self.assertEqual(view.clock_at('a', 5), 110)
            self.assertEqual(view.clock_at('a', 3), 106)

    def test_undeclared_channels_are_not_served(self):
        with self.store.session(retain=[('a', 0, 10)]) as view:
            with self.assertRaises(CaptureError):
                view.window('b', 0, 3)
            with self.assertRaises(CaptureError):
                view.match(('a', 0, 6), ('b', 0, 6), 0)

    def test_match_uses_frozen_ticks_and_bytes(self):
        other = Capture.initialize(self.root / 'other.sqlite')
        with other.session(write=True) as edit:
            edit.record('a', 0, b'\x01\x02\x03')
            edit.record('b', 0, b'\x01\x02\x03')
        other.set_clock('a', [(0, 5, 100, 1)])
        other.set_clock('b', [(0, 5, 100, 1)])
        with other.session(retain=[('a', 0, 5), ('b', 0, 5)]) as view:
            pairs = view.match(('a', 0, 3), ('b', 0, 3), 0)
            self.assertEqual([(p[0], p[1]) for p in pairs], [(0, 0), (1, 1), (2, 2)])

    def test_true_zero_and_clock_inside_declared_window_only(self):
        with self.store.session(retain=[('a', 0, 10)]) as view:
            self.assertEqual(view.window('a', 6, 1).runs, ((6, b'\x00'),))
            with self.assertRaises(CaptureError):
                view.clock_at('a', 10)
            with self.assertRaises(CaptureError):
                view.match(('a', 0, 10), ('b', 0, 10), 1)


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.db = self.root / 'capture.sqlite'
        self.store = seed(self.db, length=512)

    def test_retained_session_blocks_reclaim_until_handoff(self):
        with self.store.session(retain=[('a', 0, 512)]) as view:
            view.window('a', 0, 512)
            with self.assertRaises(CaptureError):
                self.store.reclaim()
            self.assertIsNone(view.handoff())
            self.assertIsNone(self.store.reclaim())
            # Still serving the frozen viewpoint after reclaim.
            self.assertEqual(view.window('a', 0, 4).runs[0][0], 0)
            self.assertIsNone(view.handoff())  # idempotent

    def test_handoff_callback_error_propagates_and_allows_retry(self):
        with self.store.session(retain=[('a', 0, 512)]) as view:
            seen = []

            def boom(phase):
                seen.append(phase)
                raise RuntimeError('pause failed')

            with self.assertRaises(RuntimeError):
                view.handoff(checkpoint=boom)
            self.assertEqual(seen, ['handoff_pending'])
            # The failed handoff changed nothing: reads and retry still work.
            self.assertEqual(view.window('a', 0, 4).runs[0][0], 0)
            with self.assertRaises(CaptureError):
                self.store.reclaim()
            self.assertIsNone(view.handoff())
            self.assertIsNone(self.store.reclaim())

    def test_closed_session_rejects_reads_and_frees_workspace(self):
        workspace = self.root / '.capture.sqlite.analysis'
        with self.store.session(retain=[('a', 0, 512)]) as view:
            view.window('a', 0, 512)
            self.assertTrue(workspace.exists())
        self.assertFalse(workspace.exists())
        with self.assertRaises(CaptureError):
            view.window('a', 0, 4)


class LimitedRecordTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.db = self.root / 'capture.sqlite'
        self.store = seed(self.db, channels=('a',), length=64)
        # The rest of the channel is a real gap for limited packets to fill.
        with self.store.session(write=True) as edit:
            edit.record('a', 64, b'z')
        with self.store.session(write=True) as edit:
            edit.record('a', 64, b'z')  # same value resend keeps it lean
        self.holes_start = 65

    def test_validation_and_basic_fill(self):
        self.assertEqual(
            self.store.record_limited('a', 100, b'XY', wal_limit=128 * 1024), 2)
        self.assertEqual(self.store.window('a', 100, 2).runs[0][1], b'XY')
        for bad in (0, 127, 128 * 1024 - 1, 16 * 1024 * 1024 + 1, True, 1.5):
            with self.assertRaises(CaptureError):
                self.store.record_limited('a', 200, b'z', wal_limit=bad)

    def test_parameters_conflict_and_retirement_match_record(self):
        self.assertEqual(self.store.record_limited('a', 100, b'XY', wal_limit=128 * 1024), 2)
        self.assertEqual(self.store.record_limited('a', 100, b'XY', wal_limit=128 * 1024), 0)
        with self.assertRaises(SampleConflict) as fail:
            self.store.record_limited('a', 100, b'XZ', wal_limit=128 * 1024)
        self.assertEqual(fail.exception.index, 101)

    def test_cap_never_exceeded_and_refusal_is_atomic(self):
        limit = 128 * 1024
        # A packet far larger than the budget is refused whole.
        with self.assertRaises(WalSpaceError) as fail:
            self.store.record_limited('big', 0, bytes(65536), wal_limit=limit)
        self.assertIsInstance(fail.exception, CaptureError)
        self.assertEqual(self.store.holes('big', 0, 65536), ((0, 65536),))
        self.assertLessEqual(wal_bytes(self.db), limit)
        # A refused packet may be resent unchanged once it fits.
        self.store.record_limited('big', 0, bytes(65536), wal_limit=4 * 1024 * 1024)
        self.assertLessEqual(wal_bytes(self.db), 4 * 1024 * 1024)
        self.assertEqual(self.store.holes('big', 0, 65536), ())

    def test_open_retained_session_does_not_block_a_fitting_packet(self):
        with self.store.session(retain=[('a', 0, 1000)]) as view:
            self.assertEqual(
                self.store.record_limited('a', 100, b'late', wal_limit=128 * 1024),
                4)
            # The retained session keeps its entry viewpoint.
            self.assertEqual(view.window('a', 100, 4).holes, ((100, 104),))


class RetainWalAcceptanceTests(unittest.TestCase):
    """The compacted-window handoff sequence with a pinned old reader."""

    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.db = self.root / 'capture.sqlite'
        self.store = Capture.initialize(self.db)

    def _build(self, count, gaps=None, compact=True):
        pattern = bytes((i * 7 + 3) & 0xFF for i in range(count))
        gap = gaps if gaps is not None else count // 3
        with self.store.session(write=True) as edit:
            if gap:
                edit.record('c', 0, pattern[:gap])
            edit.record('c', gap + 1, pattern[gap + 1:])
        if compact:
            self.store.compact_samples('c', 0, count)
        return pattern, gap

    def test_handoff_frees_reclaim_and_keeps_gap_and_clock(self):
        pattern, gap = self._build(2048)
        clock = [(0, 2048, 1000, 4)]
        self.store.set_clock('c', clock)
        self.store.reclaim()
        with self.store.session(retain=[('c', 0, 2048)]) as view:
            entry = view.window('c', 0, 2048)
            self.assertEqual(entry.holes, ((gap, gap + 1),))
            entry_clock = view.clock_at('c', gap)
            self.assertIsNone(view.handoff())
            # Extra ordinary read session keeps the WAL pinned.
            pin = sqlite3.connect(str(self.db), isolation_level=None)
            pin.execute('BEGIN')
            pin.execute('SELECT 1 FROM sample LIMIT 1').fetchone()
            with self.store.session(write=True) as edit:
                edit.record('x', 0, bytes(40000))
            with self.assertRaises(WalSpaceError):
                self.store.record_limited('late', 100, bytes(2000),
                                          wal_limit=128 * 1024)
            self.assertEqual(self.store.holes('late', 100, 2000), ((100, 2100),))
            pin.execute('COMMIT')
            pin.close()
            # Reclaim with the handed-off analysis session still open.
            self.assertIsNone(self.store.reclaim())
            self.assertEqual(
                self.store.record_limited('late', 100, bytes(2000),
                                          wal_limit=128 * 1024), 2000)
            reopened = Capture(self.db)
            with reopened.session() as current:
                self.assertEqual(current.window('late', 100, 2000).holes, ())
            # The analyst still sees the entrance-time gap and calibration.
            self.assertEqual(view.window('c', 0, 2048), entry)
            self.assertEqual(view.clock_at('c', gap), entry_clock)


if __name__ == '__main__':
    unittest.main()
