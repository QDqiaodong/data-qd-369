"""Tests for per-channel clock calibration and clock-based sample matching."""
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from capture_store import Capture, CaptureError, RetiredSample

LEFT = 'left'
RIGHT = 'right'
MAX_TICK = (1 << 63) - 1
MATCH_LIMIT = 4096


def make_store(path):
    store = Capture.initialize(path)
    with store.session(write=True) as edit:
        edit.record('other', 0, b'hello')
    return store


def ticks_of(store, channel, start, count):
    with store.session() as reader:
        return [reader.clock_at(channel, i) for i in range(start, start + count)]


class SetClockValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store = make_store(self.path)

    def test_rejects_bad_channel(self):
        for channel in ('', 'bad name', 123, None, 'x' * 65):
            with self.assertRaises(CaptureError):
                self.store.set_clock(channel, [(0, 4, 0, 4)])

    def test_rejects_segments_container(self):
        for bad in (None, 'ab', 42, b'x', iter([(0, 1, 0, 1)]),
                    [], (), [(0, 1, 0, 1)] * 65):
            with self.assertRaises(CaptureError):
                self.store.set_clock(LEFT, bad)

    def test_accepts_exactly_64_segments(self):
        segments = [(g * 2, 1, g * 3, 1) for g in range(64)]
        self.assertIsNone(self.store.set_clock(LEFT, segments))
        self.assertEqual(ticks_of(self.store, LEFT, 0, 3), [0, None, 3])
        self.assertEqual(ticks_of(self.store, LEFT, 126, 1), [63 * 3])

    def test_rejects_bad_segment_shape(self):
        for bad in (
            (0, 1, 0),                 # too short
            (0, 1, 0, 1, 2),           # too long
            [0, 1, 0, 1],              # list instead of tuple
        ):
            with self.assertRaises(CaptureError):
                self.store.set_clock(LEFT, [bad])
        # A well-formed tuple-of-4 is accepted.
        self.assertIsNone(self.store.set_clock(LEFT, [(0, 1, 0, 1)]))

    def test_rejects_bad_field_types_and_values(self):
        good = (0, 4, 10, 2)
        for pos in range(4):
            for bad_val in (1.0, '1', None, True):
                seg = list(good)
                seg[pos] = bad_val
                with self.assertRaises(CaptureError):
                    self.store.set_clock(LEFT, [tuple(seg)])
        # start must be a non-negative index
        for start in (-1, MAX_TICK + 1):
            with self.assertRaises(CaptureError):
                self.store.set_clock(LEFT, [(start, 1, 0, 1)])
        # count only has to be a positive integer; there is no per-segment cap.
        for count in (0, -2):
            with self.assertRaises(CaptureError):
                self.store.set_clock(LEFT, [(0, count, 0, 1)])
        # A single long segment (as used by the acceptance workload) is valid.
        self.assertIsNone(self.store.set_clock(LEFT, [(0, 3072, 0, 4)]))
        self.assertEqual(ticks_of(self.store, LEFT, 3071, 2),
                         [4 * 3071, None])
        # tick non-negative
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(0, 1, -1, 1)])
        # period positive
        for period in (0, -3):
            with self.assertRaises(CaptureError):
                self.store.set_clock(LEFT, [(0, 1, 0, period)])

    def test_rejects_last_tick_beyond_limit(self):
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(0, 2, MAX_TICK, 1)])
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(0, 1, MAX_TICK + 1, 1)])
        # Exactly at the limit is allowed.
        self.assertIsNone(self.store.set_clock(LEFT, [(0, 2, MAX_TICK - 1, 1)]))

    def test_rejects_segments_out_of_index_space(self):
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(MAX_TICK, 2, 0, 1)])
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [((1 << 63) - 1, 1, 0, 1)])

    def test_rejects_overlapping_and_unsorted_segments(self):
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(0, 4, 0, 1), (3, 2, 10, 1)])
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(10, 2, 0, 1), (0, 4, 10, 1)])
        # Touching end-to-start is allowed (no overlap, gap of zero between).
        self.assertIsNone(self.store.set_clock(LEFT, [(0, 4, 0, 1), (4, 2, 9, 1)]))

    def test_rejects_non_increasing_ticks_across_gap(self):
        # First segment ends at tick 9; the next must start strictly above 9.
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(0, 4, 0, 3), (10, 2, 9, 1)])
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(0, 4, 0, 3), (10, 2, 4, 1)])
        # A gap in indices with strictly increasing ticks is fine.
        self.assertIsNone(
            self.store.set_clock(LEFT, [(0, 4, 0, 3), (10, 2, 100, 1)]))

    def test_failed_validation_keeps_previous_calibration(self):
        self.assertIsNone(self.store.set_clock(LEFT, [(0, 8, 0, 4)]))
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(0, 2, 50, 1), (1, 2, 0, 1)])
        self.assertEqual(ticks_of(self.store, LEFT, 0, 8),
                         [0, 4, 8, 12, 16, 20, 24, 28])

    def test_returns_none_and_persists_across_reopen(self):
        self.assertIsNone(self.store.set_clock(LEFT, [(4, 3, 10, 5)]))
        reopened = Capture(self.path)
        self.assertEqual(ticks_of(reopened, LEFT, 0, 9),
                         [None, None, None, None, 10, 15, 20, None, None])

    def test_replacement_is_whole_channel_and_channel_scoped(self):
        self.store.set_clock(LEFT, [(0, 4, 0, 1)])
        self.store.set_clock(RIGHT, [(0, 2, 7, 3)])
        self.store.set_clock(LEFT, [(10, 1, 99, 1)])
        self.assertEqual(ticks_of(self.store, LEFT, 0, 12),
                         [None] * 10 + [99, None])
        # The other channel keeps its own calibration.
        self.assertEqual(ticks_of(self.store, RIGHT, 0, 3), [7, 10, None])

    def test_uncalibrated_channel_returns_none_ticks(self):
        self.assertEqual(ticks_of(self.store, LEFT, 0, 4), [None] * 4)

    def test_durable_table_shape(self):
        self.store.set_clock(LEFT, [(2, 2, 5, 4), (10, 1, 100, 1)])
        with sqlite3.connect(self.path) as conn:
            rows = conn.execute(
                'SELECT channel, idx, tick FROM clock_mapping ORDER BY idx').fetchall()
            self.assertEqual(rows,
                             [(LEFT, 2, 5), (LEFT, 3, 9), (LEFT, 10, 100)])
            # Segments are retained durably as well.
            seg = conn.execute(
                'SELECT start, count, tick, period FROM clock_segment ORDER BY start').fetchall()
            self.assertEqual(seg, [(2, 2, 5, 4), (10, 1, 100, 1)])


class ClockAtTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store = make_store(self.path)
        self.store.set_clock(LEFT, [(4, 4, 16, 4), (20, 2, 100, 7)])

    def test_clock_at_with_and_without_samples(self):
        with self.store.session() as reader:
            self.assertIsNone(reader.clock_at(LEFT, 0))
            self.assertEqual(reader.clock_at(LEFT, 4), 16)
            self.assertEqual(reader.clock_at(LEFT, 5), 20)
            self.assertEqual(reader.clock_at(LEFT, 7), 28)
            self.assertIsNone(reader.clock_at(LEFT, 8))
            self.assertEqual(reader.clock_at(LEFT, 21), 107)
            self.assertIsNone(reader.clock_at(LEFT, 22))

    def test_clock_at_validates_inputs(self):
        with self.store.session() as reader:
            for bad in ('', 'bad name', 9):
                with self.assertRaises(CaptureError):
                    reader.clock_at(bad, 0)
            for bad in (-1, 1.0, '0', None, True):
                with self.assertRaises(CaptureError):
                    reader.clock_at(LEFT, bad)

    def test_clock_at_retired_position_raises(self):
        # Build a tiny archive/retire cycle to move the lower bound.
        with self.store.session(write=True) as edit:
            edit.record(LEFT, 0, bytes(range(8)))
        archive = Path(self.tmp) / 'a.sqlite'
        self.store.archive_prefix({LEFT: 8}, archive)
        self.store.retire_prefix(archive)
        with self.assertRaises(RetiredSample) as fail:
            with self.store.session() as reader:
                reader.clock_at(LEFT, 3)
        self.assertEqual(fail.exception.index, 3)
        # New sessions can still query live positions.
        with self.store.session() as reader:
            self.assertIsNone(reader.clock_at(LEFT, 8))

    def test_old_session_keeps_calibration_viewpoint(self):
        with self.store.session() as reader:
            self.assertEqual(reader.clock_at(LEFT, 4), 16)
            self.store.set_clock(LEFT, [(4, 1, 999, 1)])
            # The open reader still sees the entry-time calibration.
            self.assertEqual(reader.clock_at(LEFT, 4), 16)
        with Capture(self.path).session() as fresh:
            self.assertEqual(fresh.clock_at(LEFT, 4), 999)


def build_windows(store, left_data, right_data, left_segments, right_segments,
                  left_start=0, right_start=0):
    with store.session(write=True) as edit:
        if left_data:
            edit.record(LEFT, left_start, left_data)
        if right_data:
            edit.record(RIGHT, right_start, right_data)
    store.set_clock(LEFT, left_segments)
    store.set_clock(RIGHT, right_segments)


class MatchValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store = make_store(self.path)
        build_windows(self.store, b'\x01\x02\x03', b'\x04\x05',
                      [(0, 3, 0, 4)], [(0, 2, 1, 4)])

    def test_window_spec_validation(self):
        with self.store.session() as reader:
            good = (LEFT, 0, 2)
            for bad_left in (
                (LEFT, 0, 0), (LEFT, 0, MATCH_LIMIT + 1),
                (LEFT, -1, 1), (LEFT, 0, 1.0), (LEFT, True, 1),
                ('bad name', 0, 1), (0, 0, 1), None,
                (LEFT, 0), (LEFT, 0, 1, 2),
            ):
                with self.assertRaises(CaptureError):
                    reader.match(bad_left, (RIGHT, 0, 1), 4)
            with self.assertRaises(CaptureError):
                reader.match(good, good, 4)  # same channel
            for tol in (-1, 1.0, '4', None, True, MAX_TICK + 1):
                with self.assertRaises(CaptureError):
                    reader.match(good, (RIGHT, 0, 1), tol)
            # Maximum tolerance is accepted.
            result = reader.match(good, (RIGHT, 0, 1), MAX_TICK)
            self.assertEqual(len(result), 1)

    def test_retired_window_raises_with_first_index(self):
        archive = Path(self.tmp) / 'a.sqlite'
        self.store.archive_prefix({LEFT: 2}, archive)
        self.store.retire_prefix(archive)
        with self.assertRaises(RetiredSample) as fail:
            with self.store.session() as reader:
                reader.match((LEFT, 0, 2), (RIGHT, 0, 1), 4)
        self.assertEqual(fail.exception.index, 0)


class MatchOptimizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store = make_store(self.path)

    def test_maximize_count_then_minimize_total_distance(self):
        # Two maximum-cardinality matchings exist; the cheaper total distance
        # must win.  Left ticks 0,10; right ticks 4,6; tolerance 10.
        #   (L0,R0)+(L1,R1) -> cost 4+4 = 8
        #   (L0,R1)+(L1,R0) -> cost 6+6 = 12
        build_windows(
            self.store, b'AB', b'xy',
            [(0, 2, 0, 10)], [(0, 2, 4, 2)])
        with self.store.session() as reader:
            pairs = reader.match((LEFT, 0, 2), (RIGHT, 0, 2), 10)
        self.assertEqual([(p[0], p[1]) for p in pairs], [(0, 0), (1, 1)])
        self.assertEqual(sum(abs(p[2] - p[3]) for p in pairs), 8)
        self.assertEqual([p[4] for p in pairs], [ord('A'), ord('B')])
        self.assertEqual([p[5] for p in pairs], [ord('x'), ord('y')])

    def test_nearest_tick_wins_for_single_partner(self):
        # Left ticks 0,5 and a single right tick 4; tolerance 5.  Only one pair
        # is possible, and it must pick the closer left position (index 1).
        build_windows(self.store, b'AB', b'x',
                      [(0, 2, 0, 5)], [(0, 1, 4, 1)])
        with self.store.session() as reader:
            pairs = reader.match((LEFT, 0, 2), (RIGHT, 0, 1), 5)
        self.assertEqual([(p[0], p[1]) for p in pairs], [(1, 0)])
        self.assertEqual(abs(pairs[0][2] - pairs[0][3]), 1)

    def test_tolerance_zero_requires_equal_ticks(self):
        build_windows(self.store, b'AB', b'XY',
                      [(0, 2, 5, 4)], [(0, 2, 5, 8)])
        with self.store.session() as reader:
            pairs = reader.match((LEFT, 0, 2), (RIGHT, 0, 2), 0)
        self.assertEqual([(p[0], p[1]) for p in pairs], [(0, 0)])
        self.assertEqual(pairs[0][2:4], (5, 5))

    def test_missing_samples_and_uncalibrated_positions_are_skipped(self):
        # Left has samples at 1,2 only; right at 0,1,3.
        with self.store.session(write=True) as edit:
            edit.record(LEFT, 1, b'AB')
            edit.record(RIGHT, 0, b'X')
            edit.record(RIGHT, 1, b'Y')
            edit.record(RIGHT, 3, b'Z')
        # Calibrate every position but leave left indices 0 and 3 without data.
        self.store.set_clock(LEFT, [(0, 4, 4, 4)])
        self.store.set_clock(RIGHT, [(0, 4, 4, 4)])
        with self.store.session() as reader:
            pairs = reader.match((LEFT, 0, 4), (RIGHT, 0, 4), 4)
        # Left candidates: idx1 tick8 (A), idx2 tick12 (B).
        # Right candidates: idx0 tick4(X), idx1 tick8(Y), idx3 tick16(Z).
        # Cheapest full pairing: (1,1) cost 0 then (2,3) cost 4.
        self.assertEqual([(p[0], p[1], p[4], p[5]) for p in pairs],
                         [(1, 1, ord('A'), ord('Y')), (2, 3, ord('B'), ord('Z'))])
        # No pairs when a side has no calibration at all.
        store2 = make_store(Path(self.tmp) / 'uncal.sqlite')
        with store2.session(write=True) as edit:
            edit.record(LEFT, 0, b'AB')
            edit.record(RIGHT, 0, b'XY')
        store2.set_clock(RIGHT, [(0, 2, 0, 4)])
        with store2.session() as reader:
            self.assertEqual(reader.match((LEFT, 0, 2), (RIGHT, 0, 2), 100), ())

    def test_quarantined_values_still_participate(self):
        build_windows(self.store, b'AB', b'XY',
                      [(0, 2, 0, 4)], [(0, 2, 1, 4)])
        self.store.quarantine(LEFT, 0, 1)
        with self.store.session() as reader:
            pairs = reader.match((LEFT, 0, 2), (RIGHT, 0, 2), 4)
        self.assertEqual(len(pairs), 2)
        self.assertEqual(pairs[0][4], ord('A'))  # quarantined raw value used

    def test_result_sorted_by_left_index_and_tuple_shape(self):
        build_windows(self.store, b'ABC', b'xyz',
                      [(0, 3, 0, 10)], [(0, 3, 2, 10)])
        with self.store.session() as reader:
            pairs = reader.match((LEFT, 0, 3), (RIGHT, 0, 3), 8)
        self.assertIsInstance(pairs, tuple)
        self.assertEqual([p[0] for p in pairs], sorted(p[0] for p in pairs))
        self.assertEqual([p[1] for p in pairs], sorted(p[1] for p in pairs))
        for p in pairs:
            self.assertEqual(len(p), 6)
            self.assertIsInstance(p[4], int)
            self.assertIsInstance(p[5], int)
            self.assertTrue(0 <= p[4] <= 255 and 0 <= p[5] <= 255)

    def test_no_candidates_returns_empty_tuple(self):
        build_windows(self.store, b'', b'XY',
                      [(0, 2, 0, 4)], [(0, 2, 0, 4)])
        with self.store.session() as reader:
            self.assertEqual(reader.match((LEFT, 0, 2), (RIGHT, 0, 2), 4), ())

    def test_no_pair_within_tolerance_returns_empty_tuple(self):
        # Left ticks 0 and 4; right ticks 100 and 104: nothing within tol 4.
        build_windows(self.store, b'AB', b'XY',
                      [(0, 2, 0, 4)], [(0, 2, 100, 4)])
        with self.store.session() as reader:
            self.assertEqual(reader.match((LEFT, 0, 2), (RIGHT, 0, 2), 4), ())

    def test_sub_windows_and_offsets(self):
        build_windows(self.store, bytes(range(10)), bytes(range(10, 20)),
                      [(0, 10, 0, 4)], [(0, 10, 2, 4)])
        with self.store.session() as reader:
            pairs = reader.match((LEFT, 4, 3), (RIGHT, 2, 4), 10)
        # Left window indices 4,5,6 ticks 16,20,24; right 2..5 ticks 10,14,18,22
        expected = [(4, 3), (5, 4), (6, 5)]
        self.assertEqual([(p[0], p[1]) for p in pairs], expected)

    def test_frozen_session_ignores_later_samples_and_recalibration(self):
        build_windows(self.store, b'AB', b'XY',
                      [(0, 2, 0, 4)], [(0, 2, 1, 4)])
        with self.store.session() as reader:
            # Backfill and recalibrate after the session's viewpoint was fixed.
            with self.store.session(write=True) as edit:
                edit.record(LEFT, 2, b'C')
                edit.record(RIGHT, 2, b'Z')
            self.store.set_clock(LEFT, [(0, 3, 100, 1)])
            self.store.set_clock(RIGHT, [(0, 3, 200, 1)])
            pairs = reader.match((LEFT, 0, 3), (RIGHT, 0, 3), 1000)
            self.assertEqual([(p[0], p[1]) for p in pairs], [(0, 0), (1, 1)])
            self.assertEqual([p[2] for p in pairs], [0, 4])


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store = make_store(self.path)

    def test_checkpoint_fires_after_durable_commit(self):
        phases = []
        ready = threading.Event()
        proceed = threading.Event()

        def checkpoint(phase):
            phases.append(phase)
            ready.set()
            proceed.wait(10)

        def worker():
            self.store.set_clock(LEFT, [(0, 2, 0, 4)], checkpoint=checkpoint)

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(ready.wait(10))
        # Durable while the call has not returned.
        self.assertEqual(ticks_of(Capture(self.path), LEFT, 0, 2), [0, 4])
        self.assertTrue(thread.is_alive())
        proceed.set()
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(phases, ['clock_committed'])

    def test_exception_in_checkpoint_propagates_but_commit_stands(self):
        def boom(_phase):
            raise RuntimeError('stop the calibration process')

        with self.assertRaises(RuntimeError):
            self.store.set_clock(LEFT, [(0, 2, 0, 4)], checkpoint=boom)
        # The commit happened before the callback: calibration is durable.
        self.assertEqual(ticks_of(self.store, LEFT, 0, 2), [0, 4])

    def test_non_callable_checkpoint_rejected_before_any_write(self):
        with self.assertRaises(CaptureError):
            self.store.set_clock(LEFT, [(0, 1, 0, 1)], checkpoint='clock_committed')
        # No calibration was written.
        self.assertEqual(ticks_of(self.store, LEFT, 0, 2), [None, None])


if __name__ == '__main__':
    unittest.main()
