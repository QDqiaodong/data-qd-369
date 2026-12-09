"""Tests for prefix archiving, retirement and space reclamation."""
import contextlib
from pathlib import Path
import os
import sqlite3
import tempfile
import threading
import unittest

from capture_store import Capture, CaptureError, RetiredSample, Window

CHANNELS = [f'ch{i}' for i in range(3)]
N = 512
PREFIX = 384


def seed(path, *, hole_channel=None, hole_index=None):
    store = Capture.initialize(path)
    patterns = {}
    for ci, channel in enumerate(CHANNELS):
        pattern = bytes((i * 31 + ci * 17 + 5) & 0xFF for i in range(N))
        patterns[channel] = pattern
        if channel == hole_channel:
            with store.session(write=True) as edit:
                if hole_index > 0:
                    edit.record(channel, 0, pattern[:hole_index])
                edit.record(channel, hole_index + 1, pattern[hole_index + 1:])
        else:
            with store.session(write=True) as edit:
                edit.record(channel, 0, pattern)
    return store, patterns


def sql_all(path, sql, params=()):
    with closing_ro(path) as conn:
        return conn.execute(sql, params).fetchall()


def closing_ro(path):
    return contextlib.closing(sqlite3.connect(f'file:{path}?mode=ro', uri=True))


def directory_bytes(root):
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            try:
                total += os.stat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    return total


class ArchivePrefixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.db = self.root / 'capture.sqlite'
        self.archives = self.root / 'archives'
        self.archives.mkdir()
        self.store, self.patterns = seed(self.db)
        self.cuts = {channel: PREFIX for channel in CHANNELS}

    def test_archive_returns_none_and_is_single_file(self):
        destination = self.archives / 'a.sqlite'
        self.assertIsNone(self.store.archive_prefix(self.cuts, destination))
        names = sorted(p.name for p in self.archives.iterdir())
        self.assertEqual(names, ['a.sqlite'])
        self.assertFalse((self.archives / 'a.sqlite-wal').exists())

    def test_archive_captures_same_snapshot_including_hole(self):
        store, patterns = seed(self.root / 'gappy.sqlite',
                               hole_channel='ch0', hole_index=0)
        destination = self.archives / 'gappy.sqlite'
        store.archive_prefix({'ch0': PREFIX}, destination)
        window = Capture.archived_window(destination, 'ch0', 0, 16)
        self.assertEqual(window.holes, ((0, 1),))
        self.assertEqual(window.runs[0], (1, patterns['ch0'][1:16]))
        # The hole is recorded as the absence of a row, not a zero byte.
        with closing_ro(destination) as conn:
            count = conn.execute(
                'SELECT COUNT(*) FROM sample WHERE channel=?', ('ch0',)).fetchone()[0]
        self.assertEqual(count, PREFIX - 1)

    def test_archived_window_is_independent_of_online_library(self):
        destination = self.archives / 'a.sqlite'
        self.store.archive_prefix(self.cuts, destination)
        for channel in CHANNELS:
            window = Capture.archived_window(destination, channel, 0, PREFIX)
            self.assertEqual(window.holes, ())
            self.assertEqual(b''.join(b for _, b in window.runs),
                             self.patterns[channel][:PREFIX])
        # A legal sub-range works too.
        sub = Capture.archived_window(destination, 'ch1', 100, 50)
        self.assertEqual(sub.runs[0][1], self.patterns['ch1'][100:150])

    def test_quarantined_bytes_saved_as_original_bytes(self):
        self.store.quarantine('ch0', 10, 8)
        destination = self.archives / 'q.sqlite'
        self.store.archive_prefix({'ch0': PREFIX}, destination)
        window = Capture.archived_window(destination, 'ch0', 0, 32)
        self.assertEqual(window.runs[0][1], self.patterns['ch0'][:32])
        with closing_ro(destination) as conn:
            markers = conn.execute(
                'SELECT COUNT(*) FROM quarantine WHERE channel=?', ('ch0',)).fetchone()[0]
        self.assertEqual(markers, 8)

    def test_archive_validation_errors(self):
        destination = self.archives / 'a.sqlite'
        for bad_cuts in ({}, {f'c{i}': 10 for i in range(9)},
                         {'bad name': 10}, {'ch0': 0},
                         {'ch0': 65537}, [('ch0', 10)]):
            with self.assertRaises(CaptureError):
                self.store.archive_prefix(bad_cuts, destination)
            self.assertFalse(destination.exists())
        self.store.archive_prefix({'ch0': 100}, destination)
        with self.assertRaises(CaptureError):
            self.store.archive_prefix({'ch0': 100}, destination)  # exists
        with self.assertRaises(CaptureError):
            self.store.archive_prefix({'ch0': 100},
                                     self.root / 'missing-dir' / 'x.sqlite')

    def test_archived_window_error_cases(self):
        destination = self.archives / 'a.sqlite'
        self.store.archive_prefix({'ch0': PREFIX}, destination)
        with self.assertRaises(CaptureError):
            Capture.archived_window(self.archives / 'nope.sqlite', 'ch0', 0, 4)
        with self.assertRaises(CaptureError):
            Capture.archived_window(destination, 'ch9', 0, 4)
        with self.assertRaises(CaptureError):
            Capture.archived_window(destination, 'ch0', 0, PREFIX + 1)
        with self.assertRaises(CaptureError):
            Capture.archived_window(destination, 'ch0', PREFIX, 1)
        # A truncated or non-database file is a format error.
        raw = destination.read_bytes()
        corrupt = self.archives / 'corrupt.sqlite'
        corrupt.write_bytes(raw[: len(raw) // 2])
        with self.assertRaises(CaptureError):
            Capture.archived_window(corrupt, 'ch0', 0, 4)
        garbage = self.archives / 'garbage.sqlite'
        garbage.write_bytes(b'not a database' * 50)
        with self.assertRaises(CaptureError):
            Capture.archived_window(garbage, 'ch0', 0, 4)


class RetirePrefixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.db = self.root / 'capture.sqlite'
        self.archives = self.root / 'archives'
        self.archives.mkdir()
        self.store, self.patterns = seed(self.db)
        self.cuts = {channel: PREFIX for channel in CHANNELS}

    def _bounds(self):
        return dict(sql_all(self.db,
                            'SELECT channel, lower_bound FROM retired_prefix'))

    def test_stale_archive_after_backfill_fails_wholesale(self):
        gappy_store, patterns = seed(
            self.root / 'g.sqlite', hole_channel='ch0', hole_index=7)
        stale = self.archives / 'stale.sqlite'
        gappy_store.archive_prefix({'ch0': PREFIX}, stale)
        with gappy_store.session(write=True) as edit:
            edit.record('ch0', 7, patterns['ch0'][7:8])
        with self.assertRaises(CaptureError):
            gappy_store.retire_prefix(stale)
        self.assertEqual(self._bounds_for(gappy_store), {})
        # Nothing was retired: the prefix is still fully readable.
        self.assertEqual(
            gappy_store.window('ch0', 0, 16).runs[0][1], patterns['ch0'][:16])

    @staticmethod
    def _bounds_for(store):
        return dict(sqlite3.connect(str(store.path)).execute(
            'SELECT channel, lower_bound FROM retired_prefix').fetchall())

    def test_successful_retire_bumps_all_bounds_and_removes_rows(self):
        archive = self.archives / 'a.sqlite'
        self.store.archive_prefix(self.cuts, archive)
        self.assertIsNone(self.store.retire_prefix(archive))
        self.assertEqual(self._bounds(),
                         {channel: PREFIX for channel in CHANNELS})
        with closing_ro(self.db) as conn:
            for channel in CHANNELS:
                kept = conn.execute(
                    'SELECT COUNT(*) FROM sample WHERE channel=?',
                    (channel,)).fetchone()[0]
                self.assertEqual(kept, N - PREFIX)
                retired_left = conn.execute(
                    'SELECT COUNT(*) FROM sample WHERE channel=? AND idx<?',
                    (channel, PREFIX)).fetchone()[0]
                self.assertEqual(retired_left, 0)

    def test_bounds_persist_across_reopen(self):
        archive = self.archives / 'a.sqlite'
        self.store.archive_prefix(self.cuts, archive)
        self.store.retire_prefix(archive)
        reopened = Capture(self.db)
        with self.assertRaises(RetiredSample) as fail:
            reopened.window('ch0', 0, 1)
        self.assertEqual(fail.exception.index, 0)
        # Live region still served after reopen.
        self.assertEqual(
            reopened.window('ch0', PREFIX, 8).runs[0][1],
            self.patterns['ch0'][PREFIX:PREFIX + 8])

    def test_retired_gating_for_every_request_type(self):
        archive = self.archives / 'a.sqlite'
        self.store.archive_prefix({'ch0': PREFIX}, archive)
        self.store.retire_prefix(archive)
        with self.assertRaises(RetiredSample):
            self.store.window('ch0', PREFIX - 1, 2)
        with self.assertRaises(RetiredSample):
            self.store.holes('ch0', 10, 4)
        with self.assertRaises(RetiredSample):
            self.store.review('ch0', 0, 4).__enter__()
        with self.assertRaises(RetiredSample):
            with self.store.session(write=True) as edit:
                edit.record('ch0', PREFIX - 2, b'ab')
        with self.assertRaises(RetiredSample):
            self.store.quarantine('ch0', 4, 2)
        with self.assertRaises(RetiredSample):
            self.store.correct('ch0', 4, b'ab')
        # Requests wholly inside the live region keep their old behavior.
        self.assertEqual(
            self.store.window('ch1', 0, 4).runs[0][1],
            self.patterns['ch1'][:4])
        with self.store.session(write=True) as edit:
            self.assertEqual(edit.record('ch0', N, b'zz'), 2)

    def test_cross_boundary_request_reports_first_retired_index(self):
        archive = self.archives / 'a.sqlite'
        self.store.archive_prefix({'ch0': PREFIX}, archive)
        self.store.retire_prefix(archive)
        with self.assertRaises(RetiredSample) as fail:
            with self.store.session(write=True) as edit:
                edit.record('ch0', PREFIX - 3, b'\x01' * 6)
        self.assertEqual(fail.exception.index, PREFIX - 3)

    def test_old_read_session_keeps_its_viewpoint(self):
        archive = self.archives / 'a.sqlite'
        with self.store.session() as reader:
            before = reader.window('ch0', 0, 32)
            self.store.archive_prefix({'ch0': PREFIX}, archive)
            self.store.retire_prefix(archive)
            # The pre-existing session still reads the retired bytes.
            self.assertEqual(reader.window('ch0', 0, 32), before)
        # A new session is gated.
        with self.assertRaises(RetiredSample):
            self.store.window('ch0', 0, 32)

    def test_quarantine_mismatch_blocks_retire(self):
        archive = self.archives / 'a.sqlite'
        self.store.archive_prefix({'ch0': PREFIX}, archive)
        self.store.quarantine('ch0', 0, 4)
        with self.assertRaises(CaptureError):
            self.store.retire_prefix(archive)
        self.assertEqual(self._bounds(), {})

    def test_retire_checkpoint_pauses_after_durable_commit(self):
        archive = self.archives / 'a.sqlite'
        self.store.archive_prefix(self.cuts, archive)
        reached = threading.Event()
        proceed = threading.Event()
        result = {}

        def checkpoint(phase):
            self.assertEqual(phase, 'retired')
            reached.set()
            proceed.wait(10)

        def worker():
            try:
                result['value'] = self.store.retire_prefix(
                    archive, checkpoint=checkpoint)
            except BaseException as exc:  # noqa: BLE001
                result['error'] = exc

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(reached.wait(10))
        # Durable while paused.
        self.assertEqual(self._bounds(),
                         {channel: PREFIX for channel in CHANNELS})
        # A live write still completes while paused.
        with self.store.session(write=True) as edit:
            edit.record('ch0', N + 10, b'ab')
        proceed.set()
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(result.get('value'), result.get('error'))

    def test_cumulative_retire_advances_lower_bound(self):
        first = self.archives / 'first.sqlite'
        self.store.archive_prefix({'ch0': PREFIX}, first)
        self.store.retire_prefix(first)
        second = self.archives / 'second.sqlite'
        self.store.archive_prefix({'ch0': N}, second)
        self.store.retire_prefix(second)
        self.assertEqual(self._bounds(), {'ch0': N})
        with self.assertRaises(RetiredSample):
            self.store.window('ch0', PREFIX + 1, 2)


class ReclaimTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.db = self.root / 'capture.sqlite'
        self.archives = self.root / 'archives'
        self.archives.mkdir()
        self.store, self.patterns = seed(self.db)
        self.archive = self.archives / 'a.sqlite'
        self.store.archive_prefix(
            {channel: PREFIX for channel in CHANNELS}, self.archive)
        self.store.retire_prefix(self.archive)

    def test_reclaim_requires_closed_read_sessions(self):
        with self.store.session() as reader:
            reader.window('ch0', PREFIX, 4)
            with self.assertRaises(CaptureError):
                self.store.reclaim()
        # Once closed, reclaim succeeds and is idempotent.
        self.assertIsNone(self.store.reclaim())
        self.assertIsNone(self.store.reclaim())

    def test_reclaim_returns_space_and_keeps_store_usable(self):
        before = directory_bytes(self.root)
        self.store.reclaim()
        after = directory_bytes(self.root)
        self.assertLess(after, before)
        # Bounds and live data remain usable.
        with self.assertRaises(RetiredSample):
            self.store.window('ch0', 0, 1)
        self.assertEqual(
            self.store.window('ch1', PREFIX, 4).runs[0][1],
            self.patterns['ch1'][PREFIX:PREFIX + 4])
        # Reopen from the same path still works and enforces the boundary.
        reopened = Capture(self.db)
        with self.assertRaises(RetiredSample):
            reopened.window('ch2', 0, 1)
        with reopened.session(write=True) as edit:
            edit.record('ch2', N + 5, b'qq')

    def test_reclaim_checkpoint_pauses_after_space_returned(self):
        reached = threading.Event()
        proceed = threading.Event()

        def checkpoint(phase):
            self.assertEqual(phase, 'reclaimed')
            reached.set()
            proceed.wait(10)

        result = {}
        thread = threading.Thread(
            target=lambda: result.setdefault(
                'value', self.store.reclaim(checkpoint=checkpoint)))
        thread.start()
        self.assertTrue(reached.wait(10))
        # Writes still complete while the callback is paused.
        with self.store.session(write=True) as edit:
            edit.record('ch0', N + 40, b'ab')
        proceed.set()
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(result.get('value'))


if __name__ == '__main__':
    unittest.main()
