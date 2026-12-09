"""Tests for quarantine, correction and the frozen review/delivery views."""
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from capture_store import (
    Capture, CaptureError, ReleaseBlocked, SampleConflict, Window,
)

CHANNEL = 'probe'


def seed_store(path, channel=CHANNEL, start=0, data=None):
    store = Capture.initialize(path)
    if data is None:
        data = bytes((i * 31 + 7) & 0xFF for i in range(256))
    with store.session(write=True) as edit:
        edit.record(channel, start, data)
    return store, data


def sql_rows(path, sql, params=()):
    conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def window_bytes(window, start, count):
    """Concatenate frozen run bytes covering an absolute interval."""
    end = start + count
    out = bytearray()
    for run_start, blob in window.runs:
        run_end = run_start + len(blob)
        if run_end <= start or run_start >= end:
            continue
        lo = max(run_start, start)
        hi = min(run_end, end)
        out.extend(blob[lo - run_start:hi - run_start])
    return bytes(out)


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store, self.data = seed_store(self.path)

    def test_quarantine_returns_none_and_records_state(self):
        self.assertIsNone(self.store.quarantine(CHANNEL, 20, 40))
        q = sql_rows(self.path, 'SELECT idx FROM quarantine ORDER BY idx')
        self.assertEqual([i for (i,) in q], list(range(20, 60)))
        events = sql_rows(self.path,
                          'SELECT channel, start, count FROM quarantine_event')
        self.assertEqual(events, [(CHANNEL, 20, 40)])

    def test_quarantine_requires_every_sample_present(self):
        before_q = sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0]
        with self.assertRaises(CaptureError):
            self.store.quarantine(CHANNEL, 300, 10)  # beyond the 256 samples
        with self.assertRaises(CaptureError):
            self.store.quarantine(CHANNEL, 250, 20)  # only 250..255 exist
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], before_q)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine_event')[0][0], 0)
        # samples untouched
        self.assertEqual(self.store.window(CHANNEL, 0, 256).runs[0][1], self.data)

    def test_quarantine_requires_none_already_quarantined(self):
        self.store.quarantine(CHANNEL, 20, 40)
        with self.assertRaises(CaptureError):
            self.store.quarantine(CHANNEL, 30, 10)  # inside
        with self.assertRaises(CaptureError):
            self.store.quarantine(CHANNEL, 50, 20)  # overlaps tail
        # State unchanged: exactly the original 40 rows and one event.
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 40)
        self.assertEqual(sql_rows(self.path, 'SELECT channel, start, count FROM quarantine_event'),
                         [(CHANNEL, 20, 40)])
        # A disjoint interval can still be quarantined.
        self.assertIsNone(self.store.quarantine(CHANNEL, 100, 10))
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 50)

    def test_quarantine_validation(self):
        for channel in ('', 'bad name', 'x' * 65, 123, None):
            with self.assertRaises(CaptureError):
                self.store.quarantine(channel, 0, 10)
        for start, count in ((-1, 1), (0, 0), (0, 65537), (True, 10),
                             (0, True), (1.0, 10), (2 ** 63 - 1, 1)):
            with self.assertRaises(CaptureError):
                self.store.quarantine(CHANNEL, start, count)

    def test_quarantine_is_channel_scoped(self):
        with self.store.session(write=True) as edit:
            edit.record('other', 0, b'ABCD')
        self.store.quarantine(CHANNEL, 0, 4)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine WHERE channel="other"')[0][0], 0)
        self.store.quarantine('other', 0, 4)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine WHERE channel="other"')[0][0], 4)


class CorrectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store, self.data = seed_store(self.path)
        self.store.quarantine(CHANNEL, 20, 40)

    def test_correct_replaces_and_lifts_full_segment(self):
        replacement = bytes((0xA0 + (i & 0x0F)) for i in range(40))
        self.assertIsNone(self.store.correct(CHANNEL, 20, replacement))
        self.assertEqual(self.store.window(CHANNEL, 20, 40).runs[0][1], replacement)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 0)
        # Event history retains the quarantine for later review gating.
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine_event')[0][0], 1)

    def test_correct_same_bytes_is_allowed_and_lifts(self):
        original = self.data[20:60]
        self.assertIsNone(self.store.correct(CHANNEL, 20, original))
        self.assertEqual(self.store.window(CHANNEL, 20, 40).runs[0][1], original)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 0)

    def test_correct_requires_every_position_quarantined(self):
        with self.assertRaises(CaptureError):
            self.store.correct(CHANNEL, 0, b'\x01' * 10)  # not quarantined
        with self.assertRaises(CaptureError):
            self.store.correct(CHANNEL, 30, b'\x02' * 40)  # [30,70): 60..69 not quarantined
        with self.assertRaises(CaptureError):
            self.store.correct(CHANNEL, 10, b'\x03' * 20)  # [10,30): only 20..29 covered
        # A sub-range fully inside the quarantined segment IS accepted.
        self.assertIsNone(self.store.correct(CHANNEL, 30, b'\x04' * 10))
        # Nothing unexpected changed: remaining quarantine and original bytes.
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 30)
        self.assertEqual(self.store.window(CHANNEL, 20, 10).runs[0][1], self.data[20:30])
        self.assertEqual(self.store.window(CHANNEL, 40, 20).runs[0][1], self.data[40:60])

    def test_correct_validation(self):
        with self.assertRaises(CaptureError):
            self.store.correct(CHANNEL, 20, bytearray(b'x' * 40))
        with self.assertRaises(CaptureError):
            self.store.correct(CHANNEL, 20, 'xxxx')  # type: ignore[arg-type]
        with self.assertRaises(CaptureError):
            self.store.correct(CHANNEL, -1, b'x')
        with self.assertRaises(CaptureError):
            self.store.correct(CHANNEL, 0, b'')

    def test_correct_subrange_lifts_only_covered_positions(self):
        self.store.correct(CHANNEL, 30, b'\xEE' * 10)
        q = {idx for (idx,) in sql_rows(
            self.path, 'SELECT idx FROM quarantine WHERE channel=?', (CHANNEL,))}
        self.assertEqual(q, set(range(20, 30)) | set(range(40, 60)))
        self.assertEqual(self.store.window(CHANNEL, 30, 10).runs[0][1], b'\xEE' * 10)
        # The still-quarantined remainder can be corrected separately.
        self.store.correct(CHANNEL, 20, self.data[20:30])
        self.store.correct(CHANNEL, 40, self.data[40:60])
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 0)

    def test_record_over_quarantine_keeps_rules_and_state(self):
        # Same-value resend is idempotent (returns 0) and does not lift.
        with self.store.session(write=True) as edit:
            added = edit.record(CHANNEL, 20, self.data[20:60])
        self.assertEqual(added, 0)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 40)
        # A differing value still raises SampleConflict naming the index.
        with self.assertRaises(SampleConflict) as fail, self.store.session(write=True) as edit:
            edit.record(CHANNEL, 20, b'X' + self.data[21:60])
        self.assertEqual(fail.exception.index, 20)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 40)
        self.assertEqual(self.store.window(CHANNEL, 20, 40).runs[0][1], self.data[20:60])
        # Recording a neighbouring hole still works and never touches quarantine.
        with self.store.session(write=True) as edit:
            self.assertEqual(edit.record(CHANNEL, 300, b'ZZ'), 2)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 40)


class LegacyDatabaseTests(unittest.TestCase):
    def test_old_schema_database_opens_and_new_flow_migrates(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(tmp) / 'old.sqlite'
        # Build a database with only the original sample schema, old-style.
        conn = sqlite3.connect(path)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('''CREATE TABLE sample (
            channel TEXT, idx INTEGER, val INTEGER NOT NULL CHECK(val BETWEEN 0 AND 255),
            PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
        conn.executemany('INSERT INTO sample VALUES (?,?,?)',
                         [('probe', 100, ord('A')), ('probe', 101, ord('B')),
                          ('probe', 104, ord('E')), ('probe', 105, ord('F'))])
        conn.commit()
        conn.close()
        store = Capture(path)
        self.assertEqual(store.holes('probe', 100, 6), ((102, 104),))
        self.assertEqual(store.window('probe', 100, 6),
                         Window(((100, b'AB'), (104, b'EF')), ((102, 104),)))
        # Lazy migration makes quarantine/review usable.
        store.quarantine('probe', 100, 2)
        with store.review('probe', 100, 6) as view:
            self.assertEqual(view.window(), Window(((100, b'AB'), (104, b'EF')), ((102, 104),)))
            with self.assertRaises(ReleaseBlocked) as fail:
                view.release(100, 2)
            self.assertEqual(fail.exception.index, 100)
        store.correct('probe', 100, b'CD')
        self.assertEqual(store.window('probe', 100, 2).runs[0][1], b'CD')


class ReviewViewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        self.store, self.data = seed_store(self.path)

    def test_window_is_frozen_entry_window_including_quarantined_bytes(self):
        self.store.quarantine(CHANNEL, 20, 40)
        with self.store.review(CHANNEL, 0, 256) as view:
            frozen = view.window()
            self.assertEqual(frozen, self.store.window(CHANNEL, 0, 256))
            # The entry Window keeps the original bytes of the quarantined segment.
            self.assertEqual(window_bytes(frozen, 20, 40), self.data[20:60])
            # And release is blocked while the entry quarantine is visible.
            with self.assertRaises(ReleaseBlocked):
                view.release(20, 40)
        # After correction the live window changes and quarantine is lifted.
        self.store.correct(CHANNEL, 20, b'\x55' * 40)
        self.assertEqual(self.store.window(CHANNEL, 20, 40).runs[0][1], b'\x55' * 40)
        # A fresh view acquired after the correction delivers current bytes;
        # the old quarantine event predates its watermark.
        with self.store.review(CHANNEL, 20, 40) as view:
            self.assertEqual(view.window().runs[0][1], b'\x55' * 40)
            self.assertEqual(view.release(20, 40), b'\x55' * 40)

    def test_release_returns_frozen_subrange_bytes(self):
        with self.store.review(CHANNEL, 0, 256) as view:
            self.assertEqual(view.release(10, 30), self.data[10:40])
            self.assertEqual(view.release(0, 1), self.data[:1])
            self.assertEqual(view.release(255, 1), self.data[255:256])

    def test_release_blocks_hole_at_entry_with_first_index(self):
        with self.store.session(write=True) as edit:
            edit.record('gappy', 0, b'ABCDE')
            edit.record('gappy', 10, b'XYZ')
        self.assertEqual(self.store.holes('gappy', 0, 15), ((5, 10), (13, 15)))
        with self.store.review('gappy', 0, 15) as view:
            with self.assertRaises(ReleaseBlocked) as fail:
                view.release(0, 15)
            self.assertEqual(fail.exception.index, 5)  # first missing index
            # [8,12) covers missing 8,9 then present 10..12 -> first blocked 8.
            with self.assertRaises(ReleaseBlocked) as fail:
                view.release(8, 4)
            self.assertEqual(fail.exception.index, 8)
            # A fully present sub-run delivers.
            self.assertEqual(view.release(0, 5), b'ABCDE')
            self.assertEqual(view.release(10, 3), b'XYZ')

    def test_release_blocks_quarantined_at_entry(self):
        self.store.quarantine(CHANNEL, 50, 10)
        with self.store.review(CHANNEL, 0, 256) as view:
            with self.assertRaises(ReleaseBlocked) as fail:
                view.release(0, 256)
            self.assertEqual(fail.exception.index, 50)
            with self.assertRaises(ReleaseBlocked) as fail:
                view.release(55, 3)
            self.assertEqual(fail.exception.index, 55)
            # Untouched prefix is deliverable from the frozen view.
            self.assertEqual(view.release(0, 50), self.data[:50])

    def test_release_blocks_later_quarantine_even_if_corrected_back(self):
        with self.store.review(CHANNEL, 0, 256) as view:
            self.assertEqual(view.release(20, 10), self.data[20:30])
            self.store.quarantine(CHANNEL, 20, 40)
            # A fresh raw read still shows the original bytes; the view gates.
            self.assertEqual(self.store.window(CHANNEL, 20, 10).runs[0][1], self.data[20:30])
            with self.assertRaises(ReleaseBlocked) as fail:
                view.release(20, 10)
            self.assertEqual(fail.exception.index, 20)
            # Correct back to the identical original bytes and lift quarantine.
            self.store.correct(CHANNEL, 20, self.data[20:60])
            with self.assertRaises(ReleaseBlocked) as fail:
                view.release(25, 5)
            self.assertEqual(fail.exception.index, 25)
            # Unaffected sub-interval in the same window still delivers.
            self.assertEqual(view.release(100, 10), self.data[100:110])

    def test_other_channels_and_ranges_do_not_block(self):
        with self.store.session(write=True) as edit:
            edit.record('other', 0, b'ABCD')
        with self.store.review(CHANNEL, 0, 256) as view:
            # Quarantine on another channel after entry is scoped away.
            self.store.quarantine('other', 0, 4)
            self.assertEqual(view.release(0, 10), self.data[:10])
            # A disjoint range in the same channel is fine until it is touched.
            self.store.quarantine(CHANNEL, 200, 10)
            self.assertEqual(view.release(0, 10), self.data[:10])
            self.assertEqual(view.release(100, 10), self.data[100:110])
            with self.assertRaises(ReleaseBlocked) as fail:
                view.release(195, 20)
            self.assertEqual(fail.exception.index, 200)

    def test_max_two_concurrent_views(self):
        with self.store.review(CHANNEL, 0, 10) as v1:
            with self.store.review(CHANNEL, 10, 10) as v2:
                with self.assertRaises(CaptureError):
                    self.store.review(CHANNEL, 20, 10).__enter__()
                # The blocked enter did not consume a slot.
                self.assertEqual(v1.release(0, 10), self.data[:10])
            # Slot freed on exit.
            with self.store.review(CHANNEL, 0, 10) as v3:
                self.assertEqual(v3.release(0, 10), self.data[:10])

    def test_view_unusable_outside_context(self):
        view = self.store.review(CHANNEL, 0, 10)
        with self.assertRaises(CaptureError):
            view.window()
        with self.assertRaises(CaptureError):
            view.release(0, 1)
        with view:
            w = view.window()
        self.assertIsNotNone(w)
        with self.assertRaises(CaptureError):
            view.window()
        with self.assertRaises(CaptureError):
            view.release(0, 1)

    def test_release_parameter_validation(self):
        with self.store.review(CHANNEL, 10, 40) as view:
            for start, count in ((-1, 1), (0, 0), (0, 65537), (True, 1),
                                 (10, 0), (10, 41), (9, 1), (50, 1)):
                with self.assertRaises(CaptureError):
                    view.release(start, count)
            with self.assertRaises(CaptureError):
                view.release('10', 1)  # type: ignore[arg-type]
            # Validation failures are CaptureError, never ReleaseBlocked.
            try:
                view.release(999, 1)
            except ReleaseBlocked:
                self.fail('out-of-window must be CaptureError, not ReleaseBlocked')
            except CaptureError:
                pass

    def test_two_overlapping_views_chronology(self):
        # View A before the first quarantine/correction.
        with self.store.review(CHANNEL, 0, 256) as a:
            wa = a.window()
            self.store.quarantine(CHANNEL, 20, 40)
            first_payload = b'\x11' * 40
            self.store.correct(CHANNEL, 20, first_payload)
            # View B is acquired after the first correction.
            with self.store.review(CHANNEL, 10, 200) as b:
                wb = b.window()
                seg_b = next(blob for rs, blob in wb.runs if rs <= 20 < rs + len(blob))
                off = 20 - next(rs for rs, blob in wb.runs if rs <= 20 < rs + len(blob))
                self.assertEqual(seg_b[off:off + 40], first_payload)
                # Round 2 quarantines the same segment after B's entry.
                self.store.quarantine(CHANNEL, 20, 40)
                self.store.correct(CHANNEL, 20, b'\x22' * 40)
                # A's frozen content is the original.
                seg_a = next(blob for rs, blob in wa.runs if rs <= 20 < rs + len(blob))
                off_a = 20 - next(rs for rs, blob in wa.runs if rs <= 20 < rs + len(blob))
                self.assertEqual(seg_a[off_a:off_a + 40], self.data[20:60])
                # Both old views refuse the affected segment.
                for view in (a, b):
                    with self.assertRaises(ReleaseBlocked) as fail:
                        view.release(20, 40)
                    self.assertEqual(fail.exception.index, 20)
                # Unaffected ranges still deliver from each frozen view.
                self.assertEqual(a.release(0, 10), self.data[:10])
                self.assertEqual(b.release(100, 10), self.data[100:110])
        # After closing, a fresh view delivers current readings.
        with self.store.review(CHANNEL, 20, 40) as fresh:
            self.assertEqual(fresh.release(20, 40), b'\x22' * 40)


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'capture.sqlite'
        wide = bytes((i * 31 + 7) & 0xFF for i in range(512))
        self.store, self.data = seed_store(self.path, data=wide)
        self.store.quarantine('probe', 100, 200)

    def _run_paused_correct(self, phase_to_pause, payload):
        ready = threading.Event()
        proceed = threading.Event()
        phases = []

        def checkpoint(phase):
            phases.append(phase)
            if phase == phase_to_pause:
                ready.set()
                if not proceed.wait(15):
                    raise RuntimeError('checkpoint pause timed out')

        result = {}

        def worker():
            try:
                self.store.correct('probe', 100, payload, checkpoint=checkpoint)
                result['ok'] = True
            except BaseException as exc:  # noqa: BLE001
                result['err'] = exc

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(ready.wait(10), 'checkpoint was not reached')
        return thread, proceed, result, phases

    def test_before_commit_pause_keeps_original_bytes_and_quarantine(self):
        payload = b'\x5a' * 200
        thread, proceed, result, phases = self._run_paused_correct('before_commit', payload)
        try:
            # New raw reads complete and see the committed (original) side.
            w = self.store.window('probe', 100, 200)
            self.assertEqual(w.runs[0][1], self.data[100:300])
            self.assertEqual(sql_rows(self.path,
                                      'SELECT COUNT(*) FROM quarantine')[0][0], 200)
            # A fresh review during the pause sees quarantined originals.
            with self.store.review('probe', 0, 256) as view:
                with self.assertRaises(ReleaseBlocked) as fail:
                    view.release(100, 10)
                self.assertEqual(fail.exception.index, 100)
        finally:
            proceed.set()
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertTrue(result.get('ok'), result.get('err'))
        self.assertEqual(phases, ['before_commit', 'after_commit'])
        self.assertEqual(self.store.window('probe', 100, 200).runs[0][1], payload)
        self.assertEqual(sql_rows(self.path, 'SELECT COUNT(*) FROM quarantine')[0][0], 0)

    def test_after_commit_pause_shows_durable_correction(self):
        payload = b'\xa5' * 200
        thread, proceed, result, phases = self._run_paused_correct('after_commit', payload)
        try:
            self.assertEqual(self.store.window('probe', 100, 200).runs[0][1], payload)
            self.assertEqual(sql_rows(self.path,
                                      'SELECT COUNT(*) FROM quarantine')[0][0], 0)
            # The call has not returned yet (thread still alive).
            self.assertTrue(thread.is_alive())
        finally:
            proceed.set()
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertTrue(result.get('ok'), result.get('err'))
        self.assertEqual(phases, ['before_commit', 'after_commit'])


if __name__ == '__main__':
    unittest.main()
