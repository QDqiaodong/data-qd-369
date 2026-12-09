"""Tests for protected packed windows, damage detection and local repair.

Covers the ``protect`` option of ``Capture.compact_samples`` and
``Capture.repair_samples``:

* 512-position alignment and the single protected window per channel rule;
* equal-length corruption of a protected tile's bytes or presence bitmap is
  refused by every read/write entry point with ``PackedDamage`` naming the
  first damaged tile, while adjacent healthy tiles keep serving;
* ``record`` rejects a write that touches a damaged tile wholesale, even when
  the payload matches the corrupted bytes, but keeps the ordinary
  resend/conflict/gap-fill rules on healthy tiles;
* repair restores the last confirmed bytes and real gaps from local evidence,
  returns the recovered tile count (0 when healthy) and refuses to change
  anything when the evidence cannot confirm the original content;
* protection survives reopen, ordinary compaction, backfill, correction and
  retirement (which trims the surviving online tiles).
"""
from pathlib import Path
import sqlite3
import tempfile
import unittest

from capture_store import (  # noqa: E402
    Capture, CaptureError, PackedDamage, RetiredSample, SampleConflict,
    Window, PROTECT_TILE)


def protected_store(path, channels=('wave_0',), tiles=1, *, holes=()):
    """Build a compacted, fully protected library of whole 512-position tiles."""
    store = Capture.initialize(path)
    size = tiles * PROTECT_TILE
    for channel in channels:
        pattern = bytes((i * 37 + len(channel)) & 0xFF for i in range(size))
        present = bytearray(b'\x01' * size)
        for hole in holes:
            present[hole] = 0
        runs = []
        run = bytearray()
        run_start = 0
        for idx, value in enumerate(pattern):
            if present[idx]:
                if not run:
                    run_start = idx
                run.append(value)
            else:
                if run:
                    runs.append((run_start, bytes(run)))
                    run = bytearray()
        if run:
            runs.append((run_start, bytes(run)))
        with store.session(write=True) as editor:
            for run_start, blob in runs:
                editor.record(channel, run_start, blob)
        store.compact_samples(channel, 0, size, protect=True)
    return store, size


def corrupt_tile(db, channel, tile, *, byte_offsets=(), bit_offsets=()):
    """Flip bytes/presence bits of one packed tile out of band."""
    with sqlite3.connect(db) as conn:
        data, present = conn.execute(
            'SELECT data, present FROM sample_packed '
            'WHERE channel=? AND start=?', (channel, tile)).fetchone()
        data = bytearray(data)
        present = bytearray(present)
        for offset in byte_offsets:
            data[offset] ^= 0xFF
        for offset in bit_offsets:
            present[offset >> 3] ^= 1 << (offset & 7)
        conn.execute(
            'UPDATE sample_packed SET data=?, present=? '
            'WHERE channel=? AND start=?',
            (bytes(data), bytes(present), channel, tile))
        conn.commit()


class ProtectionSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'c.sqlite'
        self.store, self.size = protected_store(self.path)

    def test_protection_persists_tile_rows_evidence_and_window(self):
        with sqlite3.connect(self.path) as conn:
            packed = conn.execute(
                'SELECT start, count FROM sample_packed ORDER BY start').fetchall()
            evidence = conn.execute(
                'SELECT tile FROM sample_evidence ORDER BY tile').fetchall()
            protection = conn.execute(
                'SELECT start, "end" FROM packed_protection').fetchall()
        self.assertEqual(packed, [(0, PROTECT_TILE)])
        self.assertEqual(evidence, [(0,)])
        self.assertEqual(protection, [(0, PROTECT_TILE)])
        # Reopen keeps the protection and the healthy read.
        reopened = Capture(self.path)
        self.assertEqual(
            reopened.window('wave_0', 0, PROTECT_TILE).holes, ())

    def test_alignment_and_single_window_rules(self):
        for start, count in ((1, 512), (0, 511), (0, 100), (3, 512),
                             (512, 511)):
            with self.assertRaises(CaptureError):
                self.store.compact_samples('wave_0', start, count, protect=True)
        # A second, different protected range is refused and leaves the first.
        with self.assertRaises(CaptureError):
            self.store.compact_samples('wave_0', 0, 1024, protect=True)
        with sqlite3.connect(self.path) as conn:
            self.assertEqual(
                conn.execute('SELECT start, "end" FROM packed_protection '
                             "WHERE channel='wave_0'").fetchone(),
                (0, 512))

    def test_same_range_can_be_re_enabled_idempotently(self):
        self.assertIsNone(
            self.store.compact_samples('wave_0', 0, 512, protect=True))
        with sqlite3.connect(self.path) as conn:
            rows = conn.execute(
                'SELECT COUNT(*) FROM sample_packed').fetchone()[0]
            evidence = conn.execute(
                'SELECT COUNT(*) FROM sample_evidence').fetchone()[0]
        self.assertEqual((rows, evidence), (1, 1))

    def test_unprotected_compaction_keeps_protected_tiles_and_evidence(self):
        # The single-tile fixture carries one protection window over [0,512);
        # an ordinary compact over the span must not disturb its tile/evidence.
        self.store.compact_samples('wave_0', 0, 512)
        with sqlite3.connect(self.path) as conn:
            rows = conn.execute(
                'SELECT start, count FROM sample_packed ORDER BY start').fetchall()
            evidence = conn.execute(
                'SELECT tile FROM sample_evidence ORDER BY tile').fetchall()
            protection = conn.execute(
                'SELECT start, "end" FROM packed_protection').fetchone()
        self.assertEqual(rows, [(0, 512)])
        self.assertEqual(evidence, [(0,)])
        self.assertEqual(protection, (0, 512))

    def test_old_databases_without_protection_behave_as_before(self):
        old = Path(self.tmp) / 'old.sqlite'
        conn = sqlite3.connect(old)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('''CREATE TABLE sample (
            channel TEXT, idx INTEGER, val INTEGER NOT NULL
            CHECK(val BETWEEN 0 AND 255),
            PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
        conn.executemany('INSERT INTO sample VALUES (?,?,?)',
                         [('legacy', i, i) for i in range(64)])
        conn.commit()
        conn.close()
        store = Capture(old)
        self.assertIsNone(store.compact_samples('legacy', 0, 64))
        self.assertEqual(
            store.window('legacy', 0, 64).runs[0][1], bytes(range(64)))


class DamageDetectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'c.sqlite'
        self.store, self.size = protected_store(
            self.path, channels=('wave_0', 'wave_1'), tiles=2)

    def test_corrupted_byte_is_refused_everywhere_and_names_first_tile(self):
        corrupt_tile(self.path, 'wave_0', 0, byte_offsets=(3,))
        for call in (
            lambda: self.store.window('wave_0', 0, 16),
            lambda: self.store.holes('wave_0', 0, 16),
            lambda: self.store.quarantine('wave_0', 0, 4),
            lambda: self.store.archive_prefix(
                {'wave_0': 512}, Path(self.tmp) / 'a.sqlite'),
        ):
            with self.assertRaises(PackedDamage) as fail:
                call()
            self.assertEqual(fail.exception.start, 0)
        # A sub-request landing on the second tile names that tile.
        corrupt_tile(self.path, 'wave_0', 512, byte_offsets=(0,))
        with self.assertRaises(PackedDamage) as fail:
            self.store.window('wave_0', 600, 8)
        self.assertEqual(fail.exception.start, 512)

    def test_presence_corruption_phantom_hole_is_refused(self):
        corrupt_tile(self.path, 'wave_0', 0, bit_offsets=(5,))
        with self.assertRaises(PackedDamage) as fail:
            self.store.window('wave_0', 0, 16)
        self.assertEqual(fail.exception.start, 0)

    def test_adjacent_healthy_tile_and_channel_keep_serving(self):
        # A separate fixture with a real gap in the second (healthy) tile.
        hole_path = Path(self.tmp) / 'hole.sqlite'
        store, _ = protected_store(
            hole_path, channels=('wave_0', 'wave_1'), tiles=2, holes=(600,))
        corrupt_tile(hole_path, 'wave_0', 0, byte_offsets=(1,))
        # Same channel, next tile.
        healthy = store.window('wave_0', 512, 16)
        self.assertEqual(
            healthy.runs[0][1],
            bytes((i * 37 + len('wave_0')) & 0xFF for i in range(512, 528)))
        # Other channel.
        self.assertEqual(
            store.window('wave_1', 0, 8).holes, ())
        # A gap fill into the healthy tile still commits.
        with store.session(write=True) as editor:
            added = editor.record('wave_0', 600, b'X')
        self.assertEqual(added, 1)
        self.assertEqual(
            store.window('wave_0', 600, 1).runs[0][1], b'X')

    def test_clock_match_review_and_archive_refuse_damage(self):
        self.store.set_clock('wave_0', [(0, 1024, 0, 1)])
        self.store.set_clock('wave_1', [(0, 1024, 0, 1)])
        corrupt_tile(self.path, 'wave_0', 0, byte_offsets=(2,))
        with self.store.session() as view:
            with self.assertRaises(PackedDamage):
                view.match(('wave_0', 0, 16), ('wave_1', 0, 16), 0)
        with self.assertRaises(PackedDamage):
            with self.store.review('wave_0', 0, 16) as audit:
                audit.window()

    def test_record_rejects_damaged_tile_even_with_matching_bytes(self):
        with sqlite3.connect(self.path) as conn:
            data, present = conn.execute(
                'SELECT data, present FROM sample_packed '
                "WHERE channel='wave_0' AND start=0").fetchone()
        corrupt_tile(self.path, 'wave_0', 0, byte_offsets=(0,))
        with sqlite3.connect(self.path) as conn:
            damaged, _ = conn.execute(
                'SELECT data, present FROM sample_packed '
                "WHERE channel='wave_0' AND start=0").fetchone()
        # A payload equal to the corrupted bytes is still not a valid resend.
        with self.assertRaises(PackedDamage):
            with self.store.session(write=True) as editor:
                editor.record('wave_0', 0, bytes(damaged[:16]))
        # The whole batch is refused and a healthy suffix is not written.
        with self.assertRaises(PackedDamage):
            with self.store.session(write=True) as editor:
                editor.record('wave_0', 0, bytes(damaged[:8]) + b'Z' * 8)

    def test_healthy_tile_keeps_resend_conflict_and_gap_fill_rules(self):
        store, _ = protected_store(
            Path(self.tmp) / 'g.sqlite', holes=(10,))
        # Same-value resend.
        value = bytes((i * 37 + len('wave_0')) & 0xFF for i in range(8))
        with store.session(write=True) as editor:
            self.assertEqual(editor.record('wave_0', 0, value), 0)
        # Differing value conflicts at the exact index.
        with self.assertRaises(SampleConflict) as fail:
            with store.session(write=True) as editor:
                editor.record('wave_0', 0, b'\x99')
        self.assertEqual(fail.exception.index, 0)
        # A true gap fill counts one new byte and is reflected in evidence.
        with store.session(write=True) as editor:
            self.assertEqual(editor.record('wave_0', 10, b'\x77'), 1)
        self.assertEqual(store.window('wave_0', 10, 1).runs[0][1], b'\x77')
        with sqlite3.connect(store.path) as conn:
            data, present = conn.execute(
                'SELECT data, present FROM sample_evidence '
                "WHERE channel='wave_0' AND tile=0").fetchone()
        self.assertEqual(data[10], 0x77)
        self.assertTrue(present[1] & (1 << 2))


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'c.sqlite'
        self.store, self.size = protected_store(
            self.path, channels=('wave_0',), tiles=2, holes=(7,))

    def expected_tile(self, tile):
        pattern = bytes((i * 37 + len('wave_0')) & 0xFF
                        for i in range(tile, tile + PROTECT_TILE))
        return pattern

    def test_repair_restores_bytes_and_real_gap_and_returns_count(self):
        original = self.store.window('wave_0', 0, 1024)
        corrupt_tile(self.path, 'wave_0', 0,
                     byte_offsets=(0, 4), bit_offsets=(7,))
        with self.assertRaises(PackedDamage):
            self.store.window('wave_0', 0, 16)
        restored = self.store.repair_samples('wave_0', 0, 16)
        self.assertEqual(restored, 1)
        # The real gap at 7 is restored, not turned into a stored byte.
        self.assertEqual(
            self.store.window('wave_0', 0, 1024), original)
        # A second repair on a healthy span returns 0.
        self.assertEqual(self.store.repair_samples('wave_0', 0, 16), 0)

    def test_repair_touches_whole_online_tile_even_for_partial_request(self):
        corrupt_tile(self.path, 'wave_0', 0, byte_offsets=(400,))
        # Request only a small prefix; the whole 512-position tile is restored.
        self.assertEqual(self.store.repair_samples('wave_0', 0, 4), 1)
        self.assertEqual(
            self.store.window('wave_0', 400, 4).runs[0][1],
            self.expected_tile(0)[400:404])

    def test_repair_without_evidence_refuses_and_changes_nothing(self):
        corrupt_tile(self.path, 'wave_0', 0, byte_offsets=(1,))
        with sqlite3.connect(self.path) as conn:
            conn.execute(
                "DELETE FROM sample_evidence WHERE channel='wave_0' AND tile=0")
            conn.commit()
        with self.assertRaises(PackedDamage) as fail:
            self.store.repair_samples('wave_0', 0, 16)
        self.assertEqual(fail.exception.start, 0)
        # The corrupted tile is still refused: nothing was rewritten.
        with self.assertRaises(PackedDamage):
            self.store.window('wave_0', 0, 16)

    def test_repair_on_unprotected_window_returns_zero(self):
        plain = Path(self.tmp) / 'plain.sqlite'
        store = Capture.initialize(plain)
        with store.session(write=True) as editor:
            editor.record('wave_0', 0, b'abc')
        store.compact_samples('wave_0', 0, 512)
        self.assertEqual(store.repair_samples('wave_0', 0, 16), 0)

    def test_repair_validation_matches_window(self):
        with self.assertRaises(CaptureError):
            self.store.repair_samples('wave_0', -1, 4)
        with self.assertRaises(CaptureError):
            self.store.repair_samples('wave_0', 0, 0)
        with self.assertRaises(CaptureError):
            self.store.repair_samples('wave_0', 0, 4, checkpoint=12)

    def test_repair_keeps_quarantine_markers_and_clock(self):
        self.store.quarantine('wave_0', 32, 16)
        self.store.set_clock('wave_0', [(0, 1024, 0, 2)])
        corrupt_tile(self.path, 'wave_0', 0, byte_offsets=(2,))
        self.assertEqual(self.store.repair_samples('wave_0', 0, 512), 1)
        with sqlite3.connect(self.path) as conn:
            q = conn.execute(
                'SELECT COUNT(*) FROM quarantine '
                "WHERE channel='wave_0' AND idx>=32 AND idx<48").fetchone()[0]
        self.assertEqual(q, 16)
        with self.store.session() as view:
            self.assertEqual(view.clock_at('wave_0', 10), 20)

    def test_repair_does_not_revoke_a_confirmed_healthy_fill(self):
        # A confirmed fill on a healthy tile updates its evidence; repairing a
        # different damaged tile must leave that fill in place.
        with self.store.session(write=True) as editor:
            editor.record('wave_0', 7, b'\x55')  # close the gap at 7
        corrupt_tile(self.path, 'wave_0', 512, byte_offsets=(0,))
        self.assertEqual(self.store.repair_samples('wave_0', 512, 8), 1)
        self.assertEqual(
            self.store.window('wave_0', 7, 1).runs[0][1], b'\x55')


class RetirementProtectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'c.sqlite'
        self.store, _ = protected_store(self.path, tiles=2)
        self.archive = Path(self.tmp) / 'arc.sqlite'
        self.store.archive_prefix({'wave_0': 512}, self.archive)
        self.store.retire_prefix(self.archive)

    def test_retirement_trims_protection_to_surviving_online_tiles(self):
        with sqlite3.connect(self.path) as conn:
            protection = conn.execute(
                'SELECT start, "end" FROM packed_protection').fetchone()
            evidence = conn.execute(
                'SELECT tile FROM sample_evidence').fetchall()
        self.assertEqual(protection, (512, 1024))
        self.assertEqual(evidence, [(512,)])
        with self.assertRaises(RetiredSample):
            self.store.window('wave_0', 0, 4)

    def test_surviving_tile_stays_protected_and_repairable(self):
        corrupt_tile(self.path, 'wave_0', 512, byte_offsets=(0,))
        with self.assertRaises(PackedDamage) as fail:
            self.store.window('wave_0', 512, 8)
        self.assertEqual(fail.exception.start, 512)
        self.assertEqual(self.store.repair_samples('wave_0', 512, 8), 1)
        self.assertEqual(
            self.store.window('wave_0', 512, 8).runs[0][1],
            bytes((i * 37 + len('wave_0')) & 0xFF for i in range(512, 520)))


if __name__ == '__main__':
    unittest.main(verbosity=2)
