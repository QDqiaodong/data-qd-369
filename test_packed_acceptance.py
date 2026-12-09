"""Tests that the protection/repair end-to-end acceptance script passes."""
from pathlib import Path
import tempfile
import unittest

import acceptance_protect as ap  # noqa: E402


class PackedProtectionAcceptanceTests(unittest.TestCase):
    def test_forensic_and_disk_scenarios(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        forensic_db = ap.run_forensic(root / 'forensic')
        disk_db = ap.run_disk(root / 'disk')
        self.assertTrue(Path(forensic_db).exists())
        self.assertTrue(Path(disk_db).exists())
        total = ap.measure_directory(root / 'disk')
        self.assertLessEqual(total, ap.DISK_BUDGET)


if __name__ == '__main__':
    unittest.main(verbosity=2)
