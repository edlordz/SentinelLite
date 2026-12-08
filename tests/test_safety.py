
import os
import tempfile
import unittest
from pathlib import Path

from response.safety import (
    UnsafeTarget,
    inspect_candidate,
)


class TestQuarantineSafety(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)

        self.lab = self.base / "samples"
        self.lab.mkdir()

        self.sample = self.lab / "harmless.exe"
        self.sample.write_bytes(b"SentinelLite test sample")

    def tearDown(self):
        self.temp.cleanup()

    def test_valid_lab_file(self):
        result = inspect_candidate(
            self.sample, lab_root=self.lab
        )

        self.assertEqual(result.path, self.sample.resolve())
        self.assertGreater(result.size, 0)

    def test_file_outside_lab_rejected(self):
        outside = self.base / "outside.exe"
        outside.write_bytes(b"outside")

        with self.assertRaises(UnsafeTarget):
            inspect_candidate(outside, lab_root=self.lab)

    def test_missing_file_rejected(self):
        missing = self.lab / "missing.exe"

        with self.assertRaises(UnsafeTarget):
            inspect_candidate(missing, lab_root=self.lab)

    def test_directory_rejected(self):
        with self.assertRaises(UnsafeTarget):
            inspect_candidate(self.lab, lab_root=self.lab)

    def test_relative_path_rejected(self):
        with self.assertRaises(UnsafeTarget):
            inspect_candidate(
                "harmless.exe", lab_root=self.lab
            )

    def test_hard_link_rejected(self):
        linked = self.lab / "linked.exe"

        try:
            os.link(self.sample, linked)
        except OSError:
            self.skipTest("Hard links unavailable")

        with self.assertRaises(UnsafeTarget):
            inspect_candidate(self.sample, lab_root=self.lab)


if __name__ == "__main__":
    unittest.main()
