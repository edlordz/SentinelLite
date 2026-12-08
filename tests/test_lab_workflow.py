"""Lab-only integration tests: no user programs are terminated."""

import tempfile
import unittest
from pathlib import Path

from response.lab_workflow import LabWorkflowError, quarantine_with_lab_process
from response.quarantine import restore_lab_file


class TestLabWorkflow(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.lab = self.root / "samples"
        self.lab.mkdir()
        self.sample = self.lab / "harmless.txt"
        self.content = b"SentinelLite safe manual workflow test"
        self.sample.write_bytes(self.content)

    def tearDown(self):
        self.temp.cleanup()

    def test_requires_approval(self):
        with self.assertRaises(LabWorkflowError):
            quarantine_with_lab_process(self.sample, lab_root=self.lab)
        self.assertEqual(self.sample.read_bytes(), self.content)

    def test_outside_lab_rejected_before_process_start(self):
        outside = self.root / "outside.txt"
        outside.write_bytes(b"unchanged")
        with self.assertRaises(LabWorkflowError):
            quarantine_with_lab_process(outside, approve=True, lab_root=self.lab)
        self.assertEqual(outside.read_bytes(), b"unchanged")

    def test_managed_process_then_quarantine_and_restore(self):
        item_id = quarantine_with_lab_process(
            self.sample, approve=True, lab_root=self.lab
        )
        self.assertFalse(self.sample.exists())
        restored_path = restore_lab_file(item_id, approve=True, lab_root=self.lab)
        self.assertEqual(restored_path.read_bytes(), self.content)


if __name__ == "__main__":
    unittest.main()
