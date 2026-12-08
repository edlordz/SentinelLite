import json
import tempfile
import unittest
from pathlib import Path

from response.quarantine import (
    QuarantineError,
    quarantine_lab_file,
    restore_lab_file,
)


class TestLabQuarantine(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.lab = self.root / "samples"
        self.lab.mkdir()
        self.sample = self.lab / "harmless.txt"
        self.original = b"SentinelLite harmless lab sample"
        self.sample.write_bytes(self.original)

    def tearDown(self):
        self.temp.cleanup()

    def test_encrypted_round_trip(self):
        item_id = quarantine_lab_file(self.sample, approve=True, lab_root=self.lab)
        self.assertFalse(self.sample.exists())
        self.assertNotIn(self.original, (self.root / "vault" / f"{item_id}.bin").read_bytes())
        restored = restore_lab_file(item_id, approve=True, lab_root=self.lab)
        self.assertEqual(restored.read_bytes(), self.original)
        self.assertFalse((self.root / "vault" / f"{item_id}.bin").exists())

    def test_quarantine_requires_approval(self):
        with self.assertRaises(QuarantineError):
            quarantine_lab_file(self.sample, lab_root=self.lab)
        self.assertTrue(self.sample.exists())

    def test_restore_requires_approval(self):
        item_id = quarantine_lab_file(self.sample, approve=True, lab_root=self.lab)
        with self.assertRaises(QuarantineError):
            restore_lab_file(item_id, lab_root=self.lab)
        self.assertFalse(self.sample.exists())

    def test_outside_lab_refused(self):
        outside = self.root / "outside.txt"
        outside.write_text("safe")
        with self.assertRaises(QuarantineError):
            quarantine_lab_file(outside, approve=True, lab_root=self.lab)
        self.assertTrue(outside.exists())

    def test_existing_destination_not_overwritten(self):
        item_id = quarantine_lab_file(self.sample, approve=True, lab_root=self.lab)
        self.sample.write_bytes(b"replacement")
        with self.assertRaises(QuarantineError):
            restore_lab_file(item_id, approve=True, lab_root=self.lab)
        self.assertEqual(self.sample.read_bytes(), b"replacement")

    def test_tampered_metadata_path_refused(self):
        item_id = quarantine_lab_file(self.sample, approve=True, lab_root=self.lab)
        sidecar = self.root / "vault" / f"{item_id}.json"
        metadata = json.loads(sidecar.read_text(encoding="utf-8"))
        metadata["filename"] = "../outside.txt"
        sidecar.write_text(json.dumps(metadata), encoding="utf-8")
        with self.assertRaises(QuarantineError):
            restore_lab_file(item_id, approve=True, lab_root=self.lab)
        self.assertFalse((self.root / "outside.txt").exists())

    def test_tampered_blob_rejected(self):
        item_id = quarantine_lab_file(self.sample, approve=True, lab_root=self.lab)
        (self.root / "vault" / f"{item_id}.bin").write_bytes(b"tampered")
        with self.assertRaises(QuarantineError):
            restore_lab_file(item_id, approve=True, lab_root=self.lab)
        self.assertFalse(self.sample.exists())


if __name__ == "__main__":
    unittest.main()
