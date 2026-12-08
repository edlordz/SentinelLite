
"""Tests for SentinelLite process handling."""

import os
import unittest
from dataclasses import replace

from response.process_manager import (
    ProcessSafetyError,
    inspect_process,
    start_lab_process,
    stop_lab_process,
)


class TestProcessHandling(unittest.TestCase):

    def test_inspect_current_process(self):
        snapshot = inspect_process(os.getpid())

        self.assertEqual(snapshot.pid, os.getpid())
        self.assertTrue(snapshot.executable)

    def test_invalid_pid(self):
        for pid in [0, -1, "1234", True]:
            with self.subTest(pid=pid):
                with self.assertRaises(ValueError):
                    inspect_process(pid)

    def test_manual_approval_required(self):
        lab = start_lab_process()

        try:
            with self.assertRaises(ProcessSafetyError):
                stop_lab_process(lab)

            self.assertIsNone(lab.handle.poll())
        finally:
            if lab.handle.poll() is None:
                lab.handle.kill()
            lab.handle.wait(timeout=5)

    def test_stop_managed_lab_process(self):
        lab = start_lab_process()

        try:
            stopped = stop_lab_process(
                lab,
                approve=True,
            )

            self.assertTrue(stopped)
            self.assertIsNotNone(lab.handle.poll())
        finally:
            if lab.handle.poll() is None:
                lab.handle.kill()
            lab.handle.wait(timeout=5)

    def test_changed_process_identity_refused(self):
        lab = start_lab_process()

        modified_snapshot = replace(
            lab.snapshot,
            created_at=lab.snapshot.created_at + 60,
        )

        modified_lab = replace(
            lab,
            snapshot=modified_snapshot,
        )

        try:
            with self.assertRaises(ProcessSafetyError):
                stop_lab_process(
                    modified_lab,
                    approve=True,
                )

            self.assertIsNone(lab.handle.poll())
        finally:
            if lab.handle.poll() is None:
                lab.handle.kill()
            lab.handle.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
