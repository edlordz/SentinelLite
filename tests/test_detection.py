
import unittest

from agent.detection import detect


class TestDetectionEngine(unittest.TestCase):

    def test_normal_process(self):
        event = {
            "event_id": 1,
            "image": r"C:\Windows\System32\notepad.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "command_line": "notepad.exe",
        }

        self.assertEqual(detect(event), [])

    def test_encoded_powershell(self):
        event = {
            "event_id": 1,
            "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "command_line": "powershell.exe -EncodedCommand AAAA",
        }

        alerts = detect(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SL-001")
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_office_spawning_shell(self):
        event = {
            "event_id": 1,
            "image": r"C:\Windows\System32\cmd.exe",
            "parent_image": r"C:\Program Files\Microsoft Office\WINWORD.EXE",
            "command_line": "cmd.exe",
        }

        alerts = detect(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SL-002")
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_temp_executable(self):
        event = {
            "event_id": 1,
            "image": r"C:\Users\Test\AppData\Local\Temp\sample.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "command_line": "sample.exe",
        }

        alerts = detect(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SL-003")

    def test_other_event_ignored(self):
        event = {
            "event_id": 5,
            "image": r"C:\Windows\System32\powershell.exe",
            "command_line": "powershell.exe -enc AAAA",
        }

        self.assertEqual(detect(event), [])


if __name__ == "__main__":
    unittest.main()
