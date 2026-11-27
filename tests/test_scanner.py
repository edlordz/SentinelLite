
import unittest

from agent.collector import parse_event
from agent.scanner import scan_events


class TestScanner(unittest.TestCase):

    def test_detect_suspicious_event(self):
        xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>1</EventID>
            <EventRecordID>100</EventRecordID>
          </System>
          <EventData>
            <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
            <Data Name="ParentImage">C:\\Program Files\\Microsoft Office\\WINWORD.EXE</Data>
            <Data Name="CommandLine">cmd.exe</Data>
            <Data Name="ProcessGuid">{test-guid}</Data>
          </EventData>
        </Event>
        """

        event = parse_event(xml)
        alerts = scan_events([event])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SL-002")
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_normal_event(self):
        event = {
            "event_id": 1,
            "image": r"C:\Windows\System32\notepad.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "command_line": "notepad.exe",
        }

        self.assertEqual(scan_events([event]), [])


if __name__ == "__main__":
    unittest.main()
