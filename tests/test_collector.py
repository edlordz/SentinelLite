
import unittest

from agent.collector import parse_event


class TestSysmonCollector(unittest.TestCase):

    def test_process_creation_event(self):
        xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>1</EventID>
            <EventRecordID>42</EventRecordID>
          </System>
          <EventData>
            <Data Name="UtcTime">2026-11-26 12:00:00.000</Data>
            <Data Name="ProcessGuid">{test-guid}</Data>
            <Data Name="ProcessId">1234</Data>
            <Data Name="Image">C:\\Windows\\notepad.exe</Data>
            <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>
            <Data Name="Hashes">MD5=AAAA,SHA256=ABC123</Data>
          </EventData>
        </Event>
        """

        event = parse_event(xml)

        self.assertEqual(event["event_id"], 1)
        self.assertEqual(event["record_id"], 42)
        self.assertEqual(event["process_id"], "1234")
        self.assertEqual(event["process_guid"], "{test-guid}")
        self.assertEqual(event["sha256"], "ABC123")
        self.assertEqual(
            event["parent_image"],
            "C:\\Windows\\explorer.exe",
        )

    def test_missing_hash(self):
        xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>1</EventID>
            <EventRecordID>43</EventRecordID>
          </System>
          <EventData>
            <Data Name="Image">test.exe</Data>
          </EventData>
        </Event>
        """

        event = parse_event(xml)

        self.assertIsNone(event["sha256"])
        self.assertEqual(event["image"], "test.exe")


if __name__ == "__main__":
    unittest.main()
