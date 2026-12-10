import unittest
from datetime import datetime, timezone

from byovdwatch.model import Event, normalise_source, parse_timestamp, severity_for


class TimestampTests(unittest.TestCase):
    def test_zulu_suffix(self):
        parsed = parse_timestamp("2026-12-01T02:10:05Z")
        self.assertEqual(parsed, datetime(2026, 12, 1, 2, 10, 5, tzinfo=timezone.utc))

    def test_offset_is_converted_to_utc(self):
        parsed = parse_timestamp("2026-12-01T04:10:05+02:00")
        self.assertEqual(parsed.hour, 2)
        self.assertEqual(parsed.tzinfo, timezone.utc)

    def test_naive_time_is_treated_as_utc(self):
        parsed = parse_timestamp("2026-12-01 02:10:05")
        self.assertEqual(parsed.tzinfo, timezone.utc)

    def test_windows_style_with_milliseconds(self):
        parsed = parse_timestamp("2026-12-01 02:10:05.123")
        self.assertEqual(parsed.microsecond, 123000)

    def test_empty_raises(self):
        with self.assertRaises(ValueError):
            parse_timestamp("")

    def test_garbage_raises(self):
        with self.assertRaises(ValueError):
            parse_timestamp("last tuesday")


class SourceTests(unittest.TestCase):
    def test_sysmon_channel(self):
        self.assertEqual(normalise_source("Microsoft-Windows-Sysmon/Operational"), "sysmon")

    def test_security_channel(self):
        self.assertEqual(normalise_source("Security"), "security")

    def test_system_channel(self):
        self.assertEqual(normalise_source("System"), "system")

    def test_unknown_channel(self):
        self.assertEqual(normalise_source("Application"), "unknown")
        self.assertEqual(normalise_source(""), "unknown")


class EventTests(unittest.TestCase):
    def setUp(self):
        self.event = Event(
            ts=parse_timestamp("2026-12-01T02:10:05Z"),
            host="WS-1",
            source="sysmon",
            event_id=6,
            fields={"ImageLoaded": r"C:\Windows\Temp\e\KSLDriver.sys", "SignatureStatus": "Valid"},
        )

    def test_field_lookup_is_case_insensitive(self):
        self.assertEqual(self.event.get("imageloaded"), r"C:\Windows\Temp\e\KSLDriver.sys")

    def test_first_present_alias_wins(self):
        self.assertEqual(self.event.get("ImagePath", "ImageLoaded").endswith("KSLDriver.sys"), True)

    def test_missing_field_returns_default(self):
        self.assertEqual(self.event.get("Nope"), "")
        self.assertEqual(self.event.get("Nope", default="x"), "x")

    def test_basename_handles_windows_paths(self):
        self.assertEqual(self.event.basename("ImageLoaded"), "KSLDriver.sys")

    def test_label(self):
        self.assertEqual(self.event.label, "WS-1 sysmon:6")


class SeverityTests(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(severity_for(0), "none")
        self.assertEqual(severity_for(10), "low")
        self.assertEqual(severity_for(30), "medium")
        self.assertEqual(severity_for(60), "high")
        self.assertEqual(severity_for(85), "critical")
        self.assertEqual(severity_for(100), "critical")


if __name__ == "__main__":
    unittest.main()
