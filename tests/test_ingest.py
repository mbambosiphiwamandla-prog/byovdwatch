import json
import os
import tempfile
import unittest

from byovdwatch.ingest import IngestError, events_from_text, load_events


def row(**overrides):
    base = {
        "ts": "2026-12-01T02:10:05Z",
        "host": "WS-1",
        "source": "sysmon",
        "event_id": 6,
        "ImageLoaded": r"C:\Windows\Temp\e\KSLDriver.sys",
    }
    base.update(overrides)
    return base


class JsonLinesTests(unittest.TestCase):
    def test_two_lines(self):
        text = "\n".join(json.dumps(row(event_id=6)) for _ in range(2))
        events = events_from_text(text)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].event_id, 6)

    def test_blank_lines_and_comments_are_skipped(self):
        text = "# a comment\n\n" + json.dumps(row()) + "\n\n"
        self.assertEqual(len(events_from_text(text)), 1)

    def test_bad_line_reports_position(self):
        text = json.dumps(row()) + "\n{not json}\n"
        with self.assertRaises(IngestError) as ctx:
            events_from_text(text, origin="log.jsonl")
        self.assertIn("log.jsonl:2", str(ctx.exception))


class JsonShapeTests(unittest.TestCase):
    def test_array(self):
        text = json.dumps([row(), row(event_id=11)])
        events = events_from_text(text)
        self.assertEqual([e.event_id for e in events], [6, 11])

    def test_wrapped_events_key(self):
        text = json.dumps({"events": [row()]})
        self.assertEqual(len(events_from_text(text)), 1)

    def test_single_object(self):
        text = json.dumps(row())
        self.assertEqual(len(events_from_text(text)), 1)

    def test_scalar_json_is_rejected(self):
        with self.assertRaises(IngestError):
            events_from_text("42")


class FieldAliasTests(unittest.TestCase):
    def test_windows_style_keys(self):
        text = json.dumps([{
            "UtcTime": "2026-12-01 02:10:05.000",
            "Computer": "SRV-2",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": "6",
            "ImageLoaded": r"C:\Windows\Temp\e\KSLDriver.sys",
        }])
        event = events_from_text(text)[0]
        self.assertEqual(event.host, "SRV-2")
        self.assertEqual(event.source, "sysmon")
        self.assertEqual(event.event_id, 6)

    def test_nested_fields_block_is_merged(self):
        text = json.dumps([{
            "ts": "2026-12-01T02:10:05Z", "host": "WS-1", "source": "sysmon",
            "event_id": 1, "fields": {"Image": r"C:\Windows\Temp\e\sk.exe"},
        }])
        self.assertEqual(events_from_text(text)[0].get("Image"), r"C:\Windows\Temp\e\sk.exe")

    def test_missing_event_id_is_an_error(self):
        text = json.dumps([{"ts": "2026-12-01T02:10:05Z", "host": "WS-1"}])
        with self.assertRaises(IngestError):
            events_from_text(text)

    def test_bad_timestamp_is_an_error(self):
        text = json.dumps([row(ts="yesterday")])
        with self.assertRaises(IngestError):
            events_from_text(text)


class LoadFileTests(unittest.TestCase):
    def test_loads_and_sorts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "log.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(row(ts="2026-12-01T02:10:09Z", event_id=5)) + "\n")
                handle.write(json.dumps(row(ts="2026-12-01T02:10:01Z", event_id=6)) + "\n")
            events = load_events([path])
        self.assertEqual([e.event_id for e in events], [6, 5])

    def test_missing_file(self):
        with self.assertRaises(IngestError):
            load_events(["/nonexistent/log.jsonl"])


if __name__ == "__main__":
    unittest.main()
