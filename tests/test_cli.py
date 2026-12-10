import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

from byovdwatch.cli import main
from byovdwatch.simulate import simulate


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class HarnessCommandTests(unittest.TestCase):
    def test_harness_passes(self):
        code, out, _ = run(["harness"])
        self.assertEqual(code, 0)
        self.assertIn("DETECTION VALIDATION MATRIX", out)

    def test_harness_json(self):
        code, out, _ = run(["harness", "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["ok"])

    def test_demo(self):
        code, out, _ = run(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("BYOVD-012", out)


class RulesCommandTests(unittest.TestCase):
    def test_rules_table(self):
        code, out, _ = run(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("BYOVD-001", out)
        self.assertIn("12 rules", out)

    def test_rules_json(self):
        code, out, _ = run(["rules", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 12)


class ScanCommandTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.attack = os.path.join(self.folder.name, "attack.jsonl")
        self.clean = os.path.join(self.folder.name, "clean.jsonl")
        with open(self.attack, "w", encoding="utf-8") as handle:
            for event in simulate("systemkiller"):
                handle.write(json.dumps({
                    "ts": event.ts.isoformat(), "host": event.host,
                    "source": event.source, "event_id": event.event_id, **event.fields,
                }) + "\n")
        with open(self.clean, "w", encoding="utf-8") as handle:
            for event in simulate("benign"):
                handle.write(json.dumps({
                    "ts": event.ts.isoformat(), "host": event.host,
                    "source": event.source, "event_id": event.event_id, **event.fields,
                }) + "\n")

    def tearDown(self):
        self.folder.cleanup()

    def test_scan_attack_file(self):
        code, out, _ = run(["scan", self.attack])
        self.assertEqual(code, 0)
        self.assertIn("HOST WS-JHB-014", out)

    def test_fail_on_critical_returns_three(self):
        code, _, _ = run(["scan", self.attack, "--fail-on", "critical"])
        self.assertEqual(code, 3)

    def test_clean_file_exits_zero_even_with_fail_on(self):
        code, out, _ = run(["scan", self.clean, "--fail-on", "critical"])
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_scan_writes_a_report_file(self):
        target = os.path.join(self.folder.name, "report.sarif")
        code, out, _ = run(["scan", self.attack, "--format", "sarif", "--out", target])
        self.assertEqual(code, 0)
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["version"], "2.1.0")

    def test_missing_file_exits_two(self):
        code, _, err = run(["scan", os.path.join(self.folder.name, "nope.jsonl")])
        self.assertEqual(code, 2)
        self.assertIn("no such file", err)


class SimulateCommandTests(unittest.TestCase):
    def test_writes_jsonl(self):
        with tempfile.TemporaryDirectory() as folder:
            target = os.path.join(folder, "timeline.jsonl")
            code, out, _ = run(["simulate", "--scenario", "two_kills", "--out", target])
            self.assertEqual(code, 0)
            with open(target, encoding="utf-8") as handle:
                rows = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual(len(rows), 8)
        self.assertIn("written to", out)


if __name__ == "__main__":
    unittest.main()
