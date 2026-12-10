import json
import unittest

from byovdwatch.report import render, render_json, render_markdown, render_sarif, render_text
from byovdwatch.rules import Engine
from byovdwatch.simulate import simulate


def attack_analysis():
    return Engine().analyse(simulate("systemkiller"))


def clean_analysis():
    return Engine().analyse(simulate("benign"))


class TextReportTests(unittest.TestCase):
    def test_clean_report(self):
        text = render_text(clean_analysis())
        self.assertIn("No findings", text)

    def test_attack_report_names_the_host(self):
        text = render_text(attack_analysis())
        self.assertIn("HOST WS-JHB-014", text)
        self.assertIn("BYOVD-012", text)
        self.assertIn("stages covered 5/5", text)


class MarkdownReportTests(unittest.TestCase):
    def test_table_header(self):
        text = render_markdown(attack_analysis())
        self.assertIn("| Host | Score | Rule |", text)

    def test_evidence_section(self):
        text = render_markdown(attack_analysis())
        self.assertIn("## Evidence", text)
        self.assertIn("## Kill-chain coverage", text)


class JsonReportTests(unittest.TestCase):
    def test_parses_and_has_findings(self):
        payload = json.loads(render_json(attack_analysis(), version="1.0.0"))
        self.assertEqual(payload["verdict"], "critical")
        self.assertGreater(len(payload["findings"]), 5)
        self.assertEqual(payload["version"], "1.0.0")


class SarifReportTests(unittest.TestCase):
    def setUp(self):
        self.sarif = json.loads(render_sarif(attack_analysis(), version="1.0.0"))

    def test_version_and_schema(self):
        self.assertEqual(self.sarif["version"], "2.1.0")
        self.assertIn("sarif", self.sarif["$schema"])

    def test_rules_and_results(self):
        run = self.sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "BYOVDWatch")
        rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertIn("BYOVD-012", rule_ids)
        for result in run["results"]:
            self.assertIn(result["ruleId"], rule_ids)
            self.assertIn(result["level"], ("error", "warning", "note"))

    def test_severity_maps_to_level(self):
        run = self.sarif["runs"][0]
        critical = [r for r in run["results"] if r["properties"]["severity"] == "critical"]
        self.assertTrue(critical)
        self.assertTrue(all(r["level"] == "error" for r in critical))


class RendererDispatchTests(unittest.TestCase):
    def test_all_formats_render(self):
        analysis = attack_analysis()
        for fmt in ("text", "markdown", "md", "json", "sarif"):
            self.assertTrue(render(analysis, fmt))

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            render(attack_analysis(), "pdf")


if __name__ == "__main__":
    unittest.main()
