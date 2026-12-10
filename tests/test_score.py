import unittest

from byovdwatch.model import finding
from byovdwatch.rules import RULES_BY_ID, Engine
from byovdwatch.score import Analysis, incident_score, verdict
from byovdwatch.simulate import SECURITY_PROCESS_PATHS, process_terminated, t

PATHS = list(SECURITY_PROCESS_PATHS.values())


def make(rule_id, score, when=0):
    return finding(RULES_BY_ID[rule_id], score, ["evidence"], t(when))


class IncidentScoreTests(unittest.TestCase):
    def test_no_findings(self):
        self.assertEqual(incident_score([]), 0)

    def test_single_finding_keeps_its_score(self):
        self.assertEqual(incident_score([make("BYOVD-001", 30)]), 30)

    def test_stage_bonus(self):
        findings = [make("BYOVD-001", 30), make("BYOVD-007", 80)]
        self.assertEqual(incident_score(findings), 85)

    def test_caps_at_one_hundred(self):
        findings = [make("BYOVD-012", 95), make("BYOVD-001", 30), make("BYOVD-006", 45),
                    make("BYOVD-003", 60)]
        self.assertEqual(incident_score(findings), 100)

    def test_verdict_bands(self):
        self.assertEqual(verdict(0), "clean")
        self.assertEqual(verdict(5), "low")
        self.assertEqual(verdict(30), "medium")
        self.assertEqual(verdict(60), "high")
        self.assertEqual(verdict(85), "critical")


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        events = [process_terminated(t(i * 5), PATHS[i]) for i in range(4)]
        self.analysis = Engine().analyse(events)

    def test_score_and_verdict(self):
        self.assertGreaterEqual(self.analysis.score, 85)
        self.assertEqual(self.analysis.verdict, "critical")

    def test_stages_covered(self):
        self.assertEqual(self.analysis.stages_covered(), ["tamper"])

    def test_severity_counts(self):
        counts = self.analysis.severity_counts()
        self.assertEqual(counts["critical"], 1)  # the burst, escalated by four products
        self.assertEqual(counts["medium"], 4)    # four single terminations

    def test_to_dict_shape(self):
        payload = self.analysis.to_dict(tool_version="1.0.0")
        self.assertEqual(payload["tool"], "byovdwatch")
        self.assertEqual(payload["events"], 4)
        self.assertEqual(payload["hosts"], ["WS-JHB-014"])
        self.assertIn("findings", payload)
        self.assertEqual(payload["findings"][0]["rule_id"], "BYOVD-007")

    def test_findings_for_unknown_host(self):
        self.assertEqual(self.analysis.findings_for("NOPE"), [])
        self.assertEqual(self.analysis.score_for("NOPE"), 0)


if __name__ == "__main__":
    unittest.main()
