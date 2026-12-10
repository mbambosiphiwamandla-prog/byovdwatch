import unittest

from byovdwatch.harness import EXPECTATIONS, matrix_to_dict, render_matrix, run_matrix, run_scenario
from byovdwatch.rules import RULES
from byovdwatch.simulate import SCENARIOS, simulate


class ExpectationCoverageTests(unittest.TestCase):
    def test_every_scenario_has_expectations(self):
        self.assertEqual(set(EXPECTATIONS), set(SCENARIOS))

    def test_expectations_reference_real_rules(self):
        known = {rule.id for rule in RULES}
        for name, expectation in EXPECTATIONS.items():
            self.assertTrue(set(expectation["must_fire"]) <= known, name)
            self.assertTrue(set(expectation["must_not_fire"]) <= known, name)

    def test_no_rule_is_both_required_and_forbidden(self):
        for name, expectation in EXPECTATIONS.items():
            overlap = set(expectation["must_fire"]) & set(expectation["must_not_fire"])
            self.assertEqual(overlap, set(), name)


class MatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_matrix()
        cls.by_name = {result.name: result for result in cls.results}

    def test_every_scenario_passes(self):
        failures = [(r.name, sorted(r.missed), sorted(r.unexpected)) for r in self.results if not r.ok]
        self.assertEqual(failures, [])

    def test_benign_day_is_clean(self):
        benign = self.by_name["benign"]
        self.assertEqual(benign.fired, set())
        self.assertEqual(benign.score, 0)
        self.assertEqual(benign.verdict, "clean")

    def test_full_attack_scores_critical(self):
        attack = self.by_name["systemkiller"]
        self.assertEqual(attack.score, 100)
        self.assertEqual(attack.verdict, "critical")
        self.assertEqual(len(attack.must_fire), 11)

    def test_slow_burn_keeps_the_documented_blind_spots(self):
        slow = self.by_name["slow_burn"]
        self.assertNotIn("BYOVD-007", slow.fired)
        self.assertNotIn("BYOVD-012", slow.fired)
        self.assertIn("BYOVD-005", slow.fired)

    def test_render_matrix_lists_every_scenario(self):
        text = render_matrix(self.results)
        for name in SCENARIOS:
            self.assertIn(name, text)
        self.assertIn("6/6 scenarios behaved as documented", text)

    def test_matrix_to_dict(self):
        payload = matrix_to_dict(self.results)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["passed"], payload["total"])


class ScenarioShapeTests(unittest.TestCase):
    def test_events_are_time_sorted(self):
        for name in SCENARIOS:
            events = simulate(name)
            self.assertEqual(events, sorted(events, key=lambda e: (e.ts, e.host, e.event_id)), name)

    def test_unknown_scenario(self):
        with self.assertRaises(ValueError):
            simulate("nope")

    def test_benign_day_has_no_security_terminations(self):
        terminations = [e for e in simulate("benign") if e.source == "sysmon" and e.event_id == 5]
        self.assertEqual(terminations, [])

    def test_single_scenario_run(self):
        result = run_scenario("service_only")
        self.assertTrue(result.ok)
        self.assertIn("BYOVD-002", result.fired)


if __name__ == "__main__":
    unittest.main()
