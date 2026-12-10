"""Detection validation: run every scenario and check the rules behaved.

This is the part that turns twelve rules into evidence. Each scenario carries
what must fire and what must stay quiet. A rule that goes quiet where it should
have fired, or fires on the quiet day, is a failure with a non-zero exit code.

The mutations are not there to be passed. They are there to show, honestly,
where the detections stop working.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .rules import RULES, Engine
from .score import Analysis, verdict
from .simulate import SCENARIO_NOTES, SCENARIOS, simulate

ALL_RULES = {rule.id for rule in RULES}

EXPECTATIONS = {
    "benign": {
        "must_fire": set(),
        "must_not_fire": set(ALL_RULES),
        "note": "A signed driver installed from the driver store must not alert.",
    },
    "systemkiller": {
        "must_fire": {
            "BYOVD-001", "BYOVD-002", "BYOVD-003", "BYOVD-005", "BYOVD-006",
            "BYOVD-007", "BYOVD-008", "BYOVD-009", "BYOVD-010", "BYOVD-011",
            "BYOVD-012",
        },
        "must_not_fire": {"BYOVD-004"},
        "note": "Every stage of the reported attack should produce a finding.",
    },
    "slow_burn": {
        "must_fire": {"BYOVD-001", "BYOVD-002", "BYOVD-003", "BYOVD-005",
                      "BYOVD-006", "BYOVD-011"},
        "must_not_fire": {"BYOVD-004", "BYOVD-007", "BYOVD-008", "BYOVD-012"},
        "note": "Kills two hours apart: burst, loop and chain rules miss by design. "
                "The staged driver and its hash are the backstop.",
    },
    "renamed_driver": {
        "must_fire": {"BYOVD-005", "BYOVD-006", "BYOVD-007", "BYOVD-008", "BYOVD-012"},
        "must_not_fire": {"BYOVD-001", "BYOVD-002", "BYOVD-003", "BYOVD-004",
                          "BYOVD-009", "BYOVD-010", "BYOVD-011"},
        "note": "Driver in System32\\drivers defeats the path rules. The published hash and "
                "the kill burst carry the detection.",
    },
    "service_only": {
        "must_fire": {"BYOVD-001", "BYOVD-002", "BYOVD-003", "BYOVD-005", "BYOVD-011"},
        "must_not_fire": {"BYOVD-004", "BYOVD-006", "BYOVD-007", "BYOVD-008",
                          "BYOVD-009", "BYOVD-010", "BYOVD-012"},
        "note": "Caught before the first kill, which is the point of watching the driver load.",
    },
    "two_kills": {
        "must_fire": {"BYOVD-001", "BYOVD-002", "BYOVD-003", "BYOVD-005", "BYOVD-006"},
        "must_not_fire": {"BYOVD-004", "BYOVD-007", "BYOVD-008", "BYOVD-012"},
        "note": "Two kills stay under every threshold. Single-kill findings are the only "
                "tamper signal, so tune the burst threshold to your estate.",
    },
}


@dataclass
class ScenarioResult:
    name: str
    fired: set
    must_fire: set
    must_not_fire: set
    score: int
    verdict: str
    events: int
    findings: list = field(default_factory=list)
    note: str = ""

    @property
    def missed(self) -> set:
        return set(self.must_fire) - set(self.fired)

    @property
    def unexpected(self) -> set:
        return set(self.fired) & set(self.must_not_fire)

    @property
    def ok(self) -> bool:
        return not self.missed and not self.unexpected


def run_scenario(name: str, engine: Engine | None = None) -> ScenarioResult:
    expectation = EXPECTATIONS[name]
    events = simulate(name)
    analysis: Analysis = (engine or Engine()).analyse(events)
    return ScenarioResult(
        name=name,
        fired=set(analysis.rules_fired()),
        must_fire=set(expectation["must_fire"]),
        must_not_fire=set(expectation["must_not_fire"]),
        score=analysis.score,
        verdict=verdict(analysis.score),
        events=len(events),
        findings=analysis.findings,
        note=expectation.get("note", ""),
    )


def run_matrix(engine: Engine | None = None) -> list:
    return [run_scenario(name, engine) for name in SCENARIOS]


def render_matrix(results: list, *, verbose: bool = False) -> str:
    lines = [
        "DETECTION VALIDATION MATRIX",
        "",
        f"{'scenario':<16}{'events':>7}{'score':>7}  {'verdict':<9}"
        f"{'fired':>7}{'missed':>8}{'unexpected':>12}  result",
    ]
    for result in results:
        lines.append(
            f"{result.name:<16}{result.events:>7}{result.score:>7}  {result.verdict:<9}"
            f"{len(result.fired):>7}{len(result.missed):>8}{len(result.unexpected):>12}  "
            f"{'PASS' if result.ok else 'FAIL'}"
        )
        if not result.ok:
            if result.missed:
                lines.append(f"    missed: {', '.join(sorted(result.missed))}")
            if result.unexpected:
                lines.append(f"    unexpected: {', '.join(sorted(result.unexpected))}")
        if verbose and result.note:
            lines.append(f"    note: {result.note}")

    quiet_on_purpose = [
        (result.name, sorted(result.must_not_fire))
        for result in results
        if result.must_not_fire and result.name not in ("benign", "systemkiller")
    ]
    if quiet_on_purpose:
        lines += ["", "KNOWN BLIND SPOTS (documented, not failures)"]
        for name, rules in quiet_on_purpose:
            lines.append(f"  {name}: {', '.join(rules)} stay quiet by design - {SCENARIO_NOTES[name]}")

    passed = sum(1 for result in results if result.ok)
    lines += ["", f"{passed}/{len(results)} scenarios behaved as documented."]
    return "\n".join(lines)


def matrix_to_dict(results: list) -> dict:
    return {
        "scenarios": [
            {
                "name": result.name,
                "events": result.events,
                "score": result.score,
                "verdict": result.verdict,
                "fired": sorted(result.fired),
                "must_fire": sorted(result.must_fire),
                "must_not_fire": sorted(result.must_not_fire),
                "missed": sorted(result.missed),
                "unexpected": sorted(result.unexpected),
                "ok": result.ok,
                "note": result.note,
            }
            for result in results
        ],
        "passed": sum(1 for result in results if result.ok),
        "total": len(results),
        "ok": all(result.ok for result in results),
    }
