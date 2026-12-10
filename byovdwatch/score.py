"""Scoring and the analysis container.

A finding's score starts at its rule's weight and moves with context: a driver
in a temp folder scores higher than the same driver in System32, and a burst
scores higher than a single kill. Severity is derived from the score so the
same scale is used everywhere.

The host score adds a small bonus for each kill-chain stage that produced a
finding: staging, service install, driver load, tamper and the correlated
chain. A host with one finding in one stage is a lead. A host with findings
across five stages is a ransomware precursor.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .model import Event, Finding, severity_for

STAGES = ("staging", "service", "driver", "tamper", "chain")
STAGE_LABELS = {
    "staging": "driver staged",
    "service": "kernel service installed",
    "driver": "driver loaded",
    "tamper": "security tooling tampered",
    "chain": "chain correlated",
}
VERDICTS = (
    (85, "critical"),
    (60, "high"),
    (30, "medium"),
    (1, "low"),
    (0, "clean"),
)


def incident_score(findings: Iterable[Finding]) -> int:
    """0-100 for a set of findings from one host (or one batch)."""
    items = list(findings)
    if not items:
        return 0
    top = max(f.score for f in items)
    stages = len({f.rule.stage for f in items})
    return min(100, top + 5 * (stages - 1))


def verdict(score: int) -> str:
    for threshold, label in VERDICTS:
        if score >= threshold:
            return label
    return "clean"


@dataclass
class Analysis:
    events: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    hosts: list = field(default_factory=list)

    @property
    def score(self) -> int:
        return incident_score(self.findings)

    @property
    def verdict(self) -> str:
        return verdict(self.score)

    def findings_for(self, host: str) -> list:
        return [f for f in self.findings if f.host == host]

    def score_for(self, host: str) -> int:
        return incident_score(self.findings_for(host))

    def verdict_for(self, host: str) -> str:
        return verdict(self.score_for(host))

    def events_for(self, host: str) -> list:
        return [e for e in self.events if e.host == host]

    def stages_covered(self) -> list:
        present = {f.rule.stage for f in self.findings}
        return [stage for stage in STAGES if stage in present]

    def rules_fired(self) -> list:
        return sorted({f.rule.id for f in self.findings})

    def severity_counts(self) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in self.findings:
            counts[item.severity] = counts.get(item.severity, 0) + 1
        return counts

    def to_dict(self, *, tool_version: str = "") -> dict:
        return {
            "tool": "byovdwatch",
            "version": tool_version,
            "events": len(self.events),
            "hosts": list(self.hosts),
            "incident_score": self.score,
            "verdict": self.verdict,
            "stages_covered": self.stages_covered(),
            "rules_fired": self.rules_fired(),
            "severity_counts": self.severity_counts(),
            "host_scores": {host: self.score_for(host) for host in self.hosts},
            "findings": [f.to_dict() for f in self.findings],
        }


def host_events(events: Iterable[Event]) -> dict:
    grouped: dict = {}
    for event in events:
        grouped.setdefault(event.host, []).append(event)
    for items in grouped.values():
        items.sort(key=lambda e: (e.ts, e.event_id))
    return grouped
