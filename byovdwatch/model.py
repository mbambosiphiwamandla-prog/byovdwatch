"""Core data structures: events, rules and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
from typing import Any

SOURCE_ALIASES = {
    "sysmon": "sysmon",
    "microsoft-windows-sysmon/operational": "sysmon",
    "security": "security",
    "security.evtx": "security",
    "microsoft-windows-security-auditing": "security",
    "system": "system",
    "system.evtx": "system",
    "defender": "defender",
    "microsoft-windows-windows defender/operational": "defender",
}

_TS_FALLBACK_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
)


def normalise_source(value: Any) -> str:
    """Map a log channel name onto one of our four source labels."""
    text = str(value or "").strip().lower()
    if not text:
        return "unknown"
    if text in SOURCE_ALIASES:
        return SOURCE_ALIASES[text]
    if "sysmon" in text:
        return "sysmon"
    if "defender" in text:
        return "defender"
    if "security" in text:
        return "security"
    if "system" in text:
        return "system"
    return "unknown"


def parse_timestamp(value: Any) -> datetime:
    """Parse the timestamp formats Windows log exports actually use.

    Always returns a timezone-aware UTC datetime so correlation windows are
    never off by the offset of whoever exported the log.
    """
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value or "").strip()
        if not text:
            raise ValueError("empty timestamp")
        text = text.replace(" UTC", "+00:00")
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            for fmt in _TS_FALLBACK_FORMATS:
                try:
                    moment = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            else:
                raise ValueError(f"unrecognised timestamp: {value!r}")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


@dataclass(frozen=True)
class Event:
    """One normalised Windows log record."""

    ts: datetime
    host: str
    source: str
    event_id: int
    fields: dict = field(default_factory=dict)
    _lower: dict = field(default_factory=dict, compare=False, repr=False)

    def __post_init__(self) -> None:
        lower: dict = {}
        for key, value in self.fields.items():
            if value is None:
                continue
            lower[str(key).lower()] = value
        object.__setattr__(self, "_lower", lower)

    def get(self, *names: str, default: str = "") -> str:
        """Read a field by any of several names, case-insensitively."""
        for name in names:
            value = self._lower.get(name.lower())
            if value is not None and str(value) != "":
                return str(value)
        return default

    def basename(self, *names: str) -> str:
        path = self.get(*names)
        if not path:
            return ""
        return re.split(r"[\\/]", path.rstrip("\\/"))[-1]

    @property
    def record(self) -> str:
        return self.get("RecordID", "RecordId", "record_id")

    @property
    def label(self) -> str:
        return f"{self.host} {self.source}:{self.event_id}"


@dataclass
class Rule:
    """A detection rule's metadata. The logic lives in rules.py."""

    id: str
    name: str
    stage: str
    mitre: tuple
    weight: int
    description: str

    @property
    def severity(self) -> str:
        return severity_for(self.weight)


@dataclass
class Finding:
    """One rule hit on one host."""

    rule: Rule
    host: str
    score: int
    evidence: list
    ts_start: datetime
    ts_end: datetime
    count: int = 1

    @property
    def severity(self) -> str:
        return severity_for(self.score)

    @property
    def mitre(self) -> str:
        return ", ".join(self.rule.mitre)

    @property
    def duration_seconds(self) -> float:
        return max(0.0, (self.ts_end - self.ts_start).total_seconds())

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule.id,
            "rule_name": self.rule.name,
            "stage": self.rule.stage,
            "severity": self.severity,
            "score": self.score,
            "host": self.host,
            "mitre": list(self.rule.mitre),
            "count": self.count,
            "first_seen": self.ts_start.isoformat(),
            "last_seen": self.ts_end.isoformat(),
            "evidence": list(self.evidence),
        }


def severity_for(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def finding(rule: Rule, score: int, evidence: list, first: datetime,
            last: datetime | None = None, count: int = 1) -> Finding:
    """Build a finding. The engine fills in the host."""
    capped = max(0, min(100, int(score)))
    return Finding(
        rule=rule,
        host="",
        score=capped,
        evidence=list(evidence),
        ts_start=first,
        ts_end=last or first,
        count=count,
    )
