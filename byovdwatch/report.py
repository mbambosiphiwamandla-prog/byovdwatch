"""Report builders: text, Markdown, JSON and SARIF."""

from __future__ import annotations

import json

from .model import severity_for
from .score import STAGE_LABELS, Analysis

TOOL_NAME = "BYOVDWatch"
REPO_URL = "https://github.com/mbambosiphiwamandla-prog/byovdwatch"

_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "none": "note"}


def _clock(moment) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%SZ")


def render_text(analysis: Analysis, *, version: str = "") -> str:
    header = f"{TOOL_NAME} {version}".strip()
    lines = [
        header,
        f"{len(analysis.hosts)} host(s), {len(analysis.events)} events, "
        f"{len(analysis.findings)} finding(s)",
        "",
    ]
    if not analysis.findings:
        lines.append("No findings. No driver-tampering behaviour in this log.")
        return "\n".join(lines)

    for host in analysis.hosts:
        host_findings = analysis.findings_for(host)
        if not host_findings:
            continue
        lines.append(
            f"HOST {host}  score {analysis.score_for(host)}/100  verdict {analysis.verdict_for(host)}"
        )
        for item in host_findings:
            lines.append(
                f"  {item.severity.upper():<8} {item.rule.id}  {item.rule.name}  "
                f"[{item.mitre}]"
            )
            for detail in item.evidence:
                lines.append(f"      - {detail}")
            if item.count > 1:
                lines.append(f"      - {item.count} matching events")
            lines.append("")
        lines.append("")

    stages = analysis.stages_covered()
    lines.append(
        f"SUMMARY  rules fired {len(analysis.rules_fired())}  "
        f"stages covered {len(stages)}/5 ({', '.join(stages) if stages else 'none'})"
    )
    counts = analysis.severity_counts()
    lines.append(
        "  severities: " + ", ".join(f"{name} {count}" for name, count in counts.items() if count)
    )
    return "\n".join(lines)


def render_markdown(analysis: Analysis, *, version: str = "") -> str:
    lines = [
        f"# {TOOL_NAME} report",
        "",
        f"{len(analysis.events)} events from {len(analysis.hosts)} host(s), "
        f"{len(analysis.findings)} findings. Incident score "
        f"**{analysis.score}/100** ({analysis.verdict}).",
        "",
    ]
    if not analysis.findings:
        lines.append("No findings.")
        return "\n".join(lines)

    lines += [
        "| Host | Score | Rule | Stage | Severity | MITRE | First seen |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in analysis.findings:
        lines.append(
            f"| {item.host} | {analysis.score_for(item.host)} | {item.rule.id} {item.rule.name} "
            f"| {item.rule.stage} | {item.severity} | {item.mitre} | {_clock(item.ts_start)} |"
        )

    lines += ["", "## Evidence", ""]
    for item in analysis.findings:
        lines.append(f"### {item.rule.id} {item.rule.name} on {item.host}")
        lines.append("")
        for detail in item.evidence:
            lines.append(f"- {detail}")
        lines.append("")

    lines += [
        "## Kill-chain coverage",
        "",
        *[
            f"- {stage}: {'covered' if stage in analysis.stages_covered() else 'no finding'}"
            for stage in STAGE_LABELS
        ],
        "",
    ]
    return "\n".join(lines)


def render_json(analysis: Analysis, *, version: str = "") -> str:
    return json.dumps(analysis.to_dict(tool_version=version), indent=2)


def render_sarif(analysis: Analysis, *, version: str = "") -> str:
    fired = {}
    for item in analysis.findings:
        fired.setdefault(item.rule.id, item.rule)
    rule_list = [fired[key] for key in sorted(fired)]
    index = {rule.id: position for position, rule in enumerate(rule_list)}

    results = []
    for item in analysis.findings:
        results.append({
            "ruleId": item.rule.id,
            "ruleIndex": index[item.rule.id],
            "level": _LEVELS.get(item.severity, "note"),
            "message": {
                "text": f"{item.rule.name} on {item.host}: " + "; ".join(item.evidence),
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": item.host},
                    "region": {"startLine": 1},
                },
            }],
            "properties": {
                "host": item.host,
                "score": item.score,
                "severity": item.severity,
                "stage": item.rule.stage,
                "mitre": list(item.rule.mitre),
                "firstSeen": item.ts_start.isoformat(),
                "lastSeen": item.ts_end.isoformat(),
                "eventCount": item.count,
            },
        })

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": version,
                    "informationUri": REPO_URL,
                    "rules": [
                        {
                            "id": rule.id,
                            "name": rule.name.replace(" ", ""),
                            "shortDescription": {"text": rule.name},
                            "fullDescription": {"text": rule.description},
                            "properties": {
                                "tags": ["security", "windows", "driver", *rule.mitre],
                                "stage": rule.stage,
                                "baselineSeverity": severity_for(rule.weight),
                            },
                        }
                        for rule in rule_list
                    ],
                },
            },
            "results": results,
            "properties": {
                "incidentScore": analysis.score,
                "verdict": analysis.verdict,
                "stagesCovered": analysis.stages_covered(),
            },
        }],
    }
    return json.dumps(document, indent=2)


RENDERERS = {
    "text": render_text,
    "markdown": render_markdown,
    "md": render_markdown,
    "json": render_json,
    "sarif": render_sarif,
}


def render(analysis: Analysis, fmt: str = "text", *, version: str = "") -> str:
    try:
        renderer = RENDERERS[fmt.lower()]
    except KeyError:
        raise ValueError(f"unknown report format: {fmt}") from None
    return renderer(analysis, version=version)
