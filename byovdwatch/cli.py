"""Command line interface.

    python3 -m byovdwatch demo
    python3 -m byovdwatch scan data/samples/systemkiller_incident.jsonl
    python3 -m byovdwatch harness
    python3 -m byovdwatch simulate --scenario slow_burn --out slow.jsonl
    python3 -m byovdwatch rules
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .harness import matrix_to_dict, render_matrix, run_matrix
from .ingest import IngestError, load_events
from .report import render
from .rules import RULES, Engine
from .score import verdict
from .simulate import SCENARIO_NOTES, SCENARIOS, simulate

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_THRESHOLD = 3

SEVERITY_ORDER = ("low", "medium", "high", "critical")


def _write(text: str, out: str | None) -> None:
    if out:
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(text if text.endswith("\n") else text + "\n")
    else:
        print(text)


def _threshold_hit(analysis, threshold: str) -> bool:
    if threshold == "none":
        return False
    floor = SEVERITY_ORDER.index(threshold)
    return any(SEVERITY_ORDER.index(item.severity) >= floor for item in analysis.findings)


def cmd_scan(args) -> int:
    events = load_events(args.files)
    analysis = Engine().analyse(events)
    report = render(analysis, args.format, version=__version__)
    _write(report, args.out)
    if _threshold_hit(analysis, args.fail_on):
        return EXIT_THRESHOLD
    return EXIT_OK


def cmd_simulate(args) -> int:
    events = simulate(args.scenario)
    payload = [
        {
            "ts": event.ts.isoformat(),
            "host": event.host,
            "source": event.source,
            "event_id": event.event_id,
            **{key: value for key, value in event.fields.items() if value != ""},
        }
        for event in events
    ]
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            for row in payload:
                handle.write(json.dumps(row) + "\n")
        print(f"{len(payload)} events written to {args.out}")
    else:
        for row in payload:
            print(json.dumps(row))
    return EXIT_OK


def cmd_harness(args) -> int:
    results = run_matrix()
    if args.json:
        print(json.dumps(matrix_to_dict(results), indent=2))
    else:
        print(render_matrix(results, verbose=args.verbose))
    return EXIT_OK if all(result.ok for result in results) else EXIT_FAILED


def cmd_rules(args) -> int:
    if args.json:
        print(json.dumps([
            {
                "id": rule.id,
                "name": rule.name,
                "stage": rule.stage,
                "mitre": list(rule.mitre),
                "weight": rule.weight,
                "baseline_severity": rule.severity,
                "description": rule.description,
            }
            for rule in RULES
        ], indent=2))
        return EXIT_OK
    width = max(len(rule.name) for rule in RULES)
    print(f"{'ID':<10}{'stage':<10}{'sev':<10}{'MITRE':<26}name")
    for rule in RULES:
        print(f"{rule.id:<10}{rule.stage:<10}{rule.severity:<10}{', '.join(rule.mitre):<26}{rule.name}")
    print()
    print(f"{len(RULES)} rules. Severity is derived from the score a finding ends up with;")
    print("the weights above are the baseline before context adjustments.")
    return EXIT_OK


def cmd_demo(args) -> int:
    results = run_matrix()
    print(render_matrix(results, verbose=True))
    print()
    events = simulate("systemkiller")
    analysis = Engine().analyse(events)
    print(render(analysis, "text", version=__version__))
    return EXIT_OK if all(result.ok for result in results) else EXIT_FAILED


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="byovdwatch",
        description="Detect signed-driver (BYOVD) attacks that kill security tooling, "
                    "and prove the detections work against synthetic timelines.",
    )
    parser.add_argument("--version", action="version", version=f"byovdwatch {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="analyse Windows event logs (JSON or JSON Lines)")
    scan.add_argument("files", nargs="+", help="log files to read")
    scan.add_argument("--format", default="text", choices=("text", "json", "markdown", "sarif"),
                      help="report format (default: text)")
    scan.add_argument("--out", help="write the report to this file instead of stdout")
    scan.add_argument("--fail-on", default="none",
                      choices=("none", "low", "medium", "high", "critical"),
                      help="exit 3 if a finding at or above this severity exists (for CI gates)")
    scan.set_defaults(func=cmd_scan)

    sim = sub.add_parser("simulate", help="write a synthetic event timeline")
    sim.add_argument("--scenario", required=True, choices=sorted(SCENARIOS),
                     help="which timeline to generate")
    sim.add_argument("--out", help="write JSON Lines here instead of stdout")
    sim.set_defaults(func=cmd_simulate)

    harness = sub.add_parser("harness", help="run every scenario and check the detections")
    harness.add_argument("--json", action="store_true", help="machine-readable matrix")
    harness.add_argument("--verbose", action="store_true", help="print each scenario's note")
    harness.set_defaults(func=cmd_harness)

    rules = sub.add_parser("rules", help="list the detection rules")
    rules.add_argument("--json", action="store_true", help="machine-readable rule list")
    rules.set_defaults(func=cmd_rules)

    demo = sub.add_parser("demo", help="harness matrix plus a full report for the attack timeline")
    demo.set_defaults(func=cmd_demo)
    return parser


def main(argv: list | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except IngestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
