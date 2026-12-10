"""The twelve detections and the engine that runs them.

Each rule is a function over one host's events, sorted by time. Rules only
read what the log actually contains: no signature is trusted as a safety
signal, and a valid Microsoft signature on a driver loaded out of a temp
folder is treated as more interesting, not less.
"""

from __future__ import annotations

from datetime import timedelta
import re
from typing import Callable

from .indicators import (
    KNOWN_SHA256,
    SECURITY_PROCESSES,
    is_known_killer,
    is_system_driver_path,
    is_writable_path,
    looks_like_security_service,
    security_vendor,
    sha256_from_hashes,
)
from .model import Event, Finding, Rule, finding
from .score import Analysis, host_events

RULES = [
    Rule(
        id="BYOVD-001",
        name="Driver staged in a writable folder",
        stage="staging",
        mitre=("T1105", "T1543.003"),
        weight=30,
        description="A .sys file was written into a user-writable folder such as "
                    "C:\\Windows\\Temp. BYOVD tools carry an encrypted driver and drop it "
                    "right before loading it.",
    ),
    Rule(
        id="BYOVD-002",
        name="Kernel-mode driver service installed",
        stage="service",
        mitre=("T1543.003",),
        weight=60,
        description="A new kernel-mode service was created whose driver image sits "
                    "outside the Windows driver store. Every BYOVD killer has to register "
                    "one, so this fires even when the driver itself is unknown.",
    ),
    Rule(
        id="BYOVD-003",
        name="Driver loaded from outside the driver store",
        stage="driver",
        mitre=("T1014", "T1543.003"),
        weight=55,
        description="A driver was loaded from a path Windows does not keep drivers in. "
                    "Fires whether or not the signature is valid: a stolen Microsoft "
                    "signature is the normal case for BYOVD.",
    ),
    Rule(
        id="BYOVD-004",
        name="Driver with an invalid or missing signature",
        stage="driver",
        mitre=("T1014", "T1553.006"),
        weight=60,
        description="The driver's signature is unsigned, revoked or unverifiable.",
    ),
    Rule(
        id="BYOVD-005",
        name="Published indicator hash on a driver or killer",
        stage="driver",
        mitre=("T1105", "T1014"),
        weight=90,
        description="The SHA-256 matches a hash published for the SystemKiller campaign "
                    "(KSLDriver.sys or the killer binaries).",
    ),
    Rule(
        id="BYOVD-006",
        name="Security product process terminated",
        stage="tamper",
        mitre=("T1562.001",),
        weight=45,
        description="A process belonging to an endpoint security product stopped. Common "
                    "during an upgrade, so on its own this is a lead, not a verdict.",
    ),
    Rule(
        id="BYOVD-007",
        name="Burst of security processes killed inside a minute",
        stage="tamper",
        mitre=("T1562.001",),
        weight=80,
        description="Three or more different security products stopped within 60 seconds. "
                    "Upgrades do not do this.",
    ),
    Rule(
        id="BYOVD-008",
        name="Repeating kill loop",
        stage="tamper",
        mitre=("T1562.001",),
        weight=85,
        description="Six or more security process terminations with a median gap of 15 "
                    "seconds or less: the killer is looping to stop them restarting.",
    ),
    Rule(
        id="BYOVD-009",
        name="Security service set to disabled",
        stage="tamper",
        mitre=("T1562.001", "T1543.003"),
        weight=65,
        description="A security service was disabled through sc/net/PowerShell or the "
                    "service Start registry value.",
    ),
    Rule(
        id="BYOVD-010",
        name="Antivirus exclusion added",
        stage="tamper",
        mitre=("T1562.001",),
        weight=55,
        description="An exclusion was added to Microsoft Defender through "
                    "Add-MpPreference or the Exclusions registry key.",
    ),
    Rule(
        id="BYOVD-011",
        name="LocalAccountTokenFilterPolicy enabled",
        stage="tamper",
        mitre=("T1562.001", "T1078"),
        weight=35,
        description="The registry value that lets a remote local admin use a full token "
                    "was switched on. Emperador operators set it across hosts.",
    ),
    Rule(
        id="BYOVD-012",
        name="Signed-driver AV-killer chain",
        stage="chain",
        mitre=("T1562.001", "T1543.003", "T1014"),
        weight=95,
        description="A driver loaded from an unexpected path or a known-bad hash, then "
                    "three or more security processes died within 15 minutes. This is the "
                    "SystemKiller pattern end to end.",
    ),
]

RULES_BY_ID = {rule.id: rule for rule in RULES}

KILL_WINDOW = timedelta(seconds=60)
CHAIN_WINDOW = timedelta(minutes=15)
LOOP_GAP = timedelta(seconds=15)


def _terminations(events: list) -> list:
    """(event, process basename, vendor) for every security process stop."""
    out = []
    for event in events:
        name = ""
        if event.source == "sysmon" and event.event_id == 5:
            name = event.basename("Image")
        elif event.source == "security" and event.event_id in (4689, 4688):
            if event.event_id != 4689:
                continue
            name = event.basename("ProcessName", "Image")
        if not name:
            continue
        vendor = security_vendor(name)
        if vendor:
            out.append((event, name, vendor))
    return out


def _driver_loads(events: list) -> list:
    return [e for e in events if e.source == "sysmon" and e.event_id == 6 and e.get("ImageLoaded")]


def _driver_service_installs(events: list) -> list:
    out = []
    for event in events:
        if event.source == "system" and event.event_id == 7045:
            out.append(event)
        elif event.source == "security" and event.event_id == 4697:
            out.append(event)
    return out


def rule_001(rule: Rule, events: list) -> list:
    out = []
    for event in events:
        if event.source != "sysmon" or event.event_id != 11:
            continue
        target = event.get("TargetFilename", "TargetFileName")
        if not target.lower().endswith(".sys"):
            continue
        if not is_writable_path(target):
            continue
        score = rule.weight
        name = event.basename("TargetFilename", "TargetFileName")
        detail = f"{name} written to {target}"
        writer = event.get("Image")
        if writer:
            detail += f" by {writer}"
        if is_known_killer(name):
            score += 40
            detail += " (name matches a published SystemKiller component)"
        out.append(finding(rule, score, [detail], event.ts))
    return out


def rule_002(rule: Rule, events: list) -> list:
    out = []
    for event in _driver_service_installs(events):
        service_type = event.get("ServiceType")
        image = event.get("ImagePath", "ServiceFileName", "Image")
        kernel = "kernel" in service_type.lower() or image.lower().endswith(".sys")
        if not kernel:
            continue
        name = event.get("ServiceName", "Service")
        known = is_known_killer(name) or is_known_killer(event.basename("ImagePath", "ServiceFileName"))
        if is_system_driver_path(image) and not known:
            # A driver installed out of the driver store is an ordinary product
            # install. Copies into system paths are caught by the hash and
            # behaviour rules instead, so this rule stays quiet here.
            continue
        score = rule.weight
        details = [f"service {name!r} installed with image {image or 'unknown'}"]
        if not service_type:
            details.append("service type missing; treated as kernel because the image is a .sys file")
        if known:
            score = 85
            details.append("service name matches a published SystemKiller component")
        if is_writable_path(image):
            score += 10
            details.append("driver image sits in a user-writable folder")
        out.append(finding(rule, score, details, event.ts))
    return out


def rule_003(rule: Rule, events: list) -> list:
    out = []
    for event in _driver_loads(events):
        loaded = event.get("ImageLoaded")
        if is_system_driver_path(loaded):
            continue
        score = rule.weight
        details = [f"{event.basename('ImageLoaded')} loaded from {loaded}"]
        if is_writable_path(loaded):
            score += 15
            details.append("loaded from a user-writable folder")
        status = event.get("SignatureStatus").strip().lower()
        if status in ("valid", "valid signature", "verified"):
            score += 5
            details.append("signature is valid, which is exactly why path and behaviour carry the detection")
        out.append(finding(rule, score, details, event.ts))
    return out


def rule_004(rule: Rule, events: list) -> list:
    out = []
    for event in _driver_loads(events):
        status = event.get("SignatureStatus").strip().lower()
        signed = event.get("Signed").strip().lower()
        invalid = bool(status) and status not in ("valid", "valid signature", "verified", "trusted")
        unsigned = signed in ("false", "no", "0")
        if not (invalid or unsigned):
            continue
        details = [f"{event.basename('ImageLoaded')} at {event.get('ImageLoaded')}"]
        if status:
            details.append(f"signature status: {status}")
        if unsigned:
            details.append("reported as unsigned")
        out.append(finding(rule, rule.weight, details, event.ts))
    return out


def rule_005(rule: Rule, events: list) -> list:
    """One finding per matched hash, not one per event."""
    hits: dict = {}
    for event in events:
        if event.source != "sysmon" or event.event_id not in (1, 6, 11):
            continue
        sha = sha256_from_hashes(event.get("Hashes"))
        if not sha or sha not in KNOWN_SHA256:
            continue
        if event.event_id == 6:
            target = event.get("ImageLoaded")
        elif event.event_id == 11:
            target = event.get("TargetFilename", "TargetFileName")
        else:
            target = event.get("Image")
        entry = hits.setdefault(sha, {"first": event.ts, "last": event.ts, "count": 0, "paths": []})
        entry["first"] = min(entry["first"], event.ts)
        entry["last"] = max(entry["last"], event.ts)
        entry["count"] += 1
        if target and target not in entry["paths"]:
            entry["paths"].append(target)
    out = []
    for sha, entry in hits.items():
        details = [
            f"SHA256 {sha} matched: {KNOWN_SHA256[sha]}",
            "observed at " + ", ".join(entry["paths"][:4]),
        ]
        out.append(finding(rule, rule.weight, details, entry["first"], entry["last"], count=entry["count"]))
    return out


def rule_006(rule: Rule, events: list) -> list:
    out = []
    for event, name, vendor in _terminations(events):
        out.append(finding(rule, rule.weight, [f"{name} ({vendor}) terminated"], event.ts))
    return out


def rule_007(rule: Rule, events: list) -> list:
    kills = _terminations(events)
    best = None
    for index, (start, _, _) in enumerate(kills):
        window = [item for item in kills[index:] if item[0].ts - start.ts <= KILL_WINDOW]
        names = {item[1].lower() for item in window}
        if len(names) >= 3 and (best is None or len(names) > len(best["names"])):
            best = {"start": start.ts, "end": window[-1][0].ts, "names": names, "window": window}
    if not best:
        return []
    score = min(100, rule.weight + 5 * (len(best["names"]) - 3))
    vendors = sorted({item[2] for item in best["window"]})
    details = [
        f"{len(best['names'])} security processes terminated in "
        f"{int((best['end'] - best['start']).total_seconds())}s starting {best['start'].isoformat()}",
        "products: " + ", ".join(vendors),
    ]
    return [finding(rule, score, details, best["start"], best["end"], count=len(best["window"]))]


def rule_008(rule: Rule, events: list) -> list:
    kills = sorted(_terminations(events), key=lambda item: item[0].ts)
    if len(kills) < 6:
        return []
    times = [item[0].ts for item in kills]
    gaps = [(later - earlier) for earlier, later in zip(times, times[1:])]
    quick = [gap for gap in gaps if gap <= LOOP_GAP]
    if len(quick) < 5 or len(quick) / len(gaps) < 0.8:
        return []
    ordered = sorted(gap.total_seconds() for gap in gaps)
    median = ordered[len(ordered) // 2]
    details = [
        f"{len(kills)} security process terminations, median gap {median:.1f}s",
        f"first {times[0].isoformat()}, last {times[-1].isoformat()}",
        "consistent with a killer looping to stop processes restarting",
    ]
    return [finding(rule, rule.weight, details, times[0], times[-1], count=len(kills))]


_SC_DISABLE = re.compile(r"sc(?:\.exe)?\s+config\s+(\S+)\s+start\s*=\s*disabled", re.IGNORECASE)
_NET_STOP = re.compile(r"net(?:\.exe)?\s+stop\s+(\S+)", re.IGNORECASE)
_SET_SERVICE = re.compile(
    r"set-service\s+(?:-name\s+)?(\S+).{0,80}?-startuptype\s+disabled", re.IGNORECASE | re.DOTALL
)
_SERVICE_START_KEY = re.compile(r"\\services\\([^\\]+)\\start$", re.IGNORECASE)


def _command_line(event: Event) -> str:
    if event.source == "sysmon" and event.event_id == 1:
        return event.get("CommandLine")
    if event.source == "security" and event.event_id == 4688:
        return event.get("CommandLine", "ProcessCommandLine")
    return ""


def rule_009(rule: Rule, events: list) -> list:
    out = []
    for event in events:
        command = _command_line(event)
        if command:
            for pattern in (_SC_DISABLE, _NET_STOP, _SET_SERVICE):
                for match in pattern.finditer(command):
                    target = match.group(1)
                    vendor = looks_like_security_service(target)
                    if vendor:
                        out.append(finding(
                            rule,
                            rule.weight,
                            [f"security service {target!r} disabled ({vendor})", f"command: {command}"],
                            event.ts,
                        ))
                        break
                else:
                    continue
                break
        if event.source == "sysmon" and event.event_id == 13:
            target = event.get("TargetObject")
            details = event.get("Details", "NewValue").strip()
            match = _SERVICE_START_KEY.search(target)
            if match and details in ("4", "0x4", "0x00000004"):
                vendor = looks_like_security_service(match.group(1))
                if vendor:
                    out.append(finding(
                        rule,
                        rule.weight,
                        [f"service {match.group(1)!r} Start value set to 4 (disabled) in the registry ({vendor})",
                         f"key: {target}"],
                        event.ts,
                    ))
    return out


def rule_010(rule: Rule, events: list) -> list:
    out = []
    for event in events:
        command = _command_line(event)
        low = command.lower()
        if low and "add-mppreference" in low and (
            "exclusionpath" in low or "exclusionprocess" in low or "exclusionextension" in low
        ):
            out.append(finding(
                rule, rule.weight,
                ["Microsoft Defender exclusion added from the command line", f"command: {command}"],
                event.ts,
            ))
            continue
        if event.source == "sysmon" and event.event_id in (12, 13):
            target = event.get("TargetObject")
            if "windows defender\\exclusions" in target.lower():
                out.append(finding(
                    rule, rule.weight,
                    ["Microsoft Defender exclusion written to the registry", f"key: {target}"],
                    event.ts,
                ))
    return out


def rule_011(rule: Rule, events: list) -> list:
    out = []
    for event in events:
        if event.source != "sysmon" or event.event_id != 13:
            continue
        target = event.get("TargetObject")
        details = event.get("Details", "NewValue").strip()
        if not target.lower().endswith("localaccounttokenfilterpolicy"):
            continue
        if details not in ("1", "0x1", "0x00000001"):
            continue
        out.append(finding(
            rule, rule.weight,
            ["LocalAccountTokenFilterPolicy set to 1, enabling full-token remote admin",
             f"key: {target}"],
            event.ts,
        ))
    return out


def rule_012(rule: Rule, events: list) -> list:
    kills = _terminations(events)
    out = []
    for load in _driver_loads(events):
        loaded = load.get("ImageLoaded")
        sha = sha256_from_hashes(load.get("Hashes"))
        suspicious = (not is_system_driver_path(loaded)) or (sha in KNOWN_SHA256)
        if not suspicious:
            continue
        window = [
            item for item in kills
            if timedelta(0) <= (item[0].ts - load.ts) <= CHAIN_WINDOW
        ]
        names = {item[1].lower() for item in window}
        if len(names) < 3:
            continue
        vendors = sorted({item[2] for item in window})
        details = [
            f"{load.basename('ImageLoaded')} loaded from {loaded} at {load.ts.isoformat()}",
            f"{len(names)} security processes terminated within "
            f"{int((window[-1][0].ts - load.ts).total_seconds())}s of the load",
            "products: " + ", ".join(vendors),
        ]
        out.append(finding(rule, rule.weight, details, load.ts, window[-1][0].ts, count=len(window)))
    return out


EVALUATORS: dict = {
    "BYOVD-001": rule_001,
    "BYOVD-002": rule_002,
    "BYOVD-003": rule_003,
    "BYOVD-004": rule_004,
    "BYOVD-005": rule_005,
    "BYOVD-006": rule_006,
    "BYOVD-007": rule_007,
    "BYOVD-008": rule_008,
    "BYOVD-009": rule_009,
    "BYOVD-010": rule_010,
    "BYOVD-011": rule_011,
    "BYOVD-012": rule_012,
}


class Engine:
    """Runs every rule over every host and returns one Analysis."""

    def __init__(self, rules=None, evaluators: dict | None = None):
        self.rules = list(rules if rules is not None else RULES)
        self.evaluators: dict = dict(evaluators if evaluators is not None else EVALUATORS)

    def analyse(self, events: list) -> Analysis:
        grouped = host_events(events)
        findings: list = []
        for host in sorted(grouped):
            for rule in self.rules:
                evaluate: Callable | None = self.evaluators.get(rule.id)
                if evaluate is None:
                    continue
                for item in evaluate(rule, grouped[host]):
                    item.host = host
                    findings.append(item)
        findings.sort(key=lambda f: (-f.score, f.ts_start, f.rule.id))
        return Analysis(events=list(events), findings=findings, hosts=sorted(grouped))
