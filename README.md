# BYOVDWatch

> **Inspired by the Emperador ransomware crew's SystemKiller tool (December 2026).**
> SystemKiller carries a copy of `KSLDriver.sys`, a driver with a **genuine
> Microsoft signature** compiled in 2011, drops it into a temp folder, loads it
> as a kernel service called `SystemKiller`, and then kills security processes
> from **at least 30 vendors**, retrying every five seconds until the ransomware
> runs. Symantec found it in all three Emperador intrusions it investigated; the
> group has listed 63 victims since August.
> Sources:
> [BleepingComputer](https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/),
> [Symantec Threat Hunter Team](https://www.security.com/threat-intelligence/emperador-ransomware-pivots-affiliate).

Every driver in that attack was signed, and the signature was real. A
signature check would have passed it. **That is the whole reason this project
exists**: for a bring-your-own-vulnerable-driver attack, the useful signals are
where the driver came from, what it did seconds after loading, and how the
security processes died. Not who signed it.

## What it does

BYOVDWatch reads Windows event logs (Sysmon, Security, System) and runs twelve
detections across five stages of the attack:

1. **`scan`** - 12 rules, 0-100 risk score per finding, host score, kill-chain
   coverage, reports in text, JSON, Markdown and SARIF. `--fail-on critical`
   turns it into a CI gate.
2. **`harness`** - the part that makes it evidence rather than a folder of
   rules. It generates six synthetic event timelines (a quiet day, the full
   reported attack, and four mutations of it), runs the detections, and checks
   that every rule fired where it should and stayed quiet where it should not.
   The mutations are deliberate: they show which detections are load-bearing
   and which are easy to walk around.
3. **`simulate`** - write any of those timelines out as JSON Lines to test
   against your own SIEM or to tune thresholds.

Prior art, with credit: Sigma rules already exist for the specific
`KSLDriver.sys` hash, and Microsoft ships a vulnerable driver blocklist plus the
ASR rule "Block abuse of exploited vulnerable signed drivers". Those are good
controls, and they are hash and path specific. This project is about the
general case: any signed driver, loaded anywhere, followed by a kill loop.

## Quickstart

Python 3.10+. No dependencies, standard library only.

```bash
# Harness matrix, then a full report on the attack timeline
python3 -m byovdwatch demo

# Scan the sample incident
python3 -m byovdwatch scan data/samples/systemkiller_incident.jsonl

# Other report formats
python3 -m byovdwatch scan data/samples/systemkiller_incident.jsonl --format sarif --out incident.sarif
python3 -m byovdwatch scan data/samples/systemkiller_incident.jsonl --format markdown --out incident.md

# Gate a pipeline on high or worse
python3 -m byovdwatch scan incident.jsonl --fail-on high

# Generate a timeline, list the rules, run the tests
python3 -m byovdwatch simulate --scenario slow_burn --out slow.jsonl
python3 -m byovdwatch rules
python3 -m unittest discover -s tests -t .
```

## Sample output (real run on `data/samples/systemkiller_incident.jsonl`)

```
BYOVDWatch 1.0.0
1 host(s), 20 events, 21 finding(s)

HOST WS-JHB-014  score 100/100  verdict critical
  CRITICAL BYOVD-007  Burst of security processes killed inside a minute  [T1562.001]
      - 9 security processes terminated in 40s starting 2026-12-01T02:10:10+00:00
      - products: Bitdefender, CrowdStrike Falcon, ESET, Kaspersky, McAfee, Microsoft Defender, SentinelOne, Sophos, Trend Micro
      - 9 matching events

  CRITICAL BYOVD-002  Kernel-mode driver service installed  [T1543.003]
      - service 'SystemKiller' installed with image C:\Windows\Temp\e\KSLDriver.sys
      - service name matches a published SystemKiller component
      - driver image sits in a user-writable folder

  CRITICAL BYOVD-012  Signed-driver AV-killer chain  [T1562.001, T1543.003, T1014]
      - KSLDriver.sys loaded from C:\Windows\Temp\e\KSLDriver.sys at 2026-12-01T02:10:05+00:00
      - 9 security processes terminated within 45s of the load
      ...

SUMMARY  rules fired 11  stages covered 5/5 (staging, service, driver, tamper, chain)
  severities: critical 6, high 3, medium 12
```

## Detection validation matrix (real run)

```
scenario         events  score  verdict    fired  missed  unexpected  result
benign               12      0  clean          0       0           0  PASS
systemkiller         20    100  critical      11       0           0  PASS
slow_burn            12    100  critical       6       0           0  PASS
renamed_driver       13    100  critical       5       0           0  PASS
service_only          6    100  critical       5       0           0  PASS
two_kills             8    100  critical       6       0           0  PASS

6/6 scenarios behaved as documented.
```

The quiet day includes a legitimate third-party kernel driver installed from the
driver store, an admin running `sc query windefend`, and a `Get-MpPreference`
check. It produces zero findings.

## The rules

| ID | Detection | Stage | MITRE ATT&CK | Baseline |
|---|---|---|---|---|
| BYOVD-001 | Driver staged in a writable folder | staging | T1105, T1543.003 | medium |
| BYOVD-002 | Kernel driver service outside the driver store | service | T1543.003 | high |
| BYOVD-003 | Driver loaded from outside the driver store | driver | T1014, T1543.003 | medium |
| BYOVD-004 | Driver with an invalid or missing signature | driver | T1014, T1553.006 | high |
| BYOVD-005 | Published indicator hash on a driver or killer | driver | T1105, T1014 | critical |
| BYOVD-006 | Security product process terminated | tamper | T1562.001 | medium |
| BYOVD-007 | Burst of security processes killed inside a minute | tamper | T1562.001 | high |
| BYOVD-008 | Repeating kill loop (median gap <= 15s) | tamper | T1562.001 | critical |
| BYOVD-009 | Security service set to disabled | tamper | T1562.001, T1543.003 | high |
| BYOVD-010 | Antivirus exclusion added | tamper | T1562.001 | medium |
| BYOVD-011 | LocalAccountTokenFilterPolicy enabled | tamper | T1562.001, T1078 | medium |
| BYOVD-012 | Signed-driver AV-killer chain | chain | T1562.001, T1543.003, T1014 | critical |

Severity is derived from the score a finding ends up with, not fixed per rule:
a driver in a temp folder scores higher than the same driver in `System32`,
and a four-product burst is critical where a three-product burst is high.

The host score adds five points per kill-chain stage that produced a finding.
One finding in one stage is a lead. Findings across five stages is a ransomware
precursor. When a published hash is present the score saturates at 100, so read
the finding list, not just the number.

## What it does not catch, on purpose

The harness prints these instead of hiding them:

- **Kills spread out over hours.** Two kills an hour stays under the 60-second
  burst window and the 15-minute chain window, so BYOVD-007, -008 and -012 stay
  quiet. What still fires is the staged driver and its hash. The fix is a
  longer-horizon rule per host, not a lower threshold everywhere.
- **A driver copied into `System32\drivers` under a neutral name.** The path
  rules go quiet; the published hash and the kill burst carry it. A rebuilt
  killer with a new driver and a new name would be caught only by behaviour.
- **Fewer than three kills.** Under every threshold, and the single-kill rule
  is the only tamper signal. Tune BYOVD-007's threshold to your estate: an
  environment where security agents restart in pairs needs it higher, a small
  estate needs it lower.
- **Signature checks alone.** BYOVD-004 is the weakest rule here by design. The
  attack that inspired the tool would have passed it.

## Using it on real logs

Export JSON (one object per line or an array) with these fields and the rules
read it directly. Field names are matched case-insensitively, and common export
names (`UtcTime`, `Computer`, `EventID`, `Channel`) are understood.

| Source | Events | Fields used |
|---|---|---|
| Sysmon | 1 process create, 5 process terminated, 6 driver loaded, 11 file create, 12/13 registry | `Image`, `CommandLine`, `ImageLoaded`, `Signature`, `SignatureStatus`, `Hashes`, `TargetFilename`, `TargetObject`, `Details` |
| System | 7045 service installed | `ServiceName`, `ImagePath`, `ServiceType` |
| Security | 4697 service installed, 4688 process create, 4689 process exit | `ServiceName`, `ServiceFileName`, `ServiceType`, `CommandLine`, `ProcessName` |

Sysmon event ID 6 has to be enabled in your Sysmon config for the driver rules
to have anything to read.

## Safety and honesty

- All sample logs are synthetic. A fictional workstation (`WS-JHB-014`), made-up
  process IDs, no real host touched.
- The security product list is a starter list built from the vendor names in
  Symantec's reporting plus common endpoint products. It is **not** the
  1,210-entry hashed table Symantec recovered, and 138 of those names were
  resolved, not all of them. Extend `byovdwatch/indicators.py` for your estate.
- The SHA-256 values come from public reporting on this campaign. Verify them
  against the vendor IOC list before using them for blocking.
- Detection logic only. Nothing here kills a process, loads a driver or touches
  a live machine.

## Project structure

```
byovdwatch/    model, ingest, indicators, rules, score, report, simulate, harness, cli
data/samples/  three generated timelines checked in (attack, quiet day, slow burn)
sigma/         Sigma versions of the three detections that work on a single event
tests/         132 unittest tests: every rule, the ingest edge cases, scoring,
               report formats, the harness matrix and the CLI
```

---

Learning project by **Siphiwamandla Mbambo** (ISC2 CC), built with AI
assistance. Project 11 of #100ProjectsOfCybersecurity. All data synthetic.
