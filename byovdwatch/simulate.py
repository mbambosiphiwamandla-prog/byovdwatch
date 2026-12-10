"""Synthetic event timelines for a Windows host.

Everything here is invented: a fictional workstation, invented process IDs and
made-up but realistic field names. The attack timeline follows the publicly
reported SystemKiller sequence (staging, kernel service, driver load, looping
kills, service disables, exclusions) and the mutations exist to show which
detections are load-bearing and which are easy to step around.

Deterministic: same scenario name, same events, every run.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .model import Event

HOST = "WS-JHB-014"
START = datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone.utc)

# Published hashes from the SystemKiller reporting.
KSLDRIVER_SHA = "d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645"
SYSTEMKILLER_SHA = "d336264a61c9931a4309b195b7c438884b3bdb367387ccd9970eb2b8760eda29"

STAGING_DIR = r"C:\Windows\Temp\e"

# Nine products from nine different vendors, as in the Symantec write-up.
SECURITY_PROCESS_PATHS = {
    "MsMpEng.exe": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe",
    "CSFalconService.exe": r"C:\Program Files\CrowdStrike\CSFalconService.exe",
    "SentinelAgent.exe": r"C:\Program Files\SentinelOne\Sentinel Agent 23.4\SentinelAgent.exe",
    "SAVService.exe": r"C:\Program Files\Sophos\Sophos Anti-Virus\SAVService.exe",
    "ekrn.exe": r"C:\Program Files\ESET\ESET Security\ekrn.exe",
    "avp.exe": r"C:\Program Files (x86)\Kaspersky Lab\Kaspersky Endpoint Security\avp.exe",
    "mcshield.exe": r"C:\Program Files\Common Files\McAfee\SystemCore\mcshield.exe",
    "TmListen.exe": r"C:\Program Files (x86)\Trend Micro\Endpoint Basecamp\TmListen.exe",
    "vsserv.exe": r"C:\Program Files\Bitdefender\Endpoint Security\vsserv.exe",
}


def t(seconds: float) -> datetime:
    """Offset from the scenario start."""
    return START + timedelta(seconds=seconds)


def ev(ts: datetime, source: str, event_id: int, host: str = HOST, **fields) -> Event:
    return Event(ts=ts, host=host, source=source, event_id=event_id, fields=fields)


def driver_load(ts: datetime, path: str, *, host: str = HOST, signature: str = "Microsoft Windows",
                status: str = "Valid", sha: str = "", image: str = "System") -> Event:
    return ev(
        ts, "sysmon", 6, host,
        ImageLoaded=path,
        Image=image,
        Signature=signature,
        SignatureStatus=status,
        Hashes=f"SHA256={sha.upper()}" if sha else "",
    )


def service_install(ts: datetime, name: str, image: str, *, host: str = HOST,
                    service_type: str = "kernel mode driver",
                    start_type: str = "demand start") -> Event:
    return ev(
        ts, "system", 7045, host,
        ServiceName=name,
        ImagePath=image,
        ServiceType=service_type,
        StartType=start_type,
        AccountName="LocalSystem",
    )


def process_create(ts: datetime, image: str, *, command: str = "", host: str = HOST,
                   user: str = "NT AUTHORITY\\SYSTEM", sha: str = "", parent: str = "") -> Event:
    return ev(
        ts, "sysmon", 1, host,
        Image=image,
        CommandLine=command,
        User=user,
        ParentImage=parent,
        Hashes=f"SHA256={sha.upper()}" if sha else "",
    )


def process_terminated(ts: datetime, image: str, *, host: str = HOST) -> Event:
    return ev(ts, "sysmon", 5, host, Image=image, User="NT AUTHORITY\\SYSTEM")


def file_create(ts: datetime, path: str, *, image: str = "", host: str = HOST, sha: str = "") -> Event:
    return ev(
        ts, "sysmon", 11, host,
        TargetFilename=path,
        Image=image,
        Hashes=f"SHA256={sha.upper()}" if sha else "",
    )


def registry_set(ts: datetime, key: str, details: str, *, host: str = HOST,
                 event_type: str = "SetValue") -> Event:
    return ev(ts, "sysmon", 13, host, TargetObject=key, Details=details, EventType=event_type)


TOKEN_POLICY_KEY = (
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LocalAccountTokenFilterPolicy"
)


def _attack_prefix() -> list:
    """Staging, service install, driver load and the token-policy change."""
    return [
        process_create(
            t(600), rf"{STAGING_DIR}\systemkiller.exe",
            command="systemkiller.exe once --kill-svc",
            sha=SYSTEMKILLER_SHA,
            parent=rf"{STAGING_DIR}\cmd.exe",
        ),
        file_create(t(601), rf"{STAGING_DIR}\KSLDriver.sys", image=rf"{STAGING_DIR}\systemkiller.exe",
                    sha=KSLDRIVER_SHA),
        registry_set(t(602), TOKEN_POLICY_KEY, "1"),
        service_install(t(603), "SystemKiller", rf"{STAGING_DIR}\KSLDriver.sys"),
        driver_load(t(605), rf"{STAGING_DIR}\KSLDriver.sys", sha=KSLDRIVER_SHA),
        process_create(t(607), rf"{STAGING_DIR}\sk.exe", command="sk.exe --kill-svc",
                       sha=SYSTEMKILLER_SHA),
    ]


def _tamper_tail() -> list:
    """Service disables, Defender exclusion, encryptor staging."""
    return [
        process_create(t(700), r"C:\Windows\System32\sc.exe",
                       command="sc.exe config WinDefend start= disabled"),
        process_create(t(703), r"C:\Windows\System32\sc.exe",
                       command="sc.exe config Sense start= disabled"),
        process_create(
            t(760), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            command="powershell -c Add-MpPreference -ExclusionPath C:\\",
        ),
        file_create(t(800), r"C:\ea00.tt", image=rf"{STAGING_DIR}\cmd.exe"),
        file_create(t(801), r"C:\ea01.tt", image=rf"{STAGING_DIR}\cmd.exe"),
    ]


def benign_day() -> list:
    """A quiet day: boot, Windows Update, a signed VPN driver install, an admin check."""
    events = [
        driver_load(t(30), r"C:\Windows\System32\drivers\ntfs.sys"),
        driver_load(t(32), r"C:\Windows\System32\drivers\tcpip.sys"),
        driver_load(t(34), r"C:\Windows\System32\drivers\WdFilter.sys"),
        driver_load(t(36), r"C:\Windows\System32\drivers\storport.sys"),
        service_install(t(320), "WdNisSvc", r"C:\Program Files\Windows Defender\NisSrv.exe",
                        service_type="user mode service", start_type="auto start"),
        file_create(t(600), r"C:\Windows\System32\DriverStore\FileRepository\vpnco.inf_amd64\vpnco.sys"),
        driver_load(t(602), r"C:\Windows\System32\DriverStore\FileRepository\vpnco.inf_amd64\vpnco.sys",
                    signature="Contoso Ltd"),
        service_install(t(604), "ContosoVpn",
                        r"C:\Windows\System32\DriverStore\FileRepository\vpnco.inf_amd64\vpnco.sys"),
        process_create(t(900), r"C:\Windows\System32\sc.exe", command="sc.exe query windefend",
                       user="CONTOSO\\admin"),
        process_create(
            t(905), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            command="powershell -c Get-MpPreference | Select-Object -Property ExclusionPath",
            user="CONTOSO\\admin",
        ),
        file_create(t(1200), r"C:\Program Files\Contoso\Agent\contoso.sys"),
        process_create(t(1500), r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
                       command='"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" /n',
                       user="CONTOSO\\phiwa"),
    ]
    return events


def systemkiller() -> list:
    """The full reported sequence: nine products killed inside 40 seconds."""
    events = _attack_prefix()
    for index, path in enumerate(SECURITY_PROCESS_PATHS.values()):
        events.append(process_terminated(t(610 + index * 5), path))
    events.extend(_tamper_tail())
    return events


def slow_burn() -> list:
    """Same tool, two kills an hour: the burst and chain rules go quiet."""
    events = _attack_prefix()
    paths = list(SECURITY_PROCESS_PATHS.values())
    for index in range(6):
        events.append(process_terminated(t(610 + index * 3600), paths[index]))
    return events


def renamed_driver() -> list:
    """Driver copied into System32\\drivers under a neutral name, then the kill burst."""
    events = [
        process_create(t(600), rf"{STAGING_DIR}\k1.exe", command="k1.exe once", sha=SYSTEMKILLER_SHA),
        file_create(t(601), r"C:\Windows\System32\drivers\ksldrv.sys", image=rf"{STAGING_DIR}\k1.exe",
                    sha=KSLDRIVER_SHA),
        service_install(t(603), "WindowsDriverHelper", r"C:\Windows\System32\drivers\ksldrv.sys"),
        driver_load(t(605), r"C:\Windows\System32\drivers\ksldrv.sys", sha=KSLDRIVER_SHA),
    ]
    for index, path in enumerate(SECURITY_PROCESS_PATHS.values()):
        events.append(process_terminated(t(610 + index * 5), path))
    return events


def service_only() -> list:
    """The killer gets as far as loading its driver and never manages a kill."""
    return _attack_prefix()


def two_kills() -> list:
    """Only two products killed: under every burst threshold."""
    events = _attack_prefix()
    paths = list(SECURITY_PROCESS_PATHS.values())
    events.append(process_terminated(t(610), paths[0]))
    events.append(process_terminated(t(615), paths[1]))
    return events


SCENARIOS = {
    "benign": benign_day,
    "systemkiller": systemkiller,
    "slow_burn": slow_burn,
    "renamed_driver": renamed_driver,
    "service_only": service_only,
    "two_kills": two_kills,
}

SCENARIO_NOTES = {
    "benign": "Quiet day with a legitimate signed driver installed from the driver store.",
    "systemkiller": "The reported attack: temp-folder driver, looping kills across nine vendors.",
    "slow_burn": "Same tool with kills two hours apart. Burst and chain rules stay quiet on purpose.",
    "renamed_driver": "Driver hidden in System32\\drivers under a neutral name. Hash and behaviour carry it.",
    "service_only": "Killer loads its driver and fails before killing anything.",
    "two_kills": "Two products killed, under the burst threshold.",
}


def simulate(name: str) -> list:
    try:
        builder = SCENARIOS[name]
    except KeyError:
        raise ValueError(
            f"unknown scenario {name!r}; choose from {', '.join(sorted(SCENARIOS))}"
        ) from None
    events = builder()
    events.sort(key=lambda event: (event.ts, event.host, event.event_id))
    return events
