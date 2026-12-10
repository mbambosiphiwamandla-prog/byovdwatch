"""Reference data: security products, driver paths and published indicators.

Two honest caveats, both repeated in the README:

1. SECURITY_PROCESSES is a starter list built from the vendor names in
   Symantec's SystemKiller reporting plus common endpoint products. It is not
   the 1,210-entry hashed table Symantec recovered. Extend it for your estate.
2. KNOWN_SHA256 values are the hashes published in public reporting on the
   Emperador/SystemKiller campaign. Verify against the vendor IOC list before
   using them in production blocking.
"""

from __future__ import annotations

import re

# Lowercase process name -> vendor. Starter list, not exhaustive.
SECURITY_PROCESSES = {
    # Microsoft
    "msmpeng.exe": "Microsoft Defender",
    "mssense.exe": "Microsoft Defender for Endpoint",
    "sensecncproxy.exe": "Microsoft Defender for Endpoint",
    "nisssrv.exe": "Microsoft Defender",
    "mpdefendercore.exe": "Microsoft Defender",
    # CrowdStrike
    "csfalconservice.exe": "CrowdStrike Falcon",
    "csagent.exe": "CrowdStrike Falcon",
    "csfalconcontainer.exe": "CrowdStrike Falcon",
    # SentinelOne
    "sentinelagent.exe": "SentinelOne",
    "sentinelstaticengine.exe": "SentinelOne",
    "sentinelhelper.exe": "SentinelOne",
    # Sophos
    "savservice.exe": "Sophos",
    "sophosfs.exe": "Sophos",
    "sophoshealth.exe": "Sophos",
    # ESET
    "ekrn.exe": "ESET",
    "eguiproxy.exe": "ESET",
    "eraagent.exe": "ESET",
    # Kaspersky
    "avp.exe": "Kaspersky",
    "avpui.exe": "Kaspersky",
    # McAfee / Trellix
    "mcshield.exe": "McAfee",
    "mfevtps.exe": "McAfee",
    "masvc.exe": "McAfee",
    # Trend Micro
    "tmlisten.exe": "Trend Micro",
    "ntrtscan.exe": "Trend Micro",
    "tmccsf.exe": "Trend Micro",
    # Bitdefender
    "vsserv.exe": "Bitdefender",
    "bdservicehost.exe": "Bitdefender",
    "bdagent.exe": "Bitdefender",
    # Symantec / Broadcom
    "ccsvchst.exe": "Symantec",
    "rtvscan.exe": "Symantec",
    "smc.exe": "Symantec",
    # BlackBerry Cylance
    "cylancesvc.exe": "BlackBerry Cylance",
    "psisvc.exe": "BlackBerry Cylance",
    # VMware Carbon Black
    "repmgr.exe": "VMware Carbon Black",
    "repux.exe": "VMware Carbon Black",
    # Palo Alto Cortex XDR
    "cytool.exe": "Palo Alto Cortex XDR",
    "cyserver.exe": "Palo Alto Cortex XDR",
    # Cisco Secure Endpoint
    "sfc.exe": "Cisco Secure Endpoint",
    "iptray.exe": "Cisco Secure Endpoint",
    # Fortinet
    "forticlient.exe": "Fortinet",
    "fortifw.exe": "Fortinet",
    # Avast / AVG
    "avastsvc.exe": "Avast",
    "aswidsagent.exe": "Avast",
    "avgsvc.exe": "AVG",
    # Avira
    "avguard.exe": "Avira",
    "avgnt.exe": "Avira",
    # Malwarebytes
    "mbamservice.exe": "Malwarebytes",
    "mbam.exe": "Malwarebytes",
    # Webroot
    "wrsa.exe": "Webroot",
    "wrsvc.exe": "Webroot",
    # G Data
    "avkservice.exe": "G Data",
    # F-Secure / WithSecure
    "fshoster32.exe": "F-Secure",
    "fsulprox.exe": "F-Secure",
    # Emsisoft
    "a2service.exe": "Emsisoft",
    "a2guard.exe": "Emsisoft",
    # Qihoo 360
    "360tray.exe": "Qihoo 360",
    "zhudongfangyu.exe": "Qihoo 360",
    # Tencent
    "qqpctray.exe": "Tencent",
    "qqpcrtp.exe": "Tencent",
    # Huorong
    "hipstray.exe": "Huorong",
    "hipsdaemon.exe": "Huorong",
    # Elastic
    "elastic-endpoint.exe": "Elastic Defend",
    # Cybereason
    "cybereasonactiveprobe.exe": "Cybereason",
    # Rapid7
    "ir_agent.exe": "Rapid7 Insight",
    # Qualys
    "qualysagent.exe": "Qualys",
    # Tanium
    "taniumclient.exe": "Tanium",
    # Check Point
    "vsmon.exe": "Check Point",
    # Trellix HX
    "xagt.exe": "Trellix",
}

# Service names that security products register. Exact matches first.
SECURITY_SERVICES = {
    "windefend": "Microsoft Defender",
    "sense": "Microsoft Defender for Endpoint",
    "wdnissvc": "Microsoft Defender",
    "csfalconservice": "CrowdStrike Falcon",
    "csagentservice": "CrowdStrike Falcon",
    "sentinelagent": "SentinelOne",
    "savservice": "Sophos",
    "sophosautoupdate": "Sophos",
    "ekrn": "ESET",
    "eraagent": "ESET",
    "mcafee framework service": "McAfee",
    "mcshield": "McAfee",
    "tmlisten": "Trend Micro",
    "ntrtscan": "Trend Micro",
    "vsserv": "Bitdefender",
    "ccsvchst": "Symantec",
    "symantec antivirus": "Symantec",
    "cylancesvc": "BlackBerry Cylance",
    "cbservice": "VMware Carbon Black",
    "cyserver": "Palo Alto Cortex XDR",
    "fortifw": "Fortinet",
    "avast antivirus": "Avast",
    "mbamservice": "Malwarebytes",
    "wrsvc": "Webroot",
    "elastic-endpoint": "Elastic Defend",
    "taniumclient": "Tanium",
    "qualysagent": "Qualys",
    "ir_agent": "Rapid7 Insight",
}

# Fallback tokens for services whose name carries a version or suffix.
SECURITY_SERVICE_TOKENS = (
    "windefend", "csfalcon", "sentinel", "sophos", "eset", "kaspersky", "avp",
    "mcafee", "mcshield", "trellix", "trend", "tmlisten", "bitdefender",
    "symantec", "cylance", "carbonblack", "cortex", "cyvera", "fortinet",
    "avast", "avg", "avira", "malwarebytes", "mbam", "webroot", "gdata",
    "f-secure", "fssecure", "emsisoft", "a2service", "quickheal", "qihoo",
    "360", "tencent", "huorong", "elastic", "cybereason", "rapid7", "qualys",
    "tanium", "checkpoint", "vsmon",
)

# Folders a driver should not be loaded from on a healthy Windows host.
WRITABLE_PATH_MARKERS = (
    "\\windows\\temp\\",
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\perflogs\\",
    "\\$recycle.bin\\",
    "\\recycler\\",
    "\\windows\\debug\\",
    "\\windows\\system32\\spool\\drivers\\color\\",
)

# Folders where Windows itself keeps drivers.
SYSTEM_DRIVER_DIRS = (
    "\\windows\\system32\\drivers\\",
    "\\windows\\system32\\driverstore\\",
    "\\windows\\system32\\catroot\\",
    "\\windows\\winsxs\\",
)

# Tool names used by the SystemKiller killer, from public reporting.
KNOWN_KILLER_NAMES = {
    "systemkiller",
    "systemkiller.exe",
    "sk.exe",
    "sk1.exe",
    "k1.exe",
    "ekd.exe",
    "sk_write_probe.exe",
}

# Published SHA-256 indicators from the Emperador / SystemKiller reporting.
KNOWN_SHA256 = {
    "d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645":
        "KSLDriver.sys - Microsoft-signed driver abused by SystemKiller",
    "d336264a61c9931a4309b195b7c438884b3bdb367387ccd9970eb2b8760eda29":
        "systemkiller.exe / sk.exe / k1.exe / sk_write_probe.exe",
    "e7ab5096638ae37fd4aff9fd88246545dc0114c2cfe196315cad697ab266f209":
        "ekd.exe - SystemKiller variant",
}

_SHA_RE = re.compile(r"SHA256\s*=\s*([0-9A-Fa-f]{64})")


def normalise_path(path: str) -> str:
    return str(path or "").replace("/", "\\").lower()


def is_writable_path(path: str) -> bool:
    low = normalise_path(path)
    if not low:
        return False
    return any(marker in low for marker in WRITABLE_PATH_MARKERS)


def is_system_driver_path(path: str) -> bool:
    low = normalise_path(path)
    if not low:
        return False
    return any(low.startswith(marker) or marker in low for marker in SYSTEM_DRIVER_DIRS)


def security_vendor(process_name: str) -> str:
    """Vendor for a process basename, or an empty string."""
    return SECURITY_PROCESSES.get(str(process_name or "").strip().lower(), "")


def looks_like_security_service(service_name: str) -> str:
    """Vendor for a service name, or an empty string. Heuristic by design."""
    low = str(service_name or "").strip().lower()
    if not low:
        return ""
    if low in SECURITY_SERVICES:
        return SECURITY_SERVICES[low]
    for token in SECURITY_SERVICE_TOKENS:
        if token in low:
            return f"service matching {token!r}"
    return ""


def sha256_from_hashes(hashes_field: str) -> str:
    """Pull the SHA256 out of a Sysmon Hashes string, lowercased."""
    match = _SHA_RE.search(str(hashes_field or ""))
    return match.group(1).lower() if match else ""


def is_known_killer(name: str) -> bool:
    return str(name or "").strip().lower() in KNOWN_KILLER_NAMES
