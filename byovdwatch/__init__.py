"""BYOVDWatch - a detection lab for signed-driver AV-killers.

Inspired by the Emperador ransomware crew's SystemKiller tool (December 2026),
which loads a genuinely Microsoft-signed driver from a temp folder to kill
security processes from 30 vendors before encrypting files.

The point of the tool: a valid signature is not evidence of safety. These
detections key off where a driver came from, what it did after it loaded, and
how the security processes died - not off the signature.

Standard library only. All sample logs are synthetic.
"""

__version__ = "1.0.0"

from .model import Event, Finding, Rule  # noqa: F401
from .ingest import IngestError, load_events  # noqa: F401
from .rules import RULES, Engine  # noqa: F401
from .score import Analysis, incident_score, severity_for  # noqa: F401

__all__ = [
    "Event",
    "Finding",
    "Rule",
    "IngestError",
    "load_events",
    "RULES",
    "Engine",
    "Analysis",
    "incident_score",
    "severity_for",
    "__version__",
]
