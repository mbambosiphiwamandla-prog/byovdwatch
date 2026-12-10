"""Load Windows event logs from JSON or JSON Lines exports.

Real environments export Sysmon and Windows event logs as JSON (one object per
line, or an array). This loader accepts either, tolerates the field names that
different exporters use, and keeps every other field so rules can read them.
"""

from __future__ import annotations

import json
import os
from typing import Any, Iterable

from .model import Event, normalise_source, parse_timestamp


class IngestError(ValueError):
    """Raised when a log file cannot be read as events."""


_TIMESTAMP_KEYS = ("ts", "timestamp", "utctime", "timecreated", "time", "@timestamp", "datetime")
_HOST_KEYS = ("host", "computer", "hostname", "host_name", "device", "device_name", "devicename")
_EVENT_ID_KEYS = ("event_id", "eventid", "id", "eventcode", "event_code")
_SOURCE_KEYS = ("source", "channel", "log", "sourcetype", "provider")
_CONSUMED = set(_TIMESTAMP_KEYS) | set(_HOST_KEYS) | set(_EVENT_ID_KEYS) | set(_SOURCE_KEYS)


def _pick(obj: dict, keys: Iterable[str], default: Any = "") -> Any:
    lower = {str(k).lower(): v for k, v in obj.items()}
    for key in keys:
        value = lower.get(key.lower())
        if value is not None and str(value).strip() != "":
            return value
    return default


def event_from_mapping(obj: Any, *, where: str = "record", default_host: str = "unknown") -> Event:
    if not isinstance(obj, dict):
        raise IngestError(f"{where}: expected a JSON object, got {type(obj).__name__}")

    raw_ts = _pick(obj, _TIMESTAMP_KEYS)
    try:
        ts = parse_timestamp(raw_ts)
    except ValueError as exc:
        raise IngestError(f"{where}: {exc}") from None

    raw_id = _pick(obj, _EVENT_ID_KEYS)
    try:
        event_id = int(str(raw_id).strip())
    except (TypeError, ValueError):
        raise IngestError(f"{where}: missing or non-numeric event id ({raw_id!r})") from None

    host = str(_pick(obj, _HOST_KEYS, default=default_host) or default_host).strip() or default_host
    source = normalise_source(_pick(obj, _SOURCE_KEYS))

    fields: dict = {}
    nested = obj.get("fields")
    if isinstance(nested, dict):
        fields.update(nested)
    for key, value in obj.items():
        if str(key).lower() in _CONSUMED or key == "fields":
            continue
        fields.setdefault(key, value)

    return Event(ts=ts, host=host, source=source, event_id=event_id, fields=fields)


def events_from_text(text: str, *, origin: str = "input") -> list:
    """Parse a whole file body: JSON array, wrapped object, or JSON Lines."""
    stripped = text.strip()
    if not stripped:
        return []

    parsed = None
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        parsed = None

    if parsed is not None:
        if isinstance(parsed, list):
            return [event_from_mapping(obj, where=f"{origin}[{i}]") for i, obj in enumerate(parsed, 1)]
        if isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
            return [
                event_from_mapping(obj, where=f"{origin}.events[{i}]")
                for i, obj in enumerate(parsed["events"], 1)
            ]
        if isinstance(parsed, dict):
            return [event_from_mapping(parsed, where=f"{origin}[1]")]
        raise IngestError(f"{origin}: expected a JSON object or array")

    events = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise IngestError(f"{origin}:{number}: invalid JSON ({exc.msg})") from None
        events.append(event_from_mapping(obj, where=f"{origin}:{number}"))
    return events


def load_events(paths: Iterable[str]) -> list:
    """Read every path and return events sorted by time, then host."""
    events: list = []
    for path in paths:
        if not os.path.exists(path):
            raise IngestError(f"no such file: {path}")
        try:
            with open(path, encoding="utf-8") as handle:
                body = handle.read()
        except OSError as exc:
            raise IngestError(f"{path}: {exc.strerror}") from None
        events.extend(events_from_text(body, origin=os.path.basename(path)))
    events.sort(key=lambda e: (e.ts, e.host, e.event_id))
    return events
