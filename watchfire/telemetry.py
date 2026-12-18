"""Defense telemetry event schema, normalizer, and JSONL store.

An event is bounded metadata about something that happened at an agent,
network, tool, or evidence boundary.  Raw payload text is never stored in an
event; use hashes, labels, and summaries.  The normalizer exists so detectors
can inspect a cleaned copy without changing the stored evidence.
"""

from __future__ import annotations

import hashlib
import html
import json
import math
import os
import re
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable, Mapping

SCHEMA = "watchfire.event/v1"
SOURCES = ("pcap", "artex", "hive", "watchfire", "procfs", "har", "operator",
           "system")
KINDS = ("network.flow", "content.decision", "tool.call", "egress.request",
         "hold", "evidence", "sensor.health", "operator.note")
SEVERITIES = ("info", "notice", "warning", "critical")
ACTIONS = ("allow", "warn", "hold", "deny", "quarantine", "ask", "drop",
           "escalate")
_RAW_KEYS = {"content", "payload", "body", "raw", "text", "payload_text"}
_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_URL_RE = re.compile(r"https?://[^\s<>\"']+")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
MAX_SUMMARY = 512
MAX_DATA_BYTES = 16 * 1024
MAX_EVIDENCE_BYTES = 8 * 1024
MAX_DEPTH = 8
MAX_STRING = 2048


class TelemetryError(ValueError):
    """Base error for telemetry operations."""


class EventValidationError(TelemetryError):
    """An event violates the bounded schema."""


def _text(value: object, name: str, *, max_length: int,
          allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise EventValidationError(f"{name} must be a string")
    if not allow_empty and not value.strip():
        raise EventValidationError(f"{name} must be non-empty")
    if "\x00" in value:
        raise EventValidationError(f"{name} must not contain NUL")
    if len(value) > max_length:
        raise EventValidationError(
            f"{name} must be at most {max_length} characters")
    return value


def _json_safe(value: Any, name: str, *, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        raise EventValidationError(f"{name} is too deep")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise EventValidationError(f"{name} must not contain NUL")
        if len(value) > MAX_STRING:
            raise EventValidationError(
                f"{name} string exceeds {MAX_STRING} characters")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EventValidationError(f"{name} must be valid UTF-8") from exc
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EventValidationError(f"{name} must not contain non-finite numbers")
        return value
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise EventValidationError(f"{name} keys must be non-empty strings")
            if "\x00" in key:
                raise EventValidationError(f"{name} key must not contain NUL")
            if key.casefold() in _RAW_KEYS:
                raise EventValidationError(
                    f"{name} contains forbidden raw payload key {key!r}")
            result[key] = _json_safe(item, f"{name}.{key}", depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_json_safe(item, f"{name}[{index}]", depth=depth + 1)
                for index, item in enumerate(value)]
    raise EventValidationError(f"{name} contains a non-JSON value")


def _bounded_json(value: Mapping[str, Any], name: str, max_bytes: int) -> dict[str, Any]:
    clean = _json_safe(value, name)
    if not isinstance(clean, dict):
        raise EventValidationError(f"{name} must be an object")
    encoded = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode(
        "utf-8")
    if len(encoded) > max_bytes:
        raise EventValidationError(f"{name} exceeds {max_bytes} bytes")
    return clean


def _event_id(value: object | None) -> str:
    if value is None:
        return "evt-" + uuid.uuid4().hex[:20]
    text = _text(value, "event_id", max_length=128)
    if not _EVENT_ID_RE.fullmatch(text):
        raise EventValidationError("event_id has invalid characters")
    return text


def _labels(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise EventValidationError("labels must be a list of strings")
    if len(value) > 16:
        raise EventValidationError("labels must contain at most 16 entries")
    out: list[str] = []
    for index, label in enumerate(value):
        if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
            raise EventValidationError(f"labels[{index}] is invalid")
        if label not in out:
            out.append(label)
    return tuple(out)


@dataclass(frozen=True)
class Decision:
    action: str
    reason_code: str
    rule_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.action not in ACTIONS:
            raise EventValidationError(f"decision.action must be one of {ACTIONS!r}")
        _text(self.reason_code, "decision.reason_code", max_length=128)
        ids = []
        for index, item in enumerate(self.rule_ids):
            ids.append(_text(item, f"decision.rule_ids[{index}]", max_length=128))
        object.__setattr__(self, "rule_ids", tuple(ids))

    def to_dict(self) -> dict[str, Any]:
        return {"action": self.action, "reason_code": self.reason_code,
                "rule_ids": list(self.rule_ids)}


@dataclass(frozen=True)
class Event:
    ts: float
    source: str
    kind: str
    summary: str
    subject: str = ""
    severity: str = "info"
    event_id: str = ""
    decision: Decision | None = None
    labels: tuple[str, ...] = ()
    data: Mapping[str, Any] = field(default_factory=dict)
    evidence: Mapping[str, Any] = field(default_factory=dict)
    schema: str = SCHEMA

    def __post_init__(self) -> None:
        if self.schema != SCHEMA:
            raise EventValidationError(f"schema must be {SCHEMA!r}")
        if isinstance(self.ts, bool) or not isinstance(self.ts, (int, float)):
            raise EventValidationError("ts must be a number")
        ts = float(self.ts)
        if not math.isfinite(ts) or ts < 0:
            raise EventValidationError("ts must be finite and >= 0")
        object.__setattr__(self, "ts", ts)
        if self.source not in SOURCES:
            raise EventValidationError(f"source must be one of {SOURCES!r}")
        if self.kind not in KINDS:
            raise EventValidationError(f"kind must be one of {KINDS!r}")
        if self.severity not in SEVERITIES:
            raise EventValidationError(f"severity must be one of {SEVERITIES!r}")
        object.__setattr__(self, "event_id", _event_id(self.event_id or None))
        object.__setattr__(self, "summary",
                           _text(self.summary, "summary", max_length=MAX_SUMMARY))
        object.__setattr__(self, "subject",
                           _text(self.subject, "subject", max_length=256,
                                 allow_empty=True))
        object.__setattr__(self, "labels", _labels(self.labels))
        if self.decision is not None and not isinstance(self.decision, Decision):
            raise EventValidationError("decision must be a Decision or None")
        if not isinstance(self.data, Mapping):
            raise EventValidationError("data must be an object")
        if not isinstance(self.evidence, Mapping):
            raise EventValidationError("evidence must be an object")
        object.__setattr__(self, "data", MappingProxyType(
            _bounded_json(self.data, "data", MAX_DATA_BYTES)))
        object.__setattr__(self, "evidence", MappingProxyType(
            _bounded_json(self.evidence, "evidence", MAX_EVIDENCE_BYTES)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "event_id": self.event_id,
            "ts": self.ts,
            "source": self.source,
            "kind": self.kind,
            "subject": self.subject,
            "severity": self.severity,
            "summary": self.summary,
            "decision": None if self.decision is None else self.decision.to_dict(),
            "labels": list(self.labels),
            "data": json.loads(json.dumps(dict(self.data), sort_keys=True)),
            "evidence": json.loads(json.dumps(dict(self.evidence), sort_keys=True)),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "Event":
        if not isinstance(raw, Mapping):
            raise EventValidationError("event must be an object")
        allowed = {"schema", "event_id", "ts", "source", "kind", "subject",
                   "severity", "summary", "decision", "labels", "data",
                   "evidence"}
        unknown = sorted(set(raw) - allowed)
        if unknown:
            raise EventValidationError(f"event has unknown fields: {', '.join(unknown)}")
        missing = {"schema", "event_id", "ts", "source", "kind", "summary"} - set(raw)
        if missing:
            raise EventValidationError(f"event is missing {', '.join(sorted(missing))}")
        decision_raw = raw.get("decision")
        decision = None
        if decision_raw is not None:
            row = _bounded_json({"decision": decision_raw}, "decision", MAX_EVIDENCE_BYTES)["decision"]
            if not isinstance(row, dict) or "action" not in row or "reason_code" not in row:
                raise EventValidationError("decision needs action and reason_code")
            decision = Decision(
                action=str(row["action"]),
                reason_code=str(row["reason_code"]),
                rule_ids=tuple(str(item) for item in row.get("rule_ids") or ()),
            )
        return cls(
            ts=raw["ts"], source=str(raw["source"]), kind=str(raw["kind"]),
            summary=str(raw["summary"]), subject=str(raw.get("subject") or ""),
            severity=str(raw.get("severity") or "info"),
            event_id=str(raw["event_id"]), decision=decision,
            labels=tuple(raw.get("labels") or ()),
            data=dict(raw.get("data") or {}),
            evidence=dict(raw.get("evidence") or {}),
            schema=str(raw["schema"]),
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))


class EventStore:
    """Append-only JSONL event store with bounded queries."""

    def __init__(self, path: str | os.PathLike[str], *, fsync: bool = False) -> None:
        self.path = Path(path)
        self.fsync = bool(fsync)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def append(self, event: Event) -> Event:
        if not isinstance(event, Event):
            raise EventValidationError("event must be an Event")
        line = event.to_json() + "\n"
        fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
            if self.fsync:
                os.fsync(fd)
        finally:
            os.close(fd)
        return event

    def extend(self, events: Iterable[Event]) -> int:
        count = 0
        for event in events:
            self.append(event)
            count += 1
        return count

    def query(self, *, limit: int = 200, source: str | None = None,
              kind: str | None = None, severity: str | None = None,
              decision: str | None = None, since: float | None = None,
              until: float | None = None, newest_first: bool = True) -> list[Event]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise TelemetryError("limit must be a positive integer")
        events: list[Event] = []
        if not self.path.is_file():
            return events
        with self.path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = Event.from_dict(json.loads(line))
                except (json.JSONDecodeError, EventValidationError, TypeError, ValueError):
                    continue
                if source is not None and event.source != source:
                    continue
                if kind is not None and event.kind != kind:
                    continue
                if severity is not None and event.severity != severity:
                    continue
                if decision is not None:
                    if event.decision is None or event.decision.action != decision:
                        continue
                if since is not None and event.ts < since:
                    continue
                if until is not None and event.ts > until:
                    continue
                events.append(event)
        events.sort(key=lambda item: (item.ts, item.event_id),
                    reverse=newest_first)
        return events[:limit]

    def summary(self) -> dict[str, Any]:
        events = self.query(limit=100_000, newest_first=False)
        by_source: dict[str, int] = {}
        by_kind: dict[str, int] = {}
        by_decision: dict[str, int] = {}
        for event in events:
            by_source[event.source] = by_source.get(event.source, 0) + 1
            by_kind[event.kind] = by_kind.get(event.kind, 0) + 1
            if event.decision is not None:
                by_decision[event.decision.action] = (
                    by_decision.get(event.decision.action, 0) + 1)
        latest = max((event.ts for event in events), default=None)
        return {
            "schema": "watchfire.cockpit-summary/v1",
            "total": len(events),
            "latest_ts": latest,
            "by_source": by_source,
            "by_kind": by_kind,
            "by_decision": by_decision,
        }


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.parts.append(data)

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.parts.append(data)


@dataclass(frozen=True)
class NormalizedText:
    text: str
    urls: tuple[str, ...] = ()
    removed_zero_width: int = 0
    html_decoded: bool = False
    html_stripped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "urls": list(self.urls),
            "removed_zero_width": self.removed_zero_width,
            "html_decoded": self.html_decoded,
            "html_stripped": self.html_stripped,
        }


def normalize_text(text: object, *, max_chars: int = 8192,
                   strip_html: bool = False) -> NormalizedText:
    """Return a bounded, de-obfuscated view without storing the raw input."""
    if not isinstance(text, str):
        raise TelemetryError("text must be a string")
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise TelemetryError("max_chars must be a positive integer")
    raw = text[:max_chars * 4]
    cleaned, removed = _ZERO_WIDTH_RE.subn("", raw)
    decoded = html.unescape(cleaned)
    html_decoded = decoded != cleaned
    stripped = False
    if strip_html:
        parser = _TextExtractor()
        try:
            parser.feed(decoded)
            parser.close()
        except Exception:  # noqa: BLE001 - malformed HTML falls back to text
            parser.parts = [decoded]
        decoded = " ".join(parser.parts) if parser.parts else decoded
        stripped = True
    normalized = unicodedata.normalize("NFKC", decoded)
    normalized = normalized.replace("\x00", " ")
    normalized = re.sub(r"[ \t]+", " ", normalized).strip()[:max_chars]
    urls: list[str] = []
    for match in _URL_RE.finditer(normalized):
        value = match.group(0).rstrip(".,;:!?)]}")
        if value not in urls:
            urls.append(value)
        if len(urls) >= 16:
            break
    return NormalizedText(text=normalized, urls=tuple(urls),
                          removed_zero_width=removed,
                          html_decoded=html_decoded, html_stripped=stripped)
