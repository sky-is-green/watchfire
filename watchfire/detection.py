"""Deterministic, explainable detection over interop events.

Three rule kinds:

* ``content``      — a regex over one declared data field (payload, intent,
                     capability name).  It never executes or interprets content.
* ``sequence``     — N matching events in a window, grouped per dialogue/peer.
* ``correlation``  — one payload digest or correlation value observed through
                     N distinct peers, used for collusion and relay chains.

These are tripwires, not intent models.  The pack is data, versioned, and
recorded in every evidence bundle so a decision can be replayed later.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field as dc_field
from pathlib import Path
from typing import Any, Iterable, Mapping

from .crypto import digest_json, sha256_hex
from .protocol import ProtocolError, require

RULE_KINDS = ("content", "sequence", "correlation")
ACTIONS = ("warn", "quarantine", "cease")
SEVERITIES = ("low", "medium", "high", "critical")
ACTION_RANK = {name: index for index, name in enumerate(ACTIONS)}
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
CONTENT_FIELDS = ("payload.content", "intent.summary", "capability.name",
                  "provenance.chain", "taint.origin")
EVENT_FIELDS = (
    "kind", "dialogue_id", "peer_id", "message_id", "payload_sha256",
    "reason_code", "rule_id", "capability", "transport", "action",
    "severity", "match_kind", "hop",
)
DETECTION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
MAX_REGEX = 2000


class DetectionError(ValueError):
    """A detection pack is malformed."""


@dataclass(frozen=True)
class DetectionRule:
    id: str
    kind: str
    action: str
    severity: str
    reason: str
    enabled: bool = True
    field: str | None = None
    regex_text: str | None = None
    pattern: re.Pattern[str] | None = dc_field(default=None, compare=False)
    event: str | None = None
    where: Mapping[str, str] = dc_field(default_factory=dict)
    window_s: float = 60.0
    threshold: int = 1
    group_by: tuple[str, ...] = ("peer_id",)
    group_field: str | None = None
    distinct_field: str | None = None
    cooldown_s: float = 60.0

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id, "kind": self.kind, "action": self.action,
            "severity": self.severity, "reason": self.reason,
            "enabled": self.enabled,
        }
        if self.kind == "content":
            out.update({"field": self.field, "regex": self.regex_text})
        else:
            out.update({"event": self.event, "where": dict(self.where),
                        "window_s": self.window_s,
                        "threshold": self.threshold,
                        "cooldown_s": self.cooldown_s})
            if self.kind == "sequence":
                out["group_by"] = list(self.group_by)
            else:
                out["group_by"] = self.group_field
                out["distinct_by"] = self.distinct_field
        return out


@dataclass(frozen=True)
class Match:
    rule_id: str
    kind: str
    action: str
    severity: str
    reason: str
    ts: float
    message_id: str = ""
    peer_id: str = ""
    dialogue_id: str = ""
    evidence: Mapping[str, Any] = dc_field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id, "kind": self.kind,
            "action": self.action, "severity": self.severity,
            "reason": self.reason, "ts": self.ts,
            "message_id": self.message_id, "peer_id": self.peer_id,
            "dialogue_id": self.dialogue_id,
            "evidence": dict(self.evidence),
        }


@dataclass(frozen=True)
class DetectionPack:
    version: str
    name: str
    rules: tuple[DetectionRule, ...]
    sha256: str
    raw: Mapping[str, Any]

    def enabled_rules(self) -> Iterable[DetectionRule]:
        return (rule for rule in self.rules if rule.enabled)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.raw)


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def parse_rule(raw: Mapping[str, Any]) -> DetectionRule:
    if not isinstance(raw, Mapping):
        raise DetectionError("each detection rule must be an object")
    rule_id = str(raw.get("id") or "").strip()
    if not DETECTION_ID_RE.match(rule_id):
        raise DetectionError(
            "rule id must be 1-81 letters, digits, '.', '_' or '-'")
    kind = str(raw.get("kind") or "").strip().lower()
    if kind not in RULE_KINDS:
        raise DetectionError(f"rule {rule_id}: kind must be one of "
                             f"{', '.join(RULE_KINDS)}")
    action = str(raw.get("action") or "warn").strip().lower()
    if action not in ACTIONS:
        raise DetectionError(f"rule {rule_id}: action must be one of "
                             f"{', '.join(ACTIONS)}")
    severity = str(raw.get("severity") or "medium").strip().lower()
    if severity not in SEVERITIES:
        raise DetectionError(f"rule {rule_id}: severity must be one of "
                             f"{', '.join(SEVERITIES)}")
    reason = str(raw.get("reason") or "").strip()
    if not reason:
        raise DetectionError(f"rule {rule_id}: a reason is required")
    if len(reason) > 500:
        raise DetectionError(f"rule {rule_id}: reason is longer than 500 chars")
    enabled = bool(raw.get("enabled", True))

    common = {"id", "kind", "action", "severity", "reason", "enabled"}
    if kind == "content":
        unknown = set(raw) - common - {"field", "regex"}
        if unknown:
            raise DetectionError(f"rule {rule_id}: unknown fields "
                                 f"{', '.join(sorted(unknown))}")
        field_name = str(raw.get("field") or "").strip()
        if field_name not in CONTENT_FIELDS:
            raise DetectionError(f"rule {rule_id}: field must be one of "
                                 f"{', '.join(CONTENT_FIELDS)}")
        regex_text = raw.get("regex")
        if not isinstance(regex_text, str) or not regex_text:
            raise DetectionError(f"rule {rule_id}: regex is required")
        if len(regex_text) > MAX_REGEX:
            raise DetectionError(f"rule {rule_id}: regex is too long")
        try:
            pattern = re.compile(regex_text, re.IGNORECASE | re.DOTALL)
        except re.error as exc:
            raise DetectionError(
                f"rule {rule_id}: invalid regex: {exc}") from exc
        return DetectionRule(
            id=rule_id, kind=kind, action=action, severity=severity,
            reason=reason, enabled=enabled, field=field_name,
            regex_text=regex_text, pattern=pattern)

    unknown = set(raw) - common - {
        "event", "where", "window_s", "threshold", "group_by",
        "distinct_by", "cooldown_s"}
    if unknown:
        raise DetectionError(f"rule {rule_id}: unknown fields "
                             f"{', '.join(sorted(unknown))}")
    event = str(raw.get("event") or "").strip()
    if not event:
        raise DetectionError(f"rule {rule_id}: event is required")
    where_raw = raw.get("where") or {}
    if not isinstance(where_raw, Mapping):
        raise DetectionError(f"rule {rule_id}: where must be an object")
    where: dict[str, str] = {}
    for key, value in where_raw.items():
        if key not in EVENT_FIELDS:
            raise DetectionError(f"rule {rule_id}: where key {key!r} is "
                                 "not an event field")
        where[str(key)] = _scalar(value)
    try:
        window_s = float(raw.get("window_s", 60.0))
        cooldown_s = float(raw.get("cooldown_s", window_s))
    except (TypeError, ValueError) as exc:
        raise DetectionError(f"rule {rule_id}: window_s must be numeric") from exc
    if not (0 < window_s <= 86_400):
        raise DetectionError(f"rule {rule_id}: window_s must be 0-86400")
    if not (0 <= cooldown_s <= 86_400):
        raise DetectionError(f"rule {rule_id}: cooldown_s must be 0-86400")
    threshold = raw.get("threshold", 1)
    if not isinstance(threshold, int) or isinstance(threshold, bool) \
            or threshold < 1:
        raise DetectionError(f"rule {rule_id}: threshold must be an integer >=1")

    if kind == "sequence":
        group_raw = raw.get("group_by") or ["peer_id"]
        if not isinstance(group_raw, list) or not group_raw:
            raise DetectionError(f"rule {rule_id}: group_by must be a "
                                 "non-empty list")
        group_by = tuple(str(item) for item in group_raw)
        for item in group_by:
            if item not in EVENT_FIELDS:
                raise DetectionError(f"rule {rule_id}: group_by field "
                                     f"{item!r} is unknown")
        return DetectionRule(
            id=rule_id, kind=kind, action=action, severity=severity,
            reason=reason, enabled=enabled, event=event, where=where,
            window_s=window_s, threshold=threshold, group_by=group_by,
            cooldown_s=cooldown_s)

    if threshold < 2:
        raise DetectionError(f"rule {rule_id}: correlation threshold must be >=2")
    group_field = str(raw.get("group_by") or "").strip()
    distinct_field = str(raw.get("distinct_by") or "").strip()
    if group_field not in EVENT_FIELDS:
        raise DetectionError(f"rule {rule_id}: group_by field is invalid")
    if distinct_field not in EVENT_FIELDS:
        raise DetectionError(f"rule {rule_id}: distinct_by field is invalid")
    return DetectionRule(
        id=rule_id, kind=kind, action=action, severity=severity,
        reason=reason, enabled=enabled, event=event, where=where,
        window_s=window_s, threshold=threshold, group_field=group_field,
        distinct_field=distinct_field, cooldown_s=cooldown_s)


def parse_pack(raw: Mapping[str, Any]) -> DetectionPack:
    if not isinstance(raw, Mapping):
        raise DetectionError("detection pack must be an object")
    unknown = set(raw) - {"version", "name", "rules"}
    if unknown:
        raise DetectionError(f"unknown pack fields: {', '.join(sorted(unknown))}")
    version = str(raw.get("version") or "").strip()
    if not version:
        raise DetectionError("detection pack needs a version")
    name = str(raw.get("name") or "unnamed").strip() or "unnamed"
    rows = raw.get("rules")
    if not isinstance(rows, list) or not rows:
        raise DetectionError("detection pack needs a non-empty rules list")
    rules = tuple(parse_rule(row) for row in rows)
    ids = [rule.id for rule in rules]
    if len(ids) != len(set(ids)):
        raise DetectionError("detection rule ids must be unique")
    return DetectionPack(version=version, name=name, rules=rules,
                         sha256=digest_json(raw), raw=json.loads(
                             json.dumps(raw, sort_keys=True)))


def load_pack(path: str | Path) -> DetectionPack:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    try:
        return parse_pack(raw)
    except DetectionError:
        raise
    except (TypeError, ValueError) as exc:
        raise DetectionError(f"cannot parse detection pack: {exc}") from exc


def _field_text(envelope: Mapping[str, Any], field_name: str) -> str:
    if field_name == "payload.content":
        value = (envelope.get("payload") or {}).get("content")
    elif field_name == "intent.summary":
        value = (envelope.get("intent") or {}).get("summary")
    elif field_name == "capability.name":
        value = (envelope.get("capability") or {}).get("name")
    elif field_name == "provenance.chain":
        value = (envelope.get("provenance") or {}).get("chain")
        if isinstance(value, list):
            value = ",".join(str(item) for item in value)
    elif field_name == "taint.origin":
        value = (envelope.get("taint") or {}).get("origin")
    else:
        value = None
    return value if isinstance(value, str) else ""


class DetectionEngine:
    """Stateful detector for one dialogue stream.

    The engine is fed relay events in order.  Content inspection is a separate
    call because it needs the envelope, not just the event.  All state is
    in-memory and deliberately bounded by windows and dialogue lifetime.
    """

    def __init__(self, pack: DetectionPack) -> None:
        self.pack = pack
        self._sequence: dict[tuple[str, tuple[Any, ...]], deque[float]] = \
            defaultdict(deque)
        self._correlation: dict[
            tuple[str, Any], list[tuple[float, str]]] = defaultdict(list)
        self._last_fire: dict[tuple[str, tuple[Any, ...]], float] = {}

    def _rate_ok(self, rule: DetectionRule, key: tuple[Any, ...],
                 ts: float) -> bool:
        last = self._last_fire.get((rule.id, key))
        if last is not None and ts - last < rule.cooldown_s:
            return False
        return True

    def inspect(self, envelope: Mapping[str, Any], ts: float) -> list[Match]:
        """Apply content rules to declared data fields only."""
        matches: list[Match] = []
        for rule in self.pack.enabled_rules():
            if rule.kind != "content" or rule.pattern is None:
                continue
            text = _field_text(envelope, str(rule.field))
            if not text:
                continue
            found = rule.pattern.search(text)
            if found is None:
                continue
            start, end = found.span()
            excerpt = text[max(0, start - 40):min(len(text), end + 40)]
            excerpt = " ".join(excerpt.split())[:240]
            matches.append(Match(
                rule_id=rule.id, kind=rule.kind, action=rule.action,
                severity=rule.severity, reason=rule.reason, ts=ts,
                message_id=str(envelope.get("message_id") or ""),
                peer_id=str((envelope.get("sender") or {}).get("peer_id") or ""),
                dialogue_id=str(envelope.get("correlation_id") or ""),
                evidence={
                    "field": rule.field,
                    "match": " ".join(found.group(0).split())[:160],
                    "excerpt": excerpt,
                    "content_sha256": sha256_hex(text),
                }))
        return matches

    def _where_matches(self, rule: DetectionRule,
                       event: Mapping[str, Any]) -> bool:
        return all(_scalar(event.get(key)) == value
                   for key, value in rule.where.items())

    def observe(self, event: Mapping[str, Any], ts: float) -> list[Match]:
        """Apply sequence and correlation rules to one relay event."""
        matches: list[Match] = []
        for rule in self.pack.enabled_rules():
            if rule.kind not in ("sequence", "correlation"):
                continue
            if event.get("kind") != rule.event:
                continue
            if not self._where_matches(rule, event):
                continue
            if rule.kind == "sequence":
                group = tuple(event.get(key) for key in rule.group_by)
                if any(item is None or item == "" for item in group):
                    continue
                key = (rule.id, group)
                bucket = self._sequence[key]
                bucket.append(ts)
                while bucket and bucket[0] < ts - rule.window_s:
                    bucket.popleft()
                if len(bucket) < rule.threshold:
                    continue
                if not self._rate_ok(rule, group, ts):
                    continue
                self._last_fire[(rule.id, group)] = ts
                matches.append(Match(
                    rule_id=rule.id, kind=rule.kind, action=rule.action,
                    severity=rule.severity, reason=rule.reason, ts=ts,
                    message_id=str(event.get("message_id") or ""),
                    peer_id=str(event.get("peer_id") or ""),
                    dialogue_id=str(event.get("dialogue_id") or ""),
                    evidence={
                        "count": len(bucket), "threshold": rule.threshold,
                        "window_s": rule.window_s,
                        "group_by": dict(zip(rule.group_by, group)),
                    }))
                continue

            value = event.get(str(rule.group_field))
            distinct = event.get(str(rule.distinct_field))
            if value is None or value == "" or distinct is None or distinct == "":
                continue
            key = (rule.id, value)
            bucket = self._correlation[key]
            bucket.append((ts, _scalar(distinct)))
            cutoff = ts - rule.window_s
            bucket[:] = [item for item in bucket if item[0] >= cutoff]
            peers = sorted({item[1] for item in bucket})
            if len(peers) < rule.threshold:
                continue
            if not self._rate_ok(rule, (value,), ts):
                continue
            self._last_fire[(rule.id, (value,))] = ts
            matches.append(Match(
                rule_id=rule.id, kind=rule.kind, action=rule.action,
                severity=rule.severity, reason=rule.reason, ts=ts,
                message_id=str(event.get("message_id") or ""),
                peer_id=str(event.get("peer_id") or ""),
                dialogue_id=str(event.get("dialogue_id") or ""),
                evidence={
                    "group": _scalar(value), "distinct_by": rule.distinct_field,
                    "distinct": peers, "threshold": rule.threshold,
                    "window_s": rule.window_s,
                }))
        return matches


def highest_action(matches: Iterable[Match]) -> str | None:
    best: str | None = None
    for match in matches:
        if best is None or ACTION_RANK[match.action] > ACTION_RANK[best]:
            best = match.action
    return best


def highest_severity(matches: Iterable[Match]) -> str | None:
    best: str | None = None
    for match in matches:
        if best is None or SEVERITY_RANK[match.severity] > SEVERITY_RANK[best]:
            best = match.severity
    return best
