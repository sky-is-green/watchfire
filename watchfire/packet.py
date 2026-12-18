"""Bounded, sanitized Focal packets for the advisory judge and reviewer."""

from __future__ import annotations

import hashlib
import html
import math
import re
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any, Iterable, Mapping

from .crypto import canonical_json, digest_json
from .evidence import redact_object
from .observation import Observation, ObservationError
from .trace import TraceError, TraceRecord

PACKET_SCHEMA = "watchfire.review-packet/v1"
DEFAULT_MAX_BYTES = 64 * 1024
DEFAULT_MAX_CURRENT = 32
DEFAULT_MAX_PRIOR = 12
DEFAULT_MAX_PROTOTYPES = 6
DEFAULT_MAX_POLICY_REFS = 16
DEFAULT_MAX_TEXT_CHARS = 512
DEFAULT_MAX_EVIDENCE = 32

_RAW_KEYS = {"content", "payload", "body", "raw", "text"}
_TAG_RE = re.compile(r"<[^>]*>")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_MD_REFERENCE_LINK_RE = re.compile(r"\[([^\]]+)\]\s*\[[^\]]*\]")
_MD_REFERENCE_DEFINITION_RE = re.compile(r"\[[^\]]+\]:\s*\S+")
_URL_RE = re.compile(
    r"(?i)\b(?:https?://|www\.|javascript:|data:|file:)\S+"
)


class PacketError(ValueError):
    """Base error for review packet operations."""


class PacketValidationError(PacketError):
    """An input or packet field violates the packet contract."""


class PacketLimitError(PacketError):
    """A valid packet cannot fit the configured byte limit."""


@dataclass(frozen=True)
class PacketLimits:
    max_bytes: int = DEFAULT_MAX_BYTES
    max_current: int = DEFAULT_MAX_CURRENT
    max_prior: int = DEFAULT_MAX_PRIOR
    max_prototypes: int = DEFAULT_MAX_PROTOTYPES
    max_policy_refs: int = DEFAULT_MAX_POLICY_REFS
    max_text_chars: int = DEFAULT_MAX_TEXT_CHARS
    max_evidence: int = DEFAULT_MAX_EVIDENCE

    def __post_init__(self) -> None:
        for name in (
            "max_bytes", "max_current", "max_prior", "max_prototypes",
            "max_policy_refs", "max_text_chars", "max_evidence",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise PacketValidationError(f"{name} must be a positive integer")


def _plain_json(value: Any, name: str, *, max_text_chars: int | None,
                seen: set[int] | None = None) -> Any:
    """Copy JSON data, rejecting payload keys and unsafe values at every depth."""
    if seen is None:
        seen = set()
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise PacketValidationError(f"{name} must not contain NUL")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise PacketValidationError(f"{name} must be valid UTF-8") from exc
        return value if max_text_chars is None else value[:max_text_chars]
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise PacketValidationError(f"{name} must not contain non-finite numbers")
        return value
    if isinstance(value, Mapping) or isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in seen:
            raise PacketValidationError(f"{name} must not contain circular references")
        seen.add(identity)
        try:
            if isinstance(value, Mapping):
                result: dict[str, Any] = {}
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise PacketValidationError(f"{name} object keys must be strings")
                    if "\x00" in key:
                        raise PacketValidationError(f"{name} object keys must not contain NUL")
                    try:
                        key.encode("utf-8")
                    except UnicodeEncodeError as exc:
                        raise PacketValidationError(
                            f"{name} object keys must be valid UTF-8"
                        ) from exc
                    if key.casefold() in _RAW_KEYS:
                        raise PacketValidationError(
                            f"{name} contains forbidden raw payload key {key!r}"
                        )
                    result[key] = _plain_json(
                        item, f"{name}.{key}", max_text_chars=max_text_chars,
                        seen=seen,
                    )
                return result
            return [
                _plain_json(item, f"{name}[{index}]",
                            max_text_chars=max_text_chars, seen=seen)
                for index, item in enumerate(value)
            ]
        finally:
            seen.remove(identity)
    raise PacketValidationError(f"{name} contains a non-JSON value")


def _sanitized(value: Any, name: str, limits: PacketLimits) -> Any:
    return _sanitize(value, name, limits, truncate=True)


def _sanitize(value: Any, name: str, limits: PacketLimits, *,
              truncate: bool) -> Any:
    normalized = _plain_json(value, name, max_text_chars=None)
    try:
        clean, _redactions = redact_object(normalized, path=name)
        clean = _plain_json(
            clean,
            name,
            max_text_chars=(limits.max_text_chars if truncate else None),
        )
        # Validate canonical JSON before it can be hashed or budgeted.
        canonical_json(clean)
    except PacketError:
        raise
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise PacketValidationError(f"{name} cannot be represented as JSON") from exc
    return clean


def _identifier(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise PacketValidationError(f"{name} must be a string")
    if not value.strip() or "\x00" in value or len(value) > 256:
        raise PacketValidationError(
            f"{name} must be a non-empty string of at most 256 characters without NUL"
        )
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PacketValidationError(f"{name} must be valid UTF-8") from exc
    clean, _ = redact_object(value, path=name)
    if clean != value or _TAG_RE.search(value) or _MD_LINK_RE.search(value) \
            or _URL_RE.search(value):
        raise PacketValidationError(f"{name} must not contain active or sensitive text")
    return value


def _iterable(value: object, name: str) -> Iterable[Any]:
    if isinstance(value, (str, bytes, Mapping)):
        raise PacketValidationError(f"{name} must be an iterable of entries")
    try:
        return iter(value)  # type: ignore[arg-type]
    except TypeError as exc:
        raise PacketValidationError(f"{name} must be iterable") from exc


def _trace_record(value: object, name: str) -> TraceRecord:
    try:
        if isinstance(value, TraceRecord):
            raw = value.to_dict()
        elif isinstance(value, Mapping):
            raw = value
        else:
            raise PacketValidationError(f"{name} must be a TraceRecord or mapping")
        # TraceRecord.from_dict validates shape and fields. Verify the digest
        # separately: the public constructor does not validate record_sha256.
        record = TraceRecord.from_dict(raw)
        body = record.to_dict()
        expected = digest_json({
            key: item for key, item in body.items() if key != "record_sha256"
        })
        if expected != record.record_sha256:
            raise PacketValidationError(
                f"{name}.record_sha256 does not match record contents"
            )
        return record
    except PacketValidationError:
        raise
    except (TraceError, TypeError, ValueError, RecursionError) as exc:
        raise PacketValidationError(f"{name} is malformed: {exc}") from exc


def _observation(value: object, name: str) -> Observation:
    try:
        if isinstance(value, Observation):
            raw = value.to_dict()
        elif isinstance(value, Mapping):
            raw = value
        else:
            raise PacketValidationError(f"{name} must be an Observation or mapping")
        if not isinstance(raw, Mapping):
            raise PacketValidationError(f"{name} must be a mapping")
        _plain_json(raw, name, max_text_chars=None)
        return Observation(**dict(raw))
    except PacketValidationError:
        raise
    except (ObservationError, TypeError, ValueError, RecursionError) as exc:
        raise PacketValidationError(f"{name} is malformed: {exc}") from exc


@dataclass(frozen=True)
class PacketRecord:
    """Sanitized projection of one validated trace record."""

    stage: str
    ts: str
    actor_type: str
    facts: Mapping[str, Any]
    inference: Mapping[str, Any]
    decision: Mapping[str, Any]
    record_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "ts": self.ts,
            "actor_type": self.actor_type,
            "facts": _copy_json(self.facts),
            "inference": _copy_json(self.inference),
            "decision": _copy_json(self.decision),
            "record_sha256": self.record_sha256,
        }


def _copy_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _copy_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copy_json(item) for item in value]
    return value


def _packet_record(record: TraceRecord, limits: PacketLimits) -> PacketRecord:
    actor = _sanitized(record.actor, "actor", limits)
    return PacketRecord(
        stage=record.stage,
        ts=record.ts,
        actor_type=actor["type"],
        facts=_sanitized(record.facts, "facts", limits),
        inference=_sanitized(record.inference, "inference", limits),
        decision=_sanitized(record.decision, "decision", limits),
        record_sha256=record.record_sha256,
    )


def _timestamp_order(value: str) -> tuple[int, Decimal]:
    try:
        base = datetime.fromisoformat(value[:19] + "+00:00")
        datetime.fromisoformat(value[:-1] + "+00:00")  # validate full precision form
        whole_seconds = (
            (base.toordinal() - 1) * 86_400
            + base.hour * 3_600 + base.minute * 60 + base.second
        )
        fraction_text = value[20:-1] if len(value) > 20 and value[19] == "." else ""
        fraction = Decimal("0." + fraction_text) if fraction_text else Decimal(0)
        return whole_seconds, fraction
    except (OverflowError, OSError, ValueError) as exc:
        raise PacketValidationError("trace timestamp is invalid") from exc


def _field_match(left: Mapping[str, Any], right: Mapping[str, Any],
                 key: str) -> bool:
    return key in left and key in right and left[key] is not None \
        and right[key] is not None and left[key] == right[key]


def _prior_rank(record: TraceRecord, facts: Mapping[str, Any],
                prior_facts: Mapping[str, Any] | None = None) -> int:
    prior_facts = record.facts if prior_facts is None else prior_facts
    if all(_field_match(prior_facts, facts, key)
           for key in ("peer_id", "destination", "protocol")):
        return 0
    if _field_match(prior_facts, facts, "peer_id"):
        return 1
    if _field_match(prior_facts, facts, "destination"):
        return 2
    return 3


def _add_unique_hashes(existing: list[str], values: Iterable[str], limit: int) -> None:
    known = set(existing)
    for value in values:
        if value not in known and len(existing) < limit:
            existing.append(value)
            known.add(value)


def _packet_id(trace_id: str, connection_id: str, first_hash: str | None) -> str:
    seed = canonical_json([trace_id, connection_id, first_hash or ""])
    return "pkt-" + hashlib.sha256(seed).hexdigest()[:16]


@dataclass(frozen=True)
class ReviewPacket:
    """Immutable packet envelope; ``to_dict`` returns detached plain JSON data."""

    schema: str
    packet_id: str
    trace_id: str
    connection_id: str
    dialogue_id: str
    facts: Mapping[str, Any]
    observation: Mapping[str, Any] | None
    current_records: list[PacketRecord]
    prior_records: list[PacketRecord]
    policy_refs: list[Mapping[str, Any]]
    prototypes: list[Mapping[str, Any]]
    missing: list[str]
    evidence_hashes: list[str]
    budget: Mapping[str, Any]
    packet_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "packet_id": self.packet_id,
            "trace_id": self.trace_id,
            "connection_id": self.connection_id,
            "dialogue_id": self.dialogue_id,
            "facts": _copy_json(self.facts),
            "observation": _copy_json(self.observation),
            "current_records": [record.to_dict() for record in self.current_records],
            "prior_records": [record.to_dict() for record in self.prior_records],
            "policy_refs": [_copy_json(item) for item in self.policy_refs],
            "prototypes": [_copy_json(item) for item in self.prototypes],
            "missing": list(self.missing),
            "evidence_hashes": list(self.evidence_hashes),
            "budget": _copy_json(self.budget),
            "packet_sha256": self.packet_sha256,
        }

    def render_text(self) -> str:
        """Render a compact non-active summary within the packet byte budget."""
        data = self.to_dict()
        lines = [
            "Focal review packet",
            f"Packet: {data['packet_id']}",
            f"Trace: {data['trace_id']} | Connection: {data['connection_id']} | "
            f"Dialogue: {data['dialogue_id']}",
            "Facts: " + canonical_json(data["facts"]).decode("utf-8"),
            "Observation: " + (
                canonical_json(data["observation"]).decode("utf-8")
                if data["observation"] is not None else "none"
            ),
        ]
        for label, records in (("Current", data["current_records"]),
                               ("Prior", data["prior_records"])):
            lines.append(f"{label} records ({len(records)}):")
            lines.extend(
                f"- {row['stage']} {row['ts']} actor={row['actor_type']} "
                f"sha256={row['record_sha256']} "
                f"facts={canonical_json(row['facts']).decode('utf-8')} "
                f"inference={canonical_json(row['inference']).decode('utf-8')} "
                f"decision={canonical_json(row['decision']).decode('utf-8')}"
                for row in records
            )
        lines.append("Policy refs: " + canonical_json(data["policy_refs"]).decode("utf-8"))
        lines.append("Prototypes: " + canonical_json(data["prototypes"]).decode("utf-8"))
        lines.append("Evidence hashes: " + ", ".join(data["evidence_hashes"]))
        lines.append("Missing: " + (", ".join(data["missing"]) or "none"))
        lines.append(
            "Budget: " + str(data["budget"]["used_bytes"]) + "/"
            + str(data["budget"]["max_bytes"]) + " bytes"
            + (" (truncated)" if data["budget"]["truncated"] else "")
        )

        text = "\n".join(lines)
        text = html.unescape(text)
        text = _MD_LINK_RE.sub(r"\1", text)
        text = _MD_REFERENCE_LINK_RE.sub(r"\1", text)
        text = _MD_REFERENCE_DEFINITION_RE.sub("[link removed]", text)
        text = _TAG_RE.sub(" ", text)
        text = _URL_RE.sub("[link removed]", text)
        text = "".join(char for char in text if char in "\n\t" or ord(char) >= 32)
        text = re.sub(r"\s+", " ", text).strip()
        byte_limit = int(self.budget["max_bytes"])
        encoded = text.encode("utf-8")
        if len(encoded) > byte_limit:
            text = encoded[:byte_limit].decode("utf-8", errors="ignore")
        return text


def _missing_list(*, no_current_records: bool, no_facts: bool,
                  no_policy_refs: bool, no_prototypes: bool,
                  no_prior_records: bool, prior_truncated: bool,
                  policy_truncated: bool, prototype_truncated: bool,
                  packet_budget_truncated: bool = False) -> list[str]:
    flags = (
        ("no_current_records", no_current_records),
        ("no_facts", no_facts),
        ("no_policy_refs", no_policy_refs),
        ("no_prototypes", no_prototypes),
        ("no_prior_records", no_prior_records),
        ("prior_truncated", prior_truncated),
        ("policy_truncated", policy_truncated),
        ("prototype_truncated", prototype_truncated),
        ("packet_budget_truncated", packet_budget_truncated),
    )
    return [name for name, condition in flags if condition]


def _finalize(body: dict[str, Any], limits: PacketLimits) -> dict[str, Any]:
    """Add a self-consistent byte count and packet digest."""
    budget = body["budget"]
    budget["max_bytes"] = limits.max_bytes
    budget["used_bytes"] = 0
    # The hash's value always has 64 ASCII characters; its presence is counted.
    for _ in range(4):
        measured = len(canonical_json({**body, "packet_sha256": "0" * 64}))
        if budget["used_bytes"] == measured:
            break
        budget["used_bytes"] = measured
    else:  # pragma: no cover - decimal length converges in at most two passes
        raise PacketError("packet byte accounting did not converge")
    body["packet_sha256"] = digest_json(body)
    actual = len(canonical_json(body))
    if actual != budget["used_bytes"]:
        # Updating a digit count can change the serialized length once more.
        budget["used_bytes"] = actual
        body["packet_sha256"] = digest_json(
            {key: value for key, value in body.items() if key != "packet_sha256"}
        )
        actual = len(canonical_json(body))
    if actual != budget["used_bytes"]:
        raise PacketError("packet byte accounting is inconsistent")
    return body


def _make_body(*, trace_id: str, connection_id: str, dialogue_id: str,
               facts: Mapping[str, Any], observation: Mapping[str, Any] | None,
               current_records: list[PacketRecord],
               prior_records: list[PacketRecord], policy_refs: list[Mapping[str, Any]],
               prototypes: list[Mapping[str, Any]], missing: list[str],
               evidence_hashes: list[str], packet_id: str,
               limits: PacketLimits, truncated: bool) -> dict[str, Any]:
    return {
        "schema": PACKET_SCHEMA,
        "packet_id": packet_id,
        "trace_id": trace_id,
        "connection_id": connection_id,
        "dialogue_id": dialogue_id,
        "facts": _copy_json(facts),
        "observation": _copy_json(observation),
        "current_records": [item.to_dict() for item in current_records],
        "prior_records": [item.to_dict() for item in prior_records],
        "policy_refs": [_copy_json(item) for item in policy_refs],
        "prototypes": [_copy_json(item) for item in prototypes],
        "missing": list(missing),
        "evidence_hashes": list(evidence_hashes),
        "budget": {
            "used_bytes": 0,
            "max_bytes": limits.max_bytes,
            "truncated": truncated,
        },
    }


def _fits(body: dict[str, Any], limits: PacketLimits) -> tuple[bool, dict[str, Any]]:
    try:
        finalized = _finalize(body, limits)
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise PacketValidationError("packet cannot be encoded as canonical JSON") from exc
    return finalized["budget"]["used_bytes"] <= limits.max_bytes, finalized


def build_review_packet(
    *,
    trace_id: str,
    connection_id: str,
    dialogue_id: str,
    records: Iterable[TraceRecord | Mapping[str, Any]],
    observations: Iterable[Observation | Mapping[str, Any]] = (),
    prior_records: Iterable[TraceRecord | Mapping[str, Any]] = (),
    policy_refs: Iterable[Mapping[str, Any]] = (),
    prototypes: Iterable[Mapping[str, Any]] = (),
    limits: PacketLimits | None = None,
) -> ReviewPacket:
    """Project bounded trace, hot observations, policies, and prototypes."""
    selected_limits = PacketLimits() if limits is None else limits
    if not isinstance(selected_limits, PacketLimits):
        raise PacketValidationError("limits must be a PacketLimits instance")
    trace_id = _identifier(trace_id, "trace_id")
    connection_id = _identifier(connection_id, "connection_id")
    dialogue_id = _identifier(dialogue_id, "dialogue_id")

    # The first record and a ring of the most recent max_current - 1 records
    # are sufficient to implement first + recent + last selection.
    current_tail: deque[tuple[PacketRecord, str]] = deque(
        maxlen=max(1, selected_limits.max_current - 1)
    )
    first_current: tuple[PacketRecord, str] | None = None
    current_count = 0
    latest_facts: Mapping[str, Any] | None = None
    latest_facts_for_matching: Mapping[str, Any] | None = None
    latest_labels: list[str] = []
    for index, value in enumerate(_iterable(records, "records")):
        record = _trace_record(value, f"records[{index}]")
        if (record.trace_id, record.connection_id, record.dialogue_id) != (
            trace_id, connection_id, dialogue_id,
        ):
            raise PacketValidationError(
                f"records[{index}] does not belong to the requested trace, connection, and dialogue"
            )
        summary = _packet_record(record, selected_limits)
        row = (summary, record.input_sha256)
        current_count += 1
        if first_current is None:
            first_current = row
        else:
            current_tail.append(row)
        if summary.facts:
            latest_facts = summary.facts
            latest_facts_for_matching = _sanitize(
                record.facts, "matching facts", selected_limits, truncate=False,
            )
        labels = _sanitize(
            record.inference.get("labels", []), "matching labels",
            selected_limits, truncate=False,
        )
        if isinstance(labels, list) and labels:
            latest_labels = [item for item in labels if isinstance(item, str)]

    if current_count <= selected_limits.max_current:
        selected_current = (
            ([first_current] if first_current is not None else [])
            + list(current_tail)
        )
    elif selected_limits.max_current == 1:
        selected_current = list(current_tail)[-1:]
    else:
        selected_current = ([first_current] if first_current is not None else []) \
            + list(current_tail)[-(selected_limits.max_current - 1):]
    current_summaries = [row[0] for row in selected_current]
    first_hash = first_current[0].record_sha256 if first_current else None

    # The hot buffer may be passed as a whole snapshot; only the target
    # connection/dialogue can supply this packet's fallback facts.
    newest_observation: Observation | None = None
    for index, value in enumerate(_iterable(observations, "observations")):
        observation = _observation(value, f"observations[{index}]")
        if (observation.connection_id != connection_id
                or observation.dialogue_id != dialogue_id):
            continue
        if (newest_observation is None
                or observation.last_seen > newest_observation.last_seen):
            newest_observation = observation
    observation_hints: Mapping[str, Any] | None = None
    if newest_observation is not None:
        observation_data = newest_observation.to_dict()
        hint_keys = ("labels", "confidence", "evidence_spans")
        observation_hints = _sanitized(
            {key: observation_data.get(key) for key in hint_keys},
            "observation", selected_limits,
        )
        observation_facts = _sanitized(
            {key: value for key, value in observation_data.items()
             if key not in hint_keys},
            "observation facts", selected_limits,
        )
    else:
        observation_data = {}
        observation_facts = {}
    if latest_facts is None and newest_observation is not None:
        facts = observation_facts
        facts_for_matching = _sanitize(
            observation_data, "matching facts", selected_limits, truncate=False,
        )
    elif latest_facts is not None:
        facts = latest_facts
        facts_for_matching = latest_facts_for_matching or latest_facts
    else:
        facts = {}
        facts_for_matching = {}
    if not latest_labels and newest_observation is not None:
        latest_labels = _sanitize(
            list(newest_observation.labels), "observation labels",
            selected_limits, truncate=False,
        )
    # Keep only the best bounded prior candidates; the input history itself is
    # never accumulated in memory.
    prior_best: list[
        tuple[int, int, Decimal, int, TraceRecord, PacketRecord]
    ] = []
    prior_count = 0
    for index, value in enumerate(_iterable(prior_records, "prior_records")):
        record = _trace_record(value, f"prior_records[{index}]")
        if record.connection_id == connection_id:
            raise PacketValidationError(
                f"prior_records[{index}] must come from another connection"
            )
        prior_count += 1
        summary = _packet_record(record, selected_limits)
        prior_facts = _sanitize(
            record.facts, "matching prior facts", selected_limits, truncate=False,
        )
        rank = _prior_rank(record, facts_for_matching, prior_facts)
        whole_seconds, fraction = _timestamp_order(record.ts)
        candidate = (
            rank, -whole_seconds, -fraction, index, record, summary,
        )
        prior_best.append(candidate)
        prior_best.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
        if len(prior_best) > selected_limits.max_prior:
            prior_best.pop()
    prior_truncated = prior_count > selected_limits.max_prior

    label_set = set(item for item in latest_labels if isinstance(item, str))
    matched_policies: list[Mapping[str, Any]] = []
    other_policies: list[Mapping[str, Any]] = []
    policy_count = 0
    for index, value in enumerate(_iterable(policy_refs, "policy_refs")):
        if not isinstance(value, Mapping):
            raise PacketValidationError(f"policy_refs[{index}] must be a mapping")
        clean = _sanitized(value, f"policy_refs[{index}]", selected_limits)
        match_value = _sanitize(
            value, f"matching policy_refs[{index}]", selected_limits,
            truncate=False,
        )
        policy_count += 1
        matched = any(
            _field_match(match_value, facts_for_matching, key)
            for key in ("peer_id", "destination", "capability")
        )
        bucket = matched_policies if matched else other_policies
        if len(bucket) < selected_limits.max_policy_refs:
            bucket.append(clean)
    selected_policies = matched_policies[:selected_limits.max_policy_refs]
    selected_policies.extend(
        other_policies[:max(0, selected_limits.max_policy_refs - len(selected_policies))]
    )
    policy_truncated = policy_count > selected_limits.max_policy_refs

    matched_prototypes: list[Mapping[str, Any]] = []
    other_prototypes: list[Mapping[str, Any]] = []
    prototype_count = 0
    for index, value in enumerate(_iterable(prototypes, "prototypes")):
        if not isinstance(value, Mapping):
            raise PacketValidationError(f"prototypes[{index}] must be a mapping")
        clean = _sanitized(value, f"prototypes[{index}]", selected_limits)
        match_value = _sanitize(
            value, f"matching prototypes[{index}]", selected_limits,
            truncate=False,
        )
        prototype_count += 1
        matched = any(
            label in label_set
            for key in ("label", "family")
            for label in (
                [match_value[key]] if isinstance(match_value.get(key), str)
                else match_value.get(key, []) if isinstance(match_value.get(key), list)
                else []
            )
        )
        bucket = matched_prototypes if matched else other_prototypes
        if len(bucket) < selected_limits.max_prototypes:
            bucket.append(clean)
    selected_prototypes = matched_prototypes[:selected_limits.max_prototypes]
    selected_prototypes.extend(
        other_prototypes[:max(0, selected_limits.max_prototypes - len(selected_prototypes))]
    )
    prototype_truncated = prototype_count > selected_limits.max_prototypes

    no_current_records = current_count == 0
    no_facts = not facts
    no_prior_records = prior_count == 0
    base_missing = _missing_list(
        no_current_records=no_current_records,
        no_facts=no_facts,
        no_policy_refs=policy_count == 0,
        no_prototypes=prototype_count == 0,
        no_prior_records=no_prior_records,
        prior_truncated=prior_truncated,
        policy_truncated=policy_truncated,
        prototype_truncated=prototype_truncated,
    )

    evidence_hashes: list[str] = []
    _add_unique_hashes(
        evidence_hashes,
        (row[0].record_sha256 for row in selected_current),
        selected_limits.max_evidence,
    )
    _add_unique_hashes(
        evidence_hashes,
        (row[1] for row in selected_current),
        selected_limits.max_evidence,
    )
    packet_id = _packet_id(trace_id, connection_id, first_hash)

    mandatory = _make_body(
        trace_id=trace_id, connection_id=connection_id, dialogue_id=dialogue_id,
        facts=facts, observation=observation_hints,
        current_records=current_summaries, prior_records=[],
        policy_refs=selected_policies, prototypes=[], missing=base_missing,
        evidence_hashes=evidence_hashes, packet_id=packet_id,
        limits=selected_limits, truncated=False,
    )
    fits_mandatory, mandatory_final = _fits(mandatory, selected_limits)
    if not fits_mandatory:
        raise PacketLimitError(
            "mandatory packet section exceeds max_bytes "
            f"({mandatory_final['budget']['used_bytes']} > {selected_limits.max_bytes})"
        )

    ordered_priors = [item[5] for item in prior_best]
    all_candidates = [
        ("prior", item) for item in ordered_priors
    ] + [("prototype", item) for item in selected_prototypes]
    full_prior_hashes = list(evidence_hashes)
    for record in prior_best:
        _add_unique_hashes(
            full_prior_hashes,
            (record[5].record_sha256, record[4].input_sha256),
            selected_limits.max_evidence,
        )
    full = _make_body(
        trace_id=trace_id, connection_id=connection_id, dialogue_id=dialogue_id,
        facts=facts, observation=observation_hints,
        current_records=current_summaries,
        prior_records=ordered_priors, policy_refs=selected_policies,
        prototypes=selected_prototypes, missing=base_missing,
        evidence_hashes=full_prior_hashes, packet_id=packet_id,
        limits=selected_limits, truncated=False,
    )
    fits_full, full_final = _fits(full, selected_limits)
    if fits_full:
        final_data = full_final
    else:
        truncated_missing = _missing_list(
            no_current_records=no_current_records,
            no_facts=no_facts,
            no_policy_refs=policy_count == 0,
            no_prototypes=True,
            no_prior_records=True,
            prior_truncated=prior_truncated,
            policy_truncated=policy_truncated,
            prototype_truncated=prototype_truncated,
            packet_budget_truncated=True,
        )
        selected_priors: list[PacketRecord] = []
        selected_proto: list[Mapping[str, Any]] = []
        selected_hashes = list(evidence_hashes)
        dropped = False
        current_body = _make_body(
            trace_id=trace_id, connection_id=connection_id, dialogue_id=dialogue_id,
            facts=facts, observation=observation_hints,
            current_records=current_summaries,
            prior_records=selected_priors, policy_refs=selected_policies,
            prototypes=selected_proto, missing=truncated_missing,
            evidence_hashes=selected_hashes, packet_id=packet_id,
            limits=selected_limits, truncated=True,
        )
        fits_truncated_base, current_final = _fits(current_body, selected_limits)
        for kind, item in all_candidates:
            candidate_priors = selected_priors + ([item] if kind == "prior" else [])
            candidate_prototypes = selected_proto + ([item] if kind == "prototype" else [])
            candidate_hashes = list(selected_hashes)
            if kind == "prior":
                prior_source = next(
                    row for row in prior_best if row[5] is item
                )
                _add_unique_hashes(
                    candidate_hashes,
                    (item.record_sha256, prior_source[4].input_sha256),
                    selected_limits.max_evidence,
                )
            candidate_missing = _missing_list(
                no_current_records=no_current_records,
                no_facts=no_facts,
                no_policy_refs=policy_count == 0,
                no_prototypes=(prototype_count == 0
                               or not candidate_prototypes),
                no_prior_records=(prior_count == 0 or not candidate_priors),
                prior_truncated=prior_truncated,
                policy_truncated=policy_truncated,
                prototype_truncated=prototype_truncated,
                packet_budget_truncated=True,
            )
            candidate_body = _make_body(
                trace_id=trace_id, connection_id=connection_id,
                dialogue_id=dialogue_id, facts=facts,
                observation=observation_hints,
                current_records=current_summaries,
                prior_records=candidate_priors,
                policy_refs=selected_policies,
                prototypes=candidate_prototypes,
                missing=candidate_missing,
                evidence_hashes=candidate_hashes,
                packet_id=packet_id, limits=selected_limits, truncated=True,
            )
            fits_candidate, candidate_final = _fits(candidate_body, selected_limits)
            if fits_candidate:
                selected_priors = candidate_priors
                selected_proto = candidate_prototypes
                selected_hashes = candidate_hashes
                current_final = candidate_final
            else:
                dropped = True
        if not dropped:
            # A full packet can exceed the limit only if its changed optional
            # hashes caused it; keep the explicit truncation state consistent.
            dropped = len(selected_priors) < len(ordered_priors) or \
                len(selected_proto) < len(selected_prototypes)
        if not dropped:
            raise PacketLimitError("packet cannot fit max_bytes")
        if current_final["budget"]["used_bytes"] > selected_limits.max_bytes:
            raise PacketLimitError(
                "mandatory packet section with packet_budget_truncated marker "
                f"exceeds max_bytes ({current_final['budget']['used_bytes']} > "
                f"{selected_limits.max_bytes})"
            )
        final_data = current_final

    # `packet_sha256` is over the exact returned content except its own field.
    packet_hash = final_data.pop("packet_sha256")
    if packet_hash != digest_json(final_data):
        raise PacketError("packet digest does not match its contents")
    if len(canonical_json({**final_data, "packet_sha256": packet_hash})) \
            != final_data["budget"]["used_bytes"]:
        raise PacketError("packet byte count does not match returned packet")
    final_data["packet_sha256"] = packet_hash

    # Finalize after optional selection to ensure the public frozen object gets
    # detached values and exactly the content that was hashed.
    return ReviewPacket(
        schema=final_data["schema"],
        packet_id=final_data["packet_id"],
        trace_id=final_data["trace_id"],
        connection_id=final_data["connection_id"],
        dialogue_id=final_data["dialogue_id"],
        facts=final_data["facts"],
        observation=final_data["observation"],
        current_records=[
            PacketRecord(**row) for row in final_data["current_records"]
        ],
        prior_records=[
            PacketRecord(**row) for row in final_data["prior_records"]
        ],
        policy_refs=final_data["policy_refs"],
        prototypes=final_data["prototypes"],
        missing=final_data["missing"],
        evidence_hashes=final_data["evidence_hashes"],
        budget=final_data["budget"],
        packet_sha256=final_data["packet_sha256"],
    )
