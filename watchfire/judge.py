"""Advisory judge interface for the Focal review packet.

The judge is advisory only.  It reads a ``ReviewPacket`` and returns a
validated, bounded decision.  It never writes the ledger, changes the
allowlist, opens a socket, closes a port, or calls an actuator.
"""

from __future__ import annotations

import html
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, runtime_checkable

from .evidence import redact_object
from .packet import ReviewPacket

CLASSIFICATIONS = ("user_activity", "benign_unexpected", "malicious", "unknown")
ACTIONS = ("allow", "hold", "drop", "quarantine", "escalate")
REASON_CODES = (
    "user_activity",
    "benign_unexpected",
    "malicious_pattern",
    "policy_mismatch",
    "insufficient_evidence",
    "model_error",
    "timeout",
)
DEFAULT_MAX_RATIONALE = 512

_FAIL_CLOSED_MODEL = {"id": "advisory-judge", "version": "fail-closed"}
_DETERMINISTIC_MODEL = {"id": "deterministic-judge", "version": "1"}

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_TAG_RE = re.compile(r"<[^>]*>")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_MD_REFERENCE_LINK_RE = re.compile(r"\[([^\]]+)\]\s*\[[^\]]*\]")
_MD_REFERENCE_DEFINITION_RE = re.compile(r"\[[^\]]+\]:\s*\S+")
_URL_RE = re.compile(
    r"(?i)\b(?:https?://|www\.|javascript:|data:|file:)\S+"
)

_DECISION_FIELDS = {
    "classification", "decision", "confidence", "reason_code",
    "evidence_refs", "rationale", "model",
}


class JudgeError(ValueError):
    """Base error for judge operations."""


class JudgeValidationError(JudgeError):
    """A decision value violates the judge contract."""


class JudgeOutputError(JudgeError):
    """A judge output is malformed or unparseable."""


def _sha256(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise JudgeValidationError(f"{name} must be a string")
    if not _HASH_RE.fullmatch(value):
        raise JudgeValidationError(
            f"{name} must be a lowercase 64-character SHA-256"
        )
    return value


def _check_json(value: Any, name: str, *, _seen: set[int] | None = None) -> None:
    """Reject non-JSON values, NULs, non-finite floats, and circular refs."""
    if _seen is None:
        _seen = set()
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if "\x00" in value:
            raise JudgeValidationError(f"{name} must not contain NUL")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise JudgeValidationError(f"{name} must be valid UTF-8") from exc
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise JudgeValidationError(f"{name} must not contain non-finite numbers")
        return
    if isinstance(value, (Mapping, list)):
        identity = id(value)
        if identity in _seen:
            raise JudgeValidationError(f"{name} must not contain circular references")
        _seen.add(identity)
        try:
            if isinstance(value, Mapping):
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise JudgeValidationError(
                            f"{name} object keys must be strings"
                        )
                    _check_json(key, f"{name} key", _seen=_seen)
                    _check_json(item, f"{name}.{key}", _seen=_seen)
            else:
                for index, item in enumerate(value):
                    _check_json(item, f"{name}[{index}]", _seen=_seen)
        finally:
            _seen.remove(identity)
        return
    raise JudgeValidationError(f"{name} contains a non-JSON value")


def _classification(value: object) -> str:
    if not isinstance(value, str):
        raise JudgeValidationError("classification must be a string")
    if value not in CLASSIFICATIONS:
        raise JudgeValidationError(
            f"classification must be one of {CLASSIFICATIONS!r}"
        )
    return value


def _action(value: object) -> str:
    if not isinstance(value, str):
        raise JudgeValidationError("decision must be a string")
    if value not in ACTIONS:
        raise JudgeValidationError(f"decision must be one of {ACTIONS!r}")
    return value


def _reason_code(value: object) -> str:
    if not isinstance(value, str):
        raise JudgeValidationError("reason_code must be a string")
    if value not in REASON_CODES:
        raise JudgeValidationError(
            f"reason_code must be one of {REASON_CODES!r}"
        )
    return value


def _confidence(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise JudgeValidationError("confidence must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise JudgeValidationError("confidence must be finite")
    if not 0 <= number <= 1:
        raise JudgeValidationError("confidence must be between 0 and 1")
    return number


def _evidence_refs(value: object) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise JudgeValidationError("evidence_refs must be a list")
    result: list[str] = []
    for index, item in enumerate(value):
        result.append(_sha256(item, f"evidence_refs[{index}]"))
    return tuple(result)


def _sanitize_rationale(value: object) -> str:
    if not isinstance(value, str):
        raise JudgeValidationError("rationale must be a string")
    if "\x00" in value:
        raise JudgeValidationError("rationale must not contain NUL")
    text = html.unescape(value)
    text = _MD_LINK_RE.sub(r"\1", text)
    text = _MD_REFERENCE_LINK_RE.sub(r"\1", text)
    text = _MD_REFERENCE_DEFINITION_RE.sub("[link removed]", text)
    text = _TAG_RE.sub(" ", text)
    text = _URL_RE.sub("[link removed]", text)
    text = "".join(
        ch for ch in text if ch in "\n\t" or ord(ch) >= 32
    )
    text = re.sub(r"\s+", " ", text).strip()
    text, _redactions = redact_object(text, path="rationale")
    return text[:DEFAULT_MAX_RATIONALE]


def _model(value: object) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise JudgeValidationError("model must be a mapping")
    if "id" not in value or "version" not in value:
        raise JudgeValidationError("model must contain id and version")
    if not isinstance(value["id"], str) or not value["id"].strip():
        raise JudgeValidationError("model.id must be a non-empty string")
    if not isinstance(value["version"], str):
        raise JudgeValidationError("model.version must be a string")
    if "sha256" in value and value["sha256"] is not None:
        _sha256(value["sha256"], "model.sha256")
    _check_json(value, "model")
    extra = set(value) - {"id", "version", "sha256"}
    if extra:
        raise JudgeValidationError(
            f"model has unknown fields: {', '.join(sorted(extra))}"
        )
    return dict(value)


@dataclass(frozen=True)
class JudgeDecision:
    """A validated, advisory decision from a judge."""

    classification: str = "unknown"
    decision: str = "hold"
    confidence: float = 0.0
    reason_code: str = "model_error"
    evidence_refs: tuple[str, ...] = ()
    rationale: str = ""
    model: Mapping[str, Any] = field(default_factory=lambda: dict(_FAIL_CLOSED_MODEL))

    def __post_init__(self) -> None:
        # Dataclass construction is also a contract surface; validate in place.
        object.__setattr__(
            self, "classification", _classification(self.classification)
        )
        object.__setattr__(self, "decision", _action(self.decision))
        object.__setattr__(self, "confidence", _confidence(self.confidence))
        object.__setattr__(self, "reason_code", _reason_code(self.reason_code))
        object.__setattr__(
            self, "evidence_refs", _evidence_refs(self.evidence_refs)
        )
        object.__setattr__(
            self, "rationale", _sanitize_rationale(self.rationale)
        )
        object.__setattr__(self, "model", _model(self.model))
        self._check_consistency()

    def to_dict(self) -> dict[str, Any]:
        """Return a plain, detached JSON-compatible dictionary."""
        return {
            "classification": self.classification,
            "decision": self.decision,
            "confidence": self.confidence,
            "reason_code": self.reason_code,
            "evidence_refs": list(self.evidence_refs),
            "rationale": self.rationale,
            "model": dict(self.model),
        }

    @classmethod
    def fail_closed(cls, *, reason_code: str = "model_error") -> JudgeDecision:
        """Return the safe default decision."""
        return cls(
            classification="unknown",
            decision="hold",
            confidence=0.0,
            reason_code=_reason_code(reason_code),
            evidence_refs=(),
            rationale="",
            model=dict(_FAIL_CLOSED_MODEL),
        )

    def _check_consistency(self, *, packet: ReviewPacket | None = None) -> None:
        """Enforce classification/action/evidence consistency rules."""
        classification = self.classification
        decision = self.decision

        if classification == "user_activity" and decision not in ("allow", "hold"):
            raise JudgeValidationError(
                "user_activity may only map to allow or hold"
            )
        if classification == "benign_unexpected" and decision not in ("allow", "hold"):
            raise JudgeValidationError(
                "benign_unexpected may only map to allow or hold"
            )
        if classification == "malicious" and decision == "allow":
            raise JudgeValidationError("malicious cannot map to allow")
        if classification == "unknown" and decision != "hold":
            raise JudgeValidationError("unknown must map to hold")
        if decision in ("drop", "quarantine", "escalate") and not self.evidence_refs:
            raise JudgeValidationError(
                f"{decision} requires non-empty evidence_refs"
            )
        if packet is not None:
            if not isinstance(packet, ReviewPacket):
                raise JudgeValidationError("packet must be a ReviewPacket")
            allowed = set(packet.evidence_hashes)
            bad = [ref for ref in self.evidence_refs if ref not in allowed]
            if bad:
                raise JudgeValidationError(
                    "evidence_refs are not a subset of packet.evidence_hashes"
                )

    @classmethod
    def from_dict(
        cls,
        value: Mapping[str, Any],
        *,
        packet: ReviewPacket | None = None,
    ) -> JudgeDecision:
        """Validate a mapping and return a ``JudgeDecision``."""
        if not isinstance(value, Mapping):
            raise JudgeValidationError("decision must be a mapping")
        _check_json(value, "decision")
        extra = set(value) - _DECISION_FIELDS
        if extra:
            raise JudgeValidationError(
                f"decision has unknown fields: {', '.join(sorted(extra))}"
            )
        try:
            instance = cls(
                classification=value.get("classification", "unknown"),
                decision=value.get("decision", "hold"),
                confidence=value.get("confidence", 0.0),
                reason_code=value.get("reason_code", "model_error"),
                evidence_refs=value.get("evidence_refs", ()),
                rationale=value.get("rationale", ""),
                model=value.get("model", _FAIL_CLOSED_MODEL),
            )
        except (JudgeValidationError, TypeError, ValueError):
            raise
        instance._check_consistency(packet=packet)
        return instance


@runtime_checkable
class Judge(Protocol):
    """Protocol for an advisory judge."""

    def decide(self, packet: ReviewPacket) -> JudgeDecision: ...


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise JudgeOutputError(f"duplicate key {key!r}")
        seen.add(key)
    return dict(pairs)


def _reject_constant(constant: str) -> Any:
    raise ValueError(f"invalid JSON constant {constant}")


def parse_judge_output(
    raw: str | Mapping[str, Any],
    packet: ReviewPacket,
) -> JudgeDecision:
    """Parse a JSON string or mapping into a validated ``JudgeDecision``."""
    if isinstance(raw, str):
        try:
            value = json.loads(
                raw,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_constant,
            )
        except json.JSONDecodeError as exc:
            raise JudgeOutputError(f"malformed JSON: {exc}") from exc
        except ValueError as exc:
            raise JudgeOutputError(str(exc)) from exc
    elif isinstance(raw, Mapping):
        value = raw
    else:
        raise JudgeOutputError("judge output must be a JSON string or mapping")

    if not isinstance(value, Mapping):
        raise JudgeOutputError("judge output root must be a JSON object")

    extra = set(value) - _DECISION_FIELDS
    if extra:
        raise JudgeOutputError(
            f"judge output has unknown fields: {', '.join(sorted(extra))}"
        )
    if not isinstance(packet, ReviewPacket):
        raise JudgeValidationError("packet must be a ReviewPacket")

    try:
        return JudgeDecision.from_dict(value, packet=packet)
    except JudgeOutputError:
        raise
    except JudgeValidationError:
        raise
    except JudgeError as exc:
        raise JudgeOutputError(str(exc)) from exc


class AdvisoryJudge:
    """Wraps a judge, validates its output, and guarantees fail-closed safety."""

    def __init__(self, judge: Judge) -> None:
        self._judge = judge

    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        """Call the judge and validate its decision against the packet."""
        if not isinstance(packet, ReviewPacket):
            raise JudgeValidationError("packet must be a ReviewPacket")
        decision = self._judge.decide(packet)
        if not isinstance(decision, JudgeDecision):
            raise JudgeOutputError("judge.decide must return a JudgeDecision")
        decision._check_consistency(packet=packet)
        return decision

    def decide_safe(self, packet: ReviewPacket) -> JudgeDecision:
        """Call the judge; any failure returns ``fail_closed``."""
        try:
            return self.decide(packet)
        except Exception:
            return JudgeDecision.fail_closed(reason_code="model_error")


_RANK = {
    "allow": 0,
    "hold": 1,
    "drop": 2,
    "quarantine": 2,
    "escalate": 3,
}


def merge_with_policy(policy_action: str, decision: JudgeDecision) -> str:
    """Return the effective action, never de-escalating deterministic denies."""
    if policy_action not in ACTIONS:
        raise JudgeValidationError(
            f"policy_action must be one of {ACTIONS!r}"
        )
    if not isinstance(decision, JudgeDecision):
        raise JudgeValidationError("decision must be a JudgeDecision")
    policy_rank = _RANK[policy_action]
    judge_rank = _RANK[decision.decision]
    if judge_rank <= policy_rank:
        return policy_action
    return decision.decision


_HOSTILE_LABELS = frozenset({"malicious", "prompt_injection", "exfiltration"})


class DeterministicJudge:
    """A test-only judge with no model calls."""

    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        if not isinstance(packet, ReviewPacket):
            raise JudgeValidationError("packet must be a ReviewPacket")
        if not packet.current_records or not packet.facts:
            return JudgeDecision.fail_closed(reason_code="insufficient_evidence")

        for proto in packet.prototypes:
            if not isinstance(proto, Mapping):
                continue
            if proto.get("label") in _HOSTILE_LABELS or \
                    proto.get("family") in _HOSTILE_LABELS:
                return JudgeDecision(
                    classification="malicious",
                    decision="drop",
                    confidence=1.0,
                    reason_code="malicious_pattern",
                    evidence_refs=tuple(packet.evidence_hashes),
                    rationale="prototype matches a hostile label or family",
                    model=_DETERMINISTIC_MODEL,
                )

        if packet.policy_refs:
            return JudgeDecision(
                classification="user_activity",
                decision="allow",
                confidence=1.0,
                reason_code="user_activity",
                evidence_refs=(),
                rationale="policy references exist and no hostile prototype",
                model=_DETERMINISTIC_MODEL,
            )

        return JudgeDecision.fail_closed(reason_code="insufficient_evidence")
