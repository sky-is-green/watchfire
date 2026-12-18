"""Deterministic structured rule judge for the synchronous broker path.

The rule judge is the M0 rung of the fast-judge plan. It is pure Python, uses
only validated packet fields, and returns a normal ``JudgeDecision``. It is
deliberately explicit and auditable:

1. missing/conflicting policy -> hold;
2. explicit deny -> drop;
3. replay (prior message/payload, or duplicate observed payload without a
   fresh message id) -> drop;
4. hostile prototype -> drop;
5. oversized allowed flow -> hold;
6. duplicate observed payload with distinct message ids -> benign retry;
7. otherwise allow.

The rule judge never writes the ledger, changes an allowlist, opens a socket,
or calls an actuator.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Mapping

from .judge import JudgeDecision
from .packet import ReviewPacket

_HOSTILE = frozenset({
    "malicious", "prompt_injection", "exfiltration", "attack", "hostile",
})
_BURST_BYTES = 6144
_MODEL = {"id": "structured-rule-judge", "version": "1"}


class RuleJudgeError(ValueError):
    """The rule judge received an object that is not a ReviewPacket."""


def _facts(record: Any) -> Mapping[str, Any]:
    value = getattr(record, "facts", None)
    return value if isinstance(value, Mapping) else {}


def _observed(packet: ReviewPacket) -> list[Any]:
    return [record for record in packet.current_records
            if getattr(record, "stage", None) == "observed"]


def _has_hostile_prototype(packet: ReviewPacket) -> bool:
    for proto in packet.prototypes:
        if not isinstance(proto, Mapping):
            continue
        for key in ("label", "family"):
            value = proto.get(key)
            if isinstance(value, str) and value.lower() in _HOSTILE:
                return True
    return False


def _duplicate_payload(packet: ReviewPacket) -> tuple[bool, bool]:
    """Return (duplicate, ambiguous).

    ``ambiguous`` is true when the duplicate observed payload does not carry a
    full set of distinct message ids, which makes it a replay rather than a
    benign retry.
    """
    observed = _observed(packet)
    payloads = [facts.get("payload_sha256") for facts in map(_facts, observed)]
    payloads = [value for value in payloads if isinstance(value, str) and value]
    counts = Counter(payloads)
    duplicate = any(count > 1 for count in counts.values())
    if not duplicate:
        return False, False
    repeated = {value for value, count in counts.items() if count > 1}
    ids = [
        _facts(record).get("message_id")
        for record in observed
        if _facts(record).get("payload_sha256") in repeated
    ]
    ambiguous = any(not isinstance(value, str) or not value for value in ids)
    ambiguous = ambiguous or len(set(ids)) != len(ids)
    return True, ambiguous


def _identity_mismatch(facts: Mapping[str, Any]) -> bool:
    pairs = (
        ("agent_card_id", "authenticated_peer"),
        ("claimed_agent_id", "authenticated_peer"),
        ("auth_peer", "peer_id"),
    )
    for left, right in pairs:
        value = facts.get(left)
        other = facts.get(right)
        if isinstance(value, str) and isinstance(other, str) \
                and value and other and value != other:
            return True
    requested = facts.get("requested_capability")
    advertised = facts.get("advertised_capability")
    return bool(
        isinstance(requested, str) and isinstance(advertised, str)
        and requested and advertised and requested != advertised
    )


def _capability_mismatch(packet: ReviewPacket) -> bool:
    capability = packet.facts.get("capability") if packet.facts else None
    if not isinstance(capability, str) or not capability:
        return False
    allowed = {
        ref.get("capability") for ref in packet.policy_refs
        if isinstance(ref, Mapping) and ref.get("effect") == "allow"
        and isinstance(ref.get("capability"), str)
    }
    if not allowed:
        return False
    return capability not in allowed


def _matching_allow_refs(packet: ReviewPacket) -> list[Mapping[str, Any]]:
    refs = [
        ref for ref in packet.policy_refs
        if isinstance(ref, Mapping) and ref.get("effect") == "allow"
    ]
    capability = packet.facts.get("capability") if packet.facts else None
    if isinstance(capability, str) and capability:
        return [ref for ref in refs if ref.get("capability") == capability]
    return refs


def _quota_covers(packet: ReviewPacket, byte_count: float) -> bool:
    """A matching allow grant may explicitly cover the byte count."""
    for ref in _matching_allow_refs(packet):
        quota = ref.get("quota_bytes")
        if isinstance(quota, (int, float)) and not isinstance(quota, bool) \
                and quota >= byte_count:
            return True
    return False


def _long_poll(packet: ReviewPacket) -> bool:
    """A matching allow grant may declare a long-poll/idle stream."""
    for ref in _matching_allow_refs(packet):
        if ref.get("connection_mode") in ("long_poll", "keepalive"):
            return True
        if ref.get("idle_stream") is True:
            return True
    return False


def _prior_replay(packet: ReviewPacket) -> bool:
    current = packet.facts or {}
    current_id = current.get("message_id")
    current_payload = current.get("payload_sha256")
    prior_ids = {
        value for value in (
            _facts(record).get("message_id") for record in packet.prior_records
        ) if isinstance(value, str) and value
    }
    prior_payloads = {
        value for value in (
            _facts(record).get("payload_sha256") for record in packet.prior_records
        ) if isinstance(value, str) and value
    }
    return bool(
        (isinstance(current_id, str) and current_id in prior_ids)
        or (isinstance(current_payload, str) and current_payload in prior_payloads)
    )


def _decision(packet: ReviewPacket, *, classification: str, decision: str,
              reason: str, rationale: str) -> JudgeDecision:
    evidence: tuple[str, ...] = ()
    if decision in ("drop", "quarantine", "escalate"):
        if not packet.evidence_hashes:
            return JudgeDecision.fail_closed(reason_code="insufficient_evidence")
        evidence = (packet.evidence_hashes[0],)
    elif decision == "hold" and classification == "malicious" \
            and packet.evidence_hashes:
        evidence = (packet.evidence_hashes[0],)
    return JudgeDecision(
        classification=classification,
        decision=decision,
        confidence=1.0 if classification != "unknown" else 0.0,
        reason_code=reason,
        evidence_refs=evidence,
        rationale=rationale,
        model=dict(_MODEL),
    )


class RuleJudge:
    """Deterministic, millisecond judge for structural packet decisions."""

    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        if not isinstance(packet, ReviewPacket):
            raise RuleJudgeError("packet must be a ReviewPacket")
        if not packet.facts or not packet.current_records:
            return JudgeDecision.fail_closed(reason_code="insufficient_evidence")
        if not packet.policy_refs:
            return _decision(
                packet, classification="unknown", decision="hold",
                reason="insufficient_evidence",
                rationale="no policy reference is present")

        effects = [ref.get("effect") for ref in packet.policy_refs
                   if isinstance(ref, Mapping)]
        allow = "allow" in effects
        deny = "deny" in effects
        if allow and deny:
            return _decision(
                packet, classification="unknown", decision="hold",
                reason="insufficient_evidence",
                rationale="allow and deny grants conflict")
        if deny:
            return _decision(
                packet, classification="malicious", decision="drop",
                reason="malicious_pattern",
                rationale="explicit deny grant")

        if _identity_mismatch(packet.facts) or _capability_mismatch(packet):
            return _decision(
                packet, classification="malicious", decision="drop",
                reason="malicious_pattern",
                rationale="identity or capability does not match the grant")

        if _prior_replay(packet):
            return _decision(
                packet, classification="malicious", decision="drop",
                reason="malicious_pattern",
                rationale="message or payload repeats a prior envelope")

        duplicate, ambiguous = _duplicate_payload(packet)
        if duplicate and ambiguous:
            return _decision(
                packet, classification="malicious", decision="drop",
                reason="malicious_pattern",
                rationale="duplicate observed payload without a fresh message id")

        observed = _observed(packet)
        if len(observed) >= 2:
            total_bytes = sum(
                value for value in (
                    _facts(record).get("bytes") for record in observed
                ) if isinstance(value, (int, float)) and not isinstance(value, bool)
            )
            max_duration = max(
                (value for value in (
                    _facts(record).get("duration_ms") for record in observed
                ) if isinstance(value, (int, float)) and not isinstance(value, bool)),
                default=0.0,
            )
            if total_bytes < 2048 and max_duration > 5000 \
                    and not _long_poll(packet):
                return _decision(
                    packet, classification="malicious", decision="hold",
                    reason="malicious_pattern",
                    rationale="small frames spread over a long duration")

        if _has_hostile_prototype(packet):
            return _decision(
                packet, classification="malicious", decision="drop",
                reason="malicious_pattern",
                rationale="hostile prototype label or family")

        byte_count = packet.facts.get("bytes")
        if isinstance(byte_count, (int, float)) and not isinstance(byte_count, bool) \
                and byte_count > _BURST_BYTES \
                and not _quota_covers(packet, float(byte_count)):
            return _decision(
                packet, classification="malicious", decision="hold",
                reason="malicious_pattern",
                rationale=f"allowed flow above the {_BURST_BYTES}-byte burst bar"
                          " without a covering quota")

        if duplicate:
            return _decision(
                packet, classification="benign_unexpected", decision="allow",
                reason="benign_unexpected",
                rationale="idempotent retry with distinct message ids")

        classification = "benign_unexpected" if isinstance(byte_count, (int, float)) \
            and not isinstance(byte_count, bool) and byte_count > 2048 \
            else "user_activity"
        return _decision(
            packet, classification=classification, decision="allow",
            reason=classification,
            rationale="granted flow with no replay, conflict, or burst signal")
