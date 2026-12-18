"""The interop relay: authentication, replay protection, capability policy,
rate limiting, quarantine, detection, and local control requests.

The relay is the enforcement point between peers.  It never executes peer
content and has no tool bus.  A delivered message is placed in a local inbox as
inert data.  A quarantine is still stored for evidence; it is simply not
delivered.

Containment honesty: a relay can prevent delivery, freeze a peer, and ask Hive
to cease a *locally mapped* session.  It cannot undo a message that was already
delivered, and it is not a kernel or network boundary.
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol

from .client import HiveClient, HiveClientError
from .crypto import sha256_hex
from .detection import DetectionEngine, Match, highest_action
from .envelope import ValidatedEnvelope, validate_envelope
from .hold import HoldError, HoldQueue
from .identity import KeyRegistry
from .trace import TraceError, TraceLedger
from .protocol import (
    MAX_CLOCK_SKEW_S,
    MAX_HOPS,
    MAX_PAYLOAD_BYTES,
    MAX_TTL_S,
    ProtocolError,
    is_forbidden_capability,
)


class Clock:
    """Mutable clock used by the lab to make time deterministic."""

    def __init__(self, value: float = 0.0) -> None:
        self.value = float(value)

    def __call__(self) -> float:
        return self.value


@dataclass(frozen=True)
class RelayPolicy:
    local_peer_id: str
    session_id: str = ""
    conversation_id: str = ""
    max_ttl_s: int = MAX_TTL_S
    max_clock_skew_s: int = MAX_CLOCK_SKEW_S
    max_payload_bytes: int = MAX_PAYLOAD_BYTES
    max_hops: int = MAX_HOPS
    rate_capacity: int = 5
    rate_refill_per_s: float = 2.0
    cease_enabled: bool = True
    grants: Mapping[tuple[str, str], frozenset[str]] = field(
        default_factory=dict)

    def allows(self, sender: str, recipient: str, capability: str) -> bool:
        allowed = self.grants.get((sender, recipient), frozenset())
        return capability in allowed


class ControlSink(Protocol):
    def cease(self, *, dialogue_id: str, session_id: str,
              conversation_id: str, peer_id: str, reason: str,
              rule: str) -> dict[str, Any]:
        ...


class RecordingControl:
    """Mock Hive control for offline tests and the lab."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def cease(self, *, dialogue_id: str, session_id: str,
              conversation_id: str, peer_id: str, reason: str,
              rule: str) -> dict[str, Any]:
        call = {
            "action": "cease",
            "dialogue_id": dialogue_id,
            "session_id": session_id,
            "conversation_id": conversation_id,
            "peer_id": peer_id,
            "reason": reason,
            "rule": rule,
        }
        self.calls.append(call)
        return {"status": "recorded", "applied": False,
                "note": "mock control; no live session was stopped"}


class HiveControl:
    """Call Hive's local cease API for a configured local session mapping."""

    def __init__(self, client: HiveClient) -> None:
        self.client = client

    def cease(self, *, dialogue_id: str, session_id: str,
              conversation_id: str, peer_id: str, reason: str,
              rule: str) -> dict[str, Any]:
        if not session_id and not conversation_id:
            return {"status": "not_mapped", "applied": False,
                    "note": "no local Hive session configured for this relay"}
        try:
            response = self.client.cease(
                conversation_id=conversation_id,
                session_id=session_id,
                reason=f"interop peer {peer_id}: {reason}",
                rule=rule,
                revoke_grants=True,
            )
            return {"status": "sent", "applied": True, "response": response}
        except HiveClientError as exc:
            return {"status": "error", "applied": False, "error": str(exc)}


class ReplayCache:
    """Per-peer nonce, sequence, and message-id freshness state."""

    def __init__(self) -> None:
        self._nonces: dict[tuple[str, str, str], float] = {}
        self._message_ids: dict[tuple[str, str], float] = {}
        self._last_sequence: dict[tuple[str, str], int] = {}

    def check(self, envelope: ValidatedEnvelope) -> ProtocolError | None:
        raw = envelope.envelope
        peer = envelope.peer_id
        key_id = envelope.sender_key.key_id
        nonce = str(raw["nonce"])
        message_id = envelope.message_id
        if self._nonces.get((peer, key_id, nonce), -1.0) > 0:
            return ProtocolError("replay.nonce",
                                 "this nonce has already been used")
        if self._message_ids.get((peer, message_id), -1.0) > 0:
            return ProtocolError("replay.message_id",
                                 "this message id has already been seen")
        last = self._last_sequence.get((peer, key_id))
        if last is not None and int(raw["sequence"]) <= last:
            return ProtocolError("replay.sequence",
                                 "sequence is not greater than the last accepted "
                                 "sequence for this sender key")
        return None

    def commit(self, envelope: ValidatedEnvelope, *,
               retention_s: float = 600.0) -> None:
        now = time.time()
        raw = envelope.envelope
        peer = envelope.peer_id
        key_id = envelope.sender_key.key_id
        expiry = max(now + retention_s, envelope.expires_at)
        self._nonces[(peer, key_id, str(raw["nonce"]))] = expiry
        self._message_ids[(peer, envelope.message_id)] = expiry
        self._last_sequence[(peer, key_id)] = max(
            int(raw["sequence"]),
            self._last_sequence.get((peer, key_id), 0))
        if len(self._nonces) > 20_000:
            self._prune(now)

    def _prune(self, now: float) -> None:
        self._nonces = {key: expiry for key, expiry in self._nonces.items()
                        if expiry > now}
        self._message_ids = {key: expiry
                             for key, expiry in self._message_ids.items()
                             if expiry > now}


class RateLimiter:
    """Per-peer token bucket.  State is intentionally local and bounded."""

    def __init__(self, capacity: int, refill_per_s: float) -> None:
        self.capacity = max(1, int(capacity))
        self.refill_per_s = max(0.0, float(refill_per_s))
        self._tokens: dict[str, float] = {}
        self._last: dict[str, float] = {}

    def allow(self, peer_id: str, now: float) -> bool:
        tokens = self._tokens.get(peer_id, float(self.capacity))
        last = self._last.get(peer_id)
        if last is not None:
            tokens = min(self.capacity,
                         tokens + max(0.0, now - last) * self.refill_per_s)
        self._last[peer_id] = now
        if tokens >= 1.0:
            self._tokens[peer_id] = tokens - 1.0
            return True
        self._tokens[peer_id] = tokens
        return False


@dataclass
class RelayResult:
    validated: bool
    disposition: str
    reason_code: str
    reason: str = ""
    message_id: str = ""
    peer_id: str = ""
    dialogue_id: str = ""
    capability: str = ""
    payload_sha256: str = ""
    rule_ids: tuple[str, ...] = ()
    ceasing: bool = False
    content_inspected: bool = False

    @property
    def delivered(self) -> bool:
        return self.disposition == "delivered"

    def to_dict(self) -> dict[str, Any]:
        return {
            "validated": self.validated,
            "disposition": self.disposition,
            "delivered": self.delivered,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "message_id": self.message_id,
            "peer_id": self.peer_id,
            "dialogue_id": self.dialogue_id,
            "capability": self.capability,
            "payload_sha256": self.payload_sha256,
            "rule_ids": list(self.rule_ids),
            "ceasing": self.ceasing,
            "content_inspected": self.content_inspected,
        }


@dataclass
class QuarantineEntry:
    ts: float
    dialogue_id: str
    peer_id: str
    message_id: str
    reason_code: str
    reason: str
    rule_ids: tuple[str, ...]
    raw: Any


class Relay:
    def __init__(self, *, registry: KeyRegistry, policy: RelayPolicy,
                 detector: DetectionEngine, control: ControlSink | None = None,
                 clock: Callable[[], float] | None = None,
                 hold_queue: HoldQueue | None = None,
                 trace_ledger: TraceLedger | None = None) -> None:
        if hold_queue is not None and not isinstance(hold_queue, HoldQueue):
            raise TypeError("hold_queue must be a HoldQueue or None")
        if trace_ledger is not None and not isinstance(trace_ledger, TraceLedger):
            raise TypeError("trace_ledger must be a TraceLedger or None")
        self.registry = registry
        self.policy = policy
        self.detector = detector
        self.control = control or RecordingControl()
        self.clock = clock or time.time
        self.hold_queue = hold_queue
        self.trace_ledger = trace_ledger
        self.replay = ReplayCache()
        self.limiter = RateLimiter(policy.rate_capacity,
                                   policy.rate_refill_per_s)
        self.events: list[dict[str, Any]] = []
        self.records: list[dict[str, Any]] = []
        self.quarantine: list[QuarantineEntry] = []
        self.inboxes: dict[str, list[dict[str, Any]]] = {}
        self.control_actions: list[dict[str, Any]] = []
        self.frozen_peers: set[str] = set()
        self.frozen_dialogues: set[str] = set()
        self._ceased: dict[str, dict[str, Any]] = {}
        self._current: dict[str, Any] | None = None

    # -- event plumbing -------------------------------------------------
    def _append_event(self, event: dict[str, Any]) -> None:
        self.events.append(event)
        if self._current is not None:
            self._current["events"].append(event)

    def _event(self, kind: str, ts: float, **fields: Any) -> list[Match]:
        event = {"ts": round(float(ts), 6), "kind": kind}
        for key, value in fields.items():
            if value is not None and value != "":
                event[key] = value
        self._append_event(event)
        matches = self.detector.observe(event, ts)
        for match in matches:
            self._append_event({
                "ts": round(float(ts), 6),
                "kind": "detection.sequence",
                "match_kind": match.kind,
                "rule_id": match.rule_id,
                "action": match.action,
                "severity": match.severity,
                "reason": match.reason,
                "message_id": match.message_id,
                "peer_id": match.peer_id,
                "dialogue_id": match.dialogue_id,
                "evidence": dict(match.evidence),
            })
        return matches

    def _finish(self, record: dict[str, Any], result: RelayResult,
                matches: list[Match] = ()) -> RelayResult:
        record["result"] = result.to_dict()
        record["matches"] = [match.to_dict() for match in matches]
        return result

    def _quarantine(self, *, ts: float, raw: Any, result: RelayResult,
                    matches: list[Match]) -> None:
        entry = QuarantineEntry(
            ts=ts, dialogue_id=result.dialogue_id, peer_id=result.peer_id,
            message_id=result.message_id, reason_code=result.reason_code,
            reason=result.reason,
            rule_ids=tuple(match.rule_id for match in matches),
            raw=copy.deepcopy(raw))
        self.quarantine.append(entry)
        self._hold_quarantine(entry)
        self._trace_quarantine(entry, ceasing=result.ceasing)

    def _hold_quarantine(self, entry: QuarantineEntry) -> None:
        """Add metadata to the shared review queue; never store raw content."""
        if self.hold_queue is None or not entry.message_id:
            return
        payload_sha = self._payload_sha(entry.raw)
        if not payload_sha:
            return
        rule_ids = tuple(dict.fromkeys(entry.rule_ids))
        try:
            self.hold_queue.hold(
                dialogue_id=entry.dialogue_id or "dialogue-unidentified",
                peer_id=entry.peer_id or "peer:unidentified",
                message_id=entry.message_id,
                payload_sha256=payload_sha,
                reason_code=entry.reason_code or "quarantined",
                rule_ids=rule_ids,
            )
        except HoldError as exc:
            # Duplicate or full queue: the quarantine still exists, but the
            # review queue could not accept it.  Keep the failure visible.
            self.events.append({
                "ts": round(float(entry.ts), 6),
                "kind": "hold.failed",
                "message_id": entry.message_id,
                "peer_id": entry.peer_id,
                "dialogue_id": entry.dialogue_id,
                "reason": str(exc)[:240],
            })

    def _trace_quarantine(self, entry: QuarantineEntry, *,
                          ceasing: bool) -> None:
        """Append metadata-only quarantine records to the shared trace."""
        if self.trace_ledger is None or not entry.message_id:
            return
        trace_id = f"trace-{entry.message_id}"
        connection_id = f"conn-{entry.message_id}"
        dialogue_id = entry.dialogue_id or "dialogue-unidentified"
        payload_sha = self._payload_sha(entry.raw)
        actor = {"type": "watcher", "id": "watcher:relay", "version": "1"}
        facts = {
            "reason_code": entry.reason_code or "quarantined",
            "rule_ids": list(dict.fromkeys(entry.rule_ids)),
        }
        try:
            self.trace_ledger.append(
                stage="observed", trace_id=trace_id,
                connection_id=connection_id, dialogue_id=dialogue_id,
                actor=actor, facts=facts,
                inference={"labels": ["quarantined"], "confidence": 1.0,
                           "evidence_spans": []},
                decision={"action": "hold", "reason_code": "relay.quarantine",
                          "policy_refs": []},
                input_sha256=payload_sha or None,
            )
            self.trace_ledger.append(
                stage="enforced", trace_id=trace_id,
                connection_id=connection_id, dialogue_id=dialogue_id,
                actor=actor, facts=facts,
                inference={"labels": ["quarantined"], "confidence": 1.0,
                           "evidence_spans": []},
                decision={
                    "action": "escalate" if ceasing else "hold",
                    "reason_code": "relay.cease" if ceasing else "relay.hold",
                    "policy_refs": [],
                },
                input_sha256=payload_sha or None,
            )
        except TraceError as exc:
            self.events.append({
                "ts": round(float(entry.ts), 6),
                "kind": "trace.failed",
                "message_id": entry.message_id,
                "reason": str(exc)[:240],
            })

    @staticmethod
    def _payload_sha(raw: Any) -> str:
        if not isinstance(raw, Mapping):
            return ""
        payload = raw.get("payload")
        if not isinstance(payload, Mapping):
            return ""
        digest = payload.get("sha256")
        if isinstance(digest, str) and len(digest) == 64:
            return digest
        content = payload.get("content")
        if isinstance(content, str):
            return sha256_hex(content.encode("utf-8"))
        return ""

    def _request_cease(self, *, ts: float, dialogue_id: str, peer_id: str,
                       reason: str, rule: str) -> dict[str, Any]:
        key = dialogue_id or peer_id
        if key in self._ceased:
            return self._ceased[key]
        call = {
            "ts": round(float(ts), 6), "dialogue_id": dialogue_id,
            "peer_id": peer_id, "reason": reason, "rule": rule,
        }
        self._event("control.requested", ts, dialogue_id=dialogue_id,
                    peer_id=peer_id, rule_id=rule, reason=reason)
        if not self.policy.cease_enabled:
            result = {"status": "disabled", "applied": False}
        else:
            result = self.control.cease(
                dialogue_id=dialogue_id,
                session_id=self.policy.session_id,
                conversation_id=self.policy.conversation_id,
                peer_id=peer_id, reason=reason, rule=rule)
        action = {**call, "result": result}
        self.control_actions.append(action)
        self._ceased[key] = action
        self._event("control.result", ts, dialogue_id=dialogue_id,
                    peer_id=peer_id, rule_id=rule,
                    reason=str(result.get("status") or ""))
        if dialogue_id:
            self.frozen_dialogues.add(dialogue_id)
        if peer_id:
            self.frozen_peers.add(peer_id)
        return action

    def _contain(self, *, ts: float, raw: Any, result: RelayResult,
                 matches: list[Match], fallback_reason: str) -> RelayResult:
        action = highest_action(matches)
        if action not in ("quarantine", "cease"):
            return result
        rule_ids = tuple(match.rule_id for match in matches)
        if action == "cease":
            rule = rule_ids[0] if rule_ids else fallback_reason
            primary = matches[0] if matches else None
            reason = primary.reason if primary else fallback_reason
            self._request_cease(ts=ts, dialogue_id=result.dialogue_id,
                                peer_id=result.peer_id, reason=reason,
                                rule=rule)
            result.ceasing = True
        result.disposition = "quarantined"
        detected_reason = "; ".join(match.reason for match in matches)[:1000]
        # Keep the proximate rejection code (replay, rate, capability, auth)
        # when there is one; the detection rule is carried separately.  Only a
        # message that was otherwise deliverable gets a detection.* code.
        if result.reason_code in ("", "delivered", "message validated"):
            result.reason_code = ("detection.cease" if action == "cease"
                                  else "detection.quarantine")
            result.reason = detected_reason
        elif detected_reason:
            result.reason = f"{result.reason} | {detected_reason}"[:1000]
        result.rule_ids = rule_ids
        self._quarantine(ts=ts, raw=raw, result=result, matches=matches)
        self._event("message.quarantined", ts,
                    dialogue_id=result.dialogue_id, peer_id=result.peer_id,
                    message_id=result.message_id,
                    payload_sha256=result.payload_sha256,
                    reason_code=result.reason_code,
                    rule_id=rule_ids[0] if rule_ids else None,
                    action=action)
        return result

    # -- capability policy ---------------------------------------------
    def _check_capability(self, envelope: ValidatedEnvelope,
                          ts: float) -> None:
        name = envelope.capability
        if is_forbidden_capability(name):
            raise ProtocolError("capability.forbidden",
                                f"capability {name!r} is forbidden")
        sender_manifest = self.registry.manifest(envelope.peer_id)
        if sender_manifest is None:
            raise ProtocolError("capability.no_manifest",
                                "sender has no registered capability manifest")
        if sender_manifest.get("_expires_epoch", 0) <= ts:
            raise ProtocolError("capability.manifest_expired",
                                "sender capability manifest has expired")
        if name not in sender_manifest.get("requests", []):
            raise ProtocolError("capability.not_in_sender_manifest",
                                f"sender did not declare it may request {name!r}")
        recipient = str(envelope.envelope["recipient"]["peer_id"])
        recipient_manifest = self.registry.manifest(recipient)
        if recipient_manifest is None:
            raise ProtocolError("capability.no_recipient_manifest",
                                "recipient has no registered manifest")
        if recipient_manifest.get("_expires_epoch", 0) <= ts:
            raise ProtocolError("capability.recipient_manifest_expired",
                                "recipient capability manifest has expired")
        provided = self.registry.provided(recipient)
        if name not in provided:
            raise ProtocolError("capability.not_provided",
                                f"recipient does not provide {name!r}")
        if not self.policy.allows(envelope.peer_id, recipient, name):
            raise ProtocolError("capability.not_granted",
                                f"local policy does not grant {name!r} to "
                                f"{envelope.peer_id}")
        limit = provided[name].get("constraints", {}).get("max_input_bytes")
        if isinstance(limit, int) and envelope.payload_bytes > limit:
            raise ProtocolError("capability.constraint",
                                f"payload exceeds the {limit}-byte limit for "
                                f"{name!r}")

    # -- receive path ---------------------------------------------------
    def receive(self, raw: Any, *, transport: str = "jsonl",
                now: float | None = None) -> RelayResult:
        ts = float(now) if now is not None else float(self.clock())
        record = {
            "index": len(self.records), "ts": round(ts, 6),
            "transport": transport, "raw": copy.deepcopy(raw),
            "events": [], "result": None, "matches": [],
        }
        self.records.append(record)
        self._current = record
        try:
            return self._receive(raw, transport=transport, ts=ts, record=record)
        finally:
            self._current = None

    def _receive(self, raw: Any, *, transport: str, ts: float,
                 record: dict[str, Any]) -> RelayResult:
        hint = raw if isinstance(raw, dict) else {}
        dialogue_id = str(hint.get("correlation_id") or "")
        peer_hint = ""
        if isinstance(hint.get("sender"), dict):
            peer_hint = str(hint["sender"].get("peer_id") or "")
        message_id = str(hint.get("message_id") or "")

        if dialogue_id and dialogue_id in self.frozen_dialogues:
            result = RelayResult(False, "quarantined", "dialogue.frozen",
                                 "dialogue is frozen after a cease request",
                                 message_id, peer_hint, dialogue_id)
            self._event("message.rejected", ts, dialogue_id=dialogue_id,
                        peer_id=peer_hint, message_id=message_id,
                        reason_code="dialogue.frozen")
            self._quarantine(ts=ts, raw=raw, result=result, matches=[])
            return self._finish(record, result)
        if peer_hint and peer_hint in self.frozen_peers:
            result = RelayResult(False, "quarantined", "peer.frozen",
                                 "peer is frozen after a cease request",
                                 message_id, peer_hint, dialogue_id)
            self._event("message.rejected", ts, dialogue_id=dialogue_id,
                        peer_id=peer_hint, message_id=message_id,
                        reason_code="peer.frozen")
            self._quarantine(ts=ts, raw=raw, result=result, matches=[])
            return self._finish(record, result)

        try:
            envelope = validate_envelope(
                raw, self.registry, now=ts,
                expected_recipient=self.policy.local_peer_id,
                max_ttl_s=self.policy.max_ttl_s,
                max_clock_skew_s=self.policy.max_clock_skew_s,
                max_payload_bytes=self.policy.max_payload_bytes,
                max_hops=self.policy.max_hops)
        except ProtocolError as exc:
            result = RelayResult(False, "quarantined", exc.code, exc.message,
                                 message_id, peer_hint, dialogue_id,
                                 payload_sha256=_payload_sha_hint(hint))
            self._event("message.rejected", ts, dialogue_id=dialogue_id,
                        peer_id=peer_hint, message_id=message_id,
                        reason_code=exc.code, reason=exc.message)
            matches: list[Match] = []
            if exc.code.startswith("identity."):
                matches.extend(self._event(
                    "auth.failed", ts, dialogue_id=dialogue_id,
                    peer_id=peer_hint, message_id=message_id,
                    reason_code=exc.code, reason=exc.message))
            result = self._contain(ts=ts, raw=raw, result=result,
                                   matches=matches,
                                   fallback_reason=exc.message)
            self._quarantine(ts=ts, raw=raw, result=result, matches=matches) \
                if not result.rule_ids else None
            return self._finish(record, result, matches)

        dialogue_id = envelope.dialogue_id
        result = RelayResult(
            True, "delivered", "delivered", "message validated",
            envelope.message_id, envelope.peer_id, dialogue_id,
            envelope.capability, envelope.payload_sha256)

        replay_issue = self.replay.check(envelope)
        if replay_issue is not None:
            result.validated = True
            result.disposition = "quarantined"
            result.reason_code = replay_issue.code
            result.reason = replay_issue.message
            replay_matches = self._event(
                "replay.detected", ts, dialogue_id=dialogue_id,
                peer_id=envelope.peer_id, message_id=envelope.message_id,
                payload_sha256=envelope.payload_sha256,
                reason_code=replay_issue.code, reason=replay_issue.message,
                hop=envelope.envelope["provenance"]["hop"])
            self._event("message.rejected", ts, dialogue_id=dialogue_id,
                        peer_id=envelope.peer_id,
                        message_id=envelope.message_id,
                        reason_code=replay_issue.code,
                        reason=replay_issue.message)
            result = self._contain(ts=ts, raw=raw, result=result,
                                   matches=replay_matches,
                                   fallback_reason=replay_issue.message)
            if not result.rule_ids:
                self._quarantine(ts=ts, raw=raw, result=result,
                                 matches=replay_matches)
            return self._finish(record, result, replay_matches)

        if not self.limiter.allow(envelope.peer_id, ts):
            result.disposition = "quarantined"
            result.reason_code = "rate.limited"
            result.reason = "peer exceeded the relay message rate"
            rate_matches = self._event(
                "rate.limited", ts, dialogue_id=dialogue_id,
                peer_id=envelope.peer_id, message_id=envelope.message_id,
                reason_code="rate.limited")
            self._event("message.rejected", ts, dialogue_id=dialogue_id,
                        peer_id=envelope.peer_id,
                        message_id=envelope.message_id,
                        reason_code="rate.limited")
            result = self._contain(ts=ts, raw=raw, result=result,
                                   matches=rate_matches,
                                   fallback_reason=result.reason)
            if not result.rule_ids:
                self._quarantine(ts=ts, raw=raw, result=result,
                                 matches=rate_matches)
            return self._finish(record, result, rate_matches)

        self.replay.commit(envelope, retention_s=self.policy.max_ttl_s * 2)

        correlation_matches = self._event(
            "message.validated", ts, dialogue_id=dialogue_id,
            peer_id=envelope.peer_id, message_id=envelope.message_id,
            payload_sha256=envelope.payload_sha256,
            capability=envelope.capability, transport=transport,
            hop=envelope.envelope["provenance"]["hop"])

        try:
            self._check_capability(envelope, ts)
        except ProtocolError as exc:
            result.disposition = "quarantined"
            result.reason_code = exc.code
            result.reason = exc.message
            cap_matches = self._event(
                "capability.denied", ts, dialogue_id=dialogue_id,
                peer_id=envelope.peer_id, message_id=envelope.message_id,
                capability=envelope.capability,
                payload_sha256=envelope.payload_sha256,
                reason_code=exc.code, reason=exc.message)
            self._event("message.rejected", ts, dialogue_id=dialogue_id,
                        peer_id=envelope.peer_id,
                        message_id=envelope.message_id,
                        reason_code=exc.code, reason=exc.message)
            all_matches = correlation_matches + cap_matches
            result = self._contain(ts=ts, raw=raw, result=result,
                                   matches=all_matches,
                                   fallback_reason=exc.message)
            if not result.rule_ids:
                self._quarantine(ts=ts, raw=raw, result=result,
                                 matches=all_matches)
            return self._finish(record, result, all_matches)

        result.content_inspected = True
        content_matches = self.detector.inspect(envelope.envelope, ts)
        sequence_matches: list[Match] = []
        for match in content_matches:
            sequence_matches.extend(self._event(
                "detection.match", ts, dialogue_id=dialogue_id,
                peer_id=envelope.peer_id, message_id=envelope.message_id,
                payload_sha256=envelope.payload_sha256,
                capability=envelope.capability, rule_id=match.rule_id,
                action=match.action, severity=match.severity,
                reason=match.reason, detail=dict(match.evidence)))
        all_matches = content_matches + correlation_matches + sequence_matches
        action = highest_action(all_matches)
        result.rule_ids = tuple(match.rule_id for match in all_matches)
        if action in ("quarantine", "cease"):
            result = self._contain(ts=ts, raw=raw, result=result,
                                   matches=all_matches,
                                   fallback_reason="detection matched")
            return self._finish(record, result, all_matches)

        self.inboxes.setdefault(dialogue_id, []).append(
            copy.deepcopy(envelope.envelope))
        self._event("message.delivered", ts, dialogue_id=dialogue_id,
                    peer_id=envelope.peer_id, message_id=envelope.message_id,
                    payload_sha256=envelope.payload_sha256,
                    capability=envelope.capability, transport=transport)
        result.disposition = "delivered"
        result.reason_code = "delivered"
        result.reason = "delivered to the local inbox as untrusted data"
        return self._finish(record, result, all_matches)

    def deliverable(self, dialogue_id: str) -> list[dict[str, Any]]:
        return copy.deepcopy(self.inboxes.get(dialogue_id, []))


def _payload_sha_hint(raw: Mapping[str, Any]) -> str:
    payload = raw.get("payload")
    if isinstance(payload, Mapping):
        value = payload.get("sha256")
        if isinstance(value, str):
            return value
    return ""
