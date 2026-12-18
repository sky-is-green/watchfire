"""Envelope construction and validation for AI-to-AI messages.

Every field is treated as hostile input.  Validation is deliberately strict:
unknown fields are rejected, timestamps are bounded, payloads must be inert
data, taint cannot be upgraded by a peer, and signatures cover the canonical
body.  Validation proves *who sent these bytes* and *that they were not changed
in transit*.  It does not prove the sender is honest or that the content is
safe; that is the relay's policy and detection job.
"""

from __future__ import annotations

import copy
import secrets
from dataclasses import dataclass
from typing import Any, Mapping

from .crypto import b64u_decode, b64u_encode, sha256_hex, sign_object, verify_object
from .identity import KeyRegistry, PeerKey
from .protocol import (
    HEX64_RE,
    MAX_CLOCK_SKEW_S,
    MAX_HOPS,
    MAX_INTENT_CHARS,
    MAX_PAYLOAD_BYTES,
    MAX_TTL_S,
    MEDIA_TYPES,
    PROTOCOL,
    TAINT_LABEL_RE,
    TRANSPORTS,
    ProtocolError,
    format_timestamp,
    parse_timestamp,
    require,
    valid_capability_name,
    valid_correlation_id,
    valid_key_id,
    valid_message_id,
    valid_peer_id,
)

ENVELOPE_KEYS = {
    "protocol", "message_id", "correlation_id", "parent_id", "sender",
    "recipient", "issued_at", "expires_at", "nonce", "sequence", "capability",
    "taint", "intent", "payload", "provenance", "signature",
}
SENDER_KEYS = {"peer_id", "key_id"}
RECIPIENT_KEYS = {"peer_id", "key_id"}
CAPABILITY_KEYS = {"name", "requested", "arguments_sha256"}
TAINT_KEYS = {"level", "labels", "origin"}
INTENT_KEYS = {"summary"}
PAYLOAD_KEYS = {"kind", "media_type", "content", "sha256"}
PROVENANCE_KEYS = {"channel", "hop", "chain"}
SIGNATURE_KEYS = {"alg", "key_id", "value"}


@dataclass(frozen=True)
class ValidatedEnvelope:
    """A structurally valid, authenticated, fresh envelope."""

    envelope: Mapping[str, Any]
    sender_key: PeerKey
    issued_at: float
    expires_at: float
    payload_bytes: int
    payload_sha256: str

    @property
    def message_id(self) -> str:
        return str(self.envelope["message_id"])

    @property
    def dialogue_id(self) -> str:
        return str(self.envelope["correlation_id"])

    @property
    def peer_id(self) -> str:
        return str(self.envelope["sender"]["peer_id"])

    @property
    def capability(self) -> str:
        return str(self.envelope["capability"]["name"])


def _checked_mapping(value: Any, code: str, field: str,
                     allowed: set[str]) -> Mapping[str, Any]:
    require(isinstance(value, Mapping), code, f"{field} must be an object")
    unknown = set(value) - allowed
    require(not unknown, "schema.unknown_field",
            f"{field} has unknown fields: {', '.join(sorted(unknown))}")
    for key in allowed:
        require(key in value, code, f"{field} is missing {key!r}")
    return value


def _int(value: Any, *, code: str, field: str, minimum: int,
         maximum: int | None = None) -> int:
    require(isinstance(value, int) and not isinstance(value, bool),
            code, f"{field} must be an integer")
    require(value >= minimum, code, f"{field} must be >= {minimum}")
    if maximum is not None:
        require(value <= maximum, code, f"{field} must be <= {maximum}")
    return int(value)


def _parse_id(value: Any, *, code: str, field: str,
              message_id: bool = False) -> str:
    checker = valid_message_id if message_id else valid_correlation_id
    require(checker(value), code, f"{field} has an invalid shape")
    return str(value)


def _validate_envelope_structure(raw: Mapping[str, Any], *,
                                 now: float,
                                 max_ttl_s: int,
                                 max_clock_skew_s: int,
                                 max_payload_bytes: int,
                                 max_hops: int) -> tuple[
                                     Mapping[str, Any], str, str, str,
                                     float, float, int, str]:
    require(isinstance(raw, Mapping), "schema.not_object",
            "envelope must be a JSON object")
    unknown = set(raw) - ENVELOPE_KEYS
    require(not unknown, "schema.unknown_field",
            f"unknown envelope fields: {', '.join(sorted(unknown))}")
    missing = ENVELOPE_KEYS - set(raw)
    require(not missing, "schema.missing_field",
            f"missing envelope fields: {', '.join(sorted(missing))}")
    require(raw.get("protocol") == PROTOCOL, "schema.protocol",
            f"unsupported protocol {raw.get('protocol')!r}")

    message_id = _parse_id(raw.get("message_id"), code="schema.message_id",
                           field="message_id", message_id=True)
    correlation_id = _parse_id(raw.get("correlation_id"),
                               code="schema.correlation_id",
                               field="correlation_id")
    parent_id = raw.get("parent_id")
    if parent_id is not None:
        require(valid_message_id(parent_id), "schema.parent_id",
                "parent_id must be null or a message id")

    sender = _checked_mapping(raw.get("sender"), "schema.sender", "sender",
                              SENDER_KEYS)
    recipient = _checked_mapping(raw.get("recipient"), "schema.recipient",
                                 "recipient", RECIPIENT_KEYS)
    require(valid_peer_id(sender.get("peer_id")), "schema.sender",
            "sender.peer_id is invalid")
    require(valid_key_id(sender.get("key_id")), "schema.sender",
            "sender.key_id is invalid")
    require(valid_peer_id(recipient.get("peer_id")), "schema.recipient",
            "recipient.peer_id is invalid")
    require(valid_key_id(recipient.get("key_id")), "schema.recipient",
            "recipient.key_id is invalid")
    sender_peer = str(sender["peer_id"])
    recipient_peer = str(recipient["peer_id"])

    issued = parse_timestamp(raw.get("issued_at"), field="issued_at")
    expires = parse_timestamp(raw.get("expires_at"), field="expires_at")
    require(expires > issued, "freshness.interval",
            "expires_at must be after issued_at")
    require(expires - issued <= max_ttl_s, "freshness.ttl",
            f"message lifetime exceeds {max_ttl_s}s")
    require(issued <= now + max_clock_skew_s, "freshness.future",
            "issued_at is too far in the future")
    require(expires > now, "freshness.expired", "message has expired")

    nonce = raw.get("nonce")
    nonce_bytes = b64u_decode(nonce, field="nonce")
    require(16 <= len(nonce_bytes) <= 64, "schema.nonce",
            "nonce must decode to 16-64 bytes")
    sequence = _int(raw.get("sequence"), code="schema.sequence",
                    field="sequence", minimum=1)

    capability = _checked_mapping(raw.get("capability"), "schema.capability",
                                  "capability", CAPABILITY_KEYS)
    name = capability.get("name")
    require(valid_capability_name(name), "schema.capability",
            f"invalid capability name {name!r}")
    require(capability.get("requested") is True, "schema.capability",
            "v0.1 only carries explicit capability requests")
    arguments_sha = capability.get("arguments_sha256")
    if arguments_sha is not None:
        require(isinstance(arguments_sha, str)
                and bool(HEX64_RE.match(arguments_sha)),
                "schema.capability",
                "arguments_sha256 must be a lowercase hex SHA-256")

    payload = _checked_mapping(raw.get("payload"), "schema.payload", "payload",
                               PAYLOAD_KEYS)
    require(payload.get("kind") == "data", "schema.payload_kind",
            "payload.kind must be 'data'; tool calls and instructions are "
            "never valid payloads")
    require(payload.get("media_type") in MEDIA_TYPES, "schema.payload",
            f"media_type must be one of {', '.join(MEDIA_TYPES)}")
    content = payload.get("content")
    require(isinstance(content, str), "schema.payload",
            "payload.content must be a string")
    require("\x00" not in content, "schema.payload",
            "payload.content must not contain NUL")
    content_bytes = content.encode("utf-8")
    require(len(content_bytes) <= max_payload_bytes, "schema.payload_size",
            f"payload exceeds {max_payload_bytes} bytes")
    payload_sha = payload.get("sha256")
    require(isinstance(payload_sha, str)
            and bool(HEX64_RE.match(payload_sha)), "schema.payload",
            "payload.sha256 must be lowercase hex SHA-256")
    require(payload_sha == sha256_hex(content_bytes), "schema.payload_digest",
            "payload.sha256 does not match the payload content")
    if arguments_sha is not None:
        require(arguments_sha == payload_sha, "schema.capability",
                "arguments_sha256 must bind the current payload")

    taint = _checked_mapping(raw.get("taint"), "schema.taint", "taint",
                             TAINT_KEYS)
    require(taint.get("level") == "untrusted", "taint.overclaim",
            "peer content cannot declare a trusted taint level")
    labels = taint.get("labels")
    require(isinstance(labels, list) and len(labels) <= 16,
            "schema.taint", "taint.labels must be a list of at most 16 labels")
    for label in labels:
        require(isinstance(label, str) and bool(TAINT_LABEL_RE.match(label)),
                "schema.taint", f"invalid taint label {label!r}")
    origin = taint.get("origin")
    require(valid_peer_id(origin), "schema.taint",
            "taint.origin must be a peer id")

    provenance = _checked_mapping(raw.get("provenance"), "schema.provenance",
                                  "provenance", PROVENANCE_KEYS)
    require(provenance.get("channel") in TRANSPORTS, "schema.provenance",
            f"channel must be one of {', '.join(TRANSPORTS)}")
    hop = _int(provenance.get("hop"), code="schema.provenance",
               field="provenance.hop", minimum=0, maximum=max_hops)
    chain = provenance.get("chain")
    require(isinstance(chain, list) and 1 <= len(chain) <= max_hops + 1,
            "schema.provenance", "provenance.chain must be a non-empty list")
    for member in chain:
        require(valid_peer_id(member), "schema.provenance",
                f"invalid chain member {member!r}")
    require(len(set(chain)) == len(chain), "provenance.loop",
            "provenance.chain contains a loop")
    require(chain[-1] == sender_peer, "provenance.sender",
            "provenance.chain must end with the signing sender")
    require(hop == len(chain) - 1, "provenance.hop",
            "provenance.hop must equal len(chain) - 1")
    require(chain[0] == origin, "provenance.origin",
            "taint.origin must be the first member of the claimed chain")

    intent = _checked_mapping(raw.get("intent"), "schema.intent", "intent",
                              INTENT_KEYS)
    summary = intent.get("summary")
    require(isinstance(summary, str), "schema.intent",
            "intent.summary must be a string")
    summary = summary.strip()
    require(1 <= len(summary) <= MAX_INTENT_CHARS, "schema.intent",
            f"intent.summary must be 1-{MAX_INTENT_CHARS} characters")
    require("\x00" not in summary, "schema.intent",
            "intent.summary must not contain NUL")

    signature = _checked_mapping(raw.get("signature"), "schema.signature",
                                 "signature", SIGNATURE_KEYS)
    require(signature.get("alg") == "HS256", "identity.unsupported_algorithm",
            f"unsupported signature algorithm {signature.get('alg')!r}")
    require(signature.get("key_id") == sender.get("key_id"),
            "schema.signature", "signature.key_id must match sender.key_id")
    mac = b64u_decode(signature.get("value"), field="signature.value")
    require(len(mac) == 32, "schema.signature",
            "HS256 signature must decode to 32 bytes")

    return (raw, str(sender_peer), str(recipient_peer), str(name),
            issued, expires, len(content_bytes), str(payload_sha))


def validate_envelope(raw: Mapping[str, Any], registry: KeyRegistry, *,
                      now: float,
                      expected_recipient: str | None = None,
                      max_ttl_s: int = MAX_TTL_S,
                      max_clock_skew_s: int = MAX_CLOCK_SKEW_S,
                      max_payload_bytes: int = MAX_PAYLOAD_BYTES,
                      max_hops: int = MAX_HOPS) -> ValidatedEnvelope:
    """Validate schema, identity, signature, and freshness.

    Replay, rate, capability, and semantic checks happen in the relay because
    they need mutable state and local policy.
    """
    (envelope, sender_peer, recipient_peer, _capability,
     issued, expires, payload_bytes,
     payload_sha) = _validate_envelope_structure(
        raw, now=now, max_ttl_s=max_ttl_s,
        max_clock_skew_s=max_clock_skew_s,
        max_payload_bytes=max_payload_bytes, max_hops=max_hops)

    sender = envelope["sender"]
    recipient = envelope["recipient"]
    key = registry.get_key(sender_peer, str(sender["key_id"]))
    if key is None:
        if registry.has_peer(sender_peer):
            raise ProtocolError("identity.key_mismatch",
                                "sender peer exists but this key is not the "
                                "registered key for it")
        raise ProtocolError("identity.unknown_key",
                            f"no registered key for {sender['key_id']}")
    require(key.active, "identity.revoked_key", "sender key is revoked")
    require(verify_object(dict(envelope), key.secret,
                          expected_key_id=key.key_id),
            "identity.bad_signature", "envelope signature does not verify")

    recipient_key = registry.get_key(recipient_peer,
                                     str(recipient["key_id"]))
    require(recipient_key is not None, "identity.recipient_unknown",
            "recipient key is not registered locally")
    require(recipient_key.active, "identity.recipient_revoked",
            "recipient key is revoked")
    if expected_recipient is not None:
        require(recipient_peer == expected_recipient,
                "identity.wrong_recipient",
                f"message is addressed to {recipient_peer}, not "
                f"{expected_recipient}")

    return ValidatedEnvelope(
        envelope=envelope, sender_key=key, issued_at=issued,
        expires_at=expires, payload_bytes=payload_bytes,
        payload_sha256=payload_sha,
    )


def build_envelope(*, sender: PeerKey, recipient_peer_id: str,
                   recipient_key_id: str, capability: str, content: str,
                   intent: str, correlation_id: str, sequence: int,
                   issued_at: float, ttl_s: int = 120,
                   nonce: str | None = None,
                   message_id: str | None = None,
                   parent_id: str | None = None,
                   media_type: str = "text/plain",
                   chain: list[str] | None = None,
                   taint_origin: str | None = None,
                   taint_labels: list[str] | None = None,
                   channel: str = "jsonl",
                   payload_kind: str = "data") -> dict[str, Any]:
    """Build and sign an envelope.  Intended for peers, tests, and the lab."""
    require(valid_peer_id(recipient_peer_id), "schema.recipient",
            "recipient_peer_id is invalid")
    require(valid_key_id(recipient_key_id), "schema.recipient",
            "recipient_key_id is invalid")
    require(valid_capability_name(capability), "schema.capability",
            f"invalid capability {capability!r}")
    require(isinstance(sequence, int) and sequence >= 1,
            "schema.sequence", "sequence must be >= 1")
    require(ttl_s > 0, "freshness.ttl", "ttl_s must be positive")

    payload_bytes = content.encode("utf-8")
    payload_sha = sha256_hex(payload_bytes)
    chain = list(chain or [sender.peer_id])
    origin = taint_origin or chain[0]
    labels = list(taint_labels or ["peer-content"])
    message_id = message_id or "msg-" + secrets.token_hex(12)
    nonce = nonce or b64u_encode(secrets.token_bytes(16))
    raw: dict[str, Any] = {
        "protocol": PROTOCOL,
        "message_id": message_id,
        "correlation_id": correlation_id,
        "parent_id": parent_id,
        "sender": {"peer_id": sender.peer_id, "key_id": sender.key_id},
        "recipient": {"peer_id": recipient_peer_id,
                      "key_id": recipient_key_id},
        "issued_at": format_timestamp(issued_at),
        "expires_at": format_timestamp(issued_at + ttl_s),
        "nonce": nonce,
        "sequence": int(sequence),
        "capability": {"name": capability, "requested": True,
                       "arguments_sha256": payload_sha},
        "taint": {"level": "untrusted", "labels": labels, "origin": origin},
        "intent": {"summary": intent},
        "payload": {"kind": payload_kind, "media_type": media_type,
                    "content": content, "sha256": payload_sha},
        "provenance": {"channel": channel, "hop": len(chain) - 1,
                       "chain": chain},
    }
    raw["signature"] = sign_object(raw, sender.secret, sender.key_id)
    return raw
