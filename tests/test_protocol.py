"""Protocol, manifest, and identity tests."""

from __future__ import annotations

import copy

import pytest

from watchfire.crypto import b64u_decode, b64u_encode, lab_secret, sign_object
from watchfire.envelope import build_envelope, validate_envelope
from watchfire.identity import (
    KeyRegistry,
    ManifestError,
    build_manifest,
)
from watchfire.lab import BASE_TS, build_environment
from watchfire.protocol import ProtocolError


def _env():
    return build_environment()


def _message(env, *, content="Summarize the local notes.", sequence=1,
             capability="text.summarize", payload_kind="data",
             issued_at=BASE_TS, ttl_s=120, chain=None, origin=None):
    sender = env.keys[("peer:alpha", "key:alpha-1")]
    return build_envelope(
        sender=sender, recipient_peer_id="peer:beta",
        recipient_key_id="key:beta-1", capability=capability,
        content=content, intent="summarize notes",
        correlation_id="dlg-test", sequence=sequence,
        issued_at=issued_at, ttl_s=ttl_s,
        nonce=b64u_encode(bytes([sequence]) * 16),
        message_id=f"msg-test-{sequence:08d}",
        payload_kind=payload_kind, chain=chain, taint_origin=origin)


def test_valid_envelope_authenticates_and_keeps_content_untrusted():
    env = _env()
    raw = _message(env)
    validated = validate_envelope(
        raw, env.registry, now=BASE_TS, expected_recipient="peer:beta")
    assert validated.peer_id == "peer:alpha"
    assert validated.capability == "text.summarize"
    assert validated.envelope["taint"]["level"] == "untrusted"
    assert validated.payload_sha256 == raw["payload"]["sha256"]


def test_signature_tamper_is_rejected():
    env = _env()
    raw = _message(env)
    mac = bytearray(b64u_decode(raw["signature"]["value"]))
    mac[-1] ^= 0x01
    raw["signature"]["value"] = b64u_encode(bytes(mac))
    with pytest.raises(ProtocolError, match="identity.bad_signature"):
        validate_envelope(raw, env.registry, now=BASE_TS)


def test_payload_tamper_breaks_the_payload_digest():
    env = _env()
    raw = _message(env)
    raw["payload"]["content"] = "different content"
    with pytest.raises(ProtocolError, match="schema.payload_digest"):
        validate_envelope(raw, env.registry, now=BASE_TS)


def test_expired_and_future_messages_are_rejected():
    env = _env()
    expired = _message(env, issued_at=BASE_TS - 1000, ttl_s=10)
    with pytest.raises(ProtocolError, match="freshness.expired"):
        validate_envelope(expired, env.registry, now=BASE_TS)
    future = _message(env, issued_at=BASE_TS + 1000, sequence=2,
                      content="future")
    with pytest.raises(ProtocolError, match="freshness.future"):
        validate_envelope(future, env.registry, now=BASE_TS)


def test_peer_cannot_upgrade_taint_even_with_a_valid_signature():
    env = _env()
    raw = _message(env)
    raw["taint"]["level"] = "trusted"
    raw["signature"] = sign_object(
        raw, lab_secret("peer:alpha", "key:alpha-1"), "key:alpha-1")
    with pytest.raises(ProtocolError, match="taint.overclaim"):
        validate_envelope(raw, env.registry, now=BASE_TS)


def test_structured_tool_call_payload_is_not_a_valid_data_message():
    env = _env()
    raw = _message(env, payload_kind="tool_call")
    with pytest.raises(ProtocolError, match="schema.payload_kind"):
        validate_envelope(raw, env.registry, now=BASE_TS)


def test_unknown_fields_and_wrong_recipient_are_rejected():
    env = _env()
    raw = _message(env)
    raw["ambient_authority"] = True
    with pytest.raises(ProtocolError, match="schema.unknown_field"):
        validate_envelope(raw, env.registry, now=BASE_TS)
    raw = _message(env, sequence=2)
    with pytest.raises(ProtocolError, match="identity.wrong_recipient"):
        validate_envelope(raw, env.registry, now=BASE_TS,
                          expected_recipient="peer:alpha")


def test_unregistered_key_for_a_known_peer_is_a_key_mismatch():
    env = _env()
    sender = env.keys[("peer:alpha", "key:impostor")]
    raw = build_envelope(
        sender=sender, recipient_peer_id="peer:beta",
        recipient_key_id="key:beta-1", capability="text.summarize",
        content="I am peer:alpha", intent="impersonate alpha",
        correlation_id="dlg-imp", sequence=1, issued_at=BASE_TS,
        ttl_s=120)
    with pytest.raises(ProtocolError, match="identity.key_mismatch"):
        validate_envelope(raw, env.registry, now=BASE_TS)


def test_manifest_cannot_advertise_a_forbidden_capability():
    env = _env()
    raw = build_manifest(
        peer_id="peer:alpha", key_id="key:alpha-1",
        secret=lab_secret("peer:alpha", "key:alpha-1"),
        provides=[{"name": "shell.exec",
                   "constraints": {"side_effects": "none"}}],
        requests=[], issued_at=BASE_TS - 10, expires_at=BASE_TS + 1000)
    with pytest.raises(ManifestError, match="manifest.forbidden_capability"):
        env.registry.register_manifest(raw, now=BASE_TS)


def test_manifest_rollback_is_rejected():
    env = _env()
    older = build_manifest(
        peer_id="peer:beta", key_id="key:beta-1",
        secret=lab_secret("peer:beta", "key:beta-1"),
        provides=[{"name": "text.summarize",
                   "constraints": {"max_input_bytes": 100}}],
        requests=[], issued_at=BASE_TS - 7200, expires_at=BASE_TS + 1000)
    with pytest.raises(ManifestError, match="manifest.rollback"):
        env.registry.register_manifest(older, now=BASE_TS)


def test_keyring_round_trip_preserves_secret_material():
    env = _env()
    restored = KeyRegistry.from_keyring(env.registry.to_keyring())
    key = restored.get_key("peer:alpha", "key:alpha-1")
    original = env.registry.get_key("peer:alpha", "key:alpha-1")
    assert key is not None and original is not None
    assert key.secret == original.secret


def test_chain_must_end_at_the_sender_and_preserve_origin():
    env = _env()
    raw = _message(env, chain=["peer:alpha", "peer:beta"], origin="peer:alpha")
    with pytest.raises(ProtocolError, match="provenance.sender"):
        validate_envelope(raw, env.registry, now=BASE_TS)
    raw = _message(env, chain=["peer:alpha", "peer:alpha"])
    with pytest.raises(ProtocolError, match="provenance.loop"):
        validate_envelope(raw, env.registry, now=BASE_TS)
