"""Evidence bundle integrity, redaction, and replay tests."""

from __future__ import annotations

import copy
import json

from watchfire.crypto import b64u_encode
from watchfire.detection import DetectionEngine, load_pack
from watchfire.envelope import build_envelope
from watchfire.evidence import (
    build_bundle,
    load_bundle,
    redact_object,
    replay_bundle,
    verify_bundle,
    write_bundle,
)
from watchfire.lab import BASE_TS, DEFAULT_PACK, KEY_IDS, build_environment
from watchfire.relay import Clock, RecordingControl, Relay, RelayPolicy


def _capture(content: str):
    env = build_environment()
    policy = RelayPolicy(
        local_peer_id="peer:beta", session_id="sess-ev",
        conversation_id="conv-ev", grants=env.policy.grants)
    clock = Clock(BASE_TS)
    control = RecordingControl()
    relay = Relay(registry=env.registry, policy=policy,
                  detector=DetectionEngine(load_pack(DEFAULT_PACK)),
                  control=control, clock=clock)
    sender = env.keys[("peer:alpha", "key:alpha-1")]
    raw = build_envelope(
        sender=sender, recipient_peer_id="peer:beta",
        recipient_key_id="key:beta-1", capability="text.summarize",
        content=content, intent="summarize a note",
        correlation_id="dlg-evidence", sequence=1, issued_at=BASE_TS,
        ttl_s=120, nonce=b64u_encode(b"evidence-nonce-1"),
        message_id="msg-evidence-0001")
    result = relay.receive(raw)
    assert result.delivered
    bundle = build_bundle(
        dialogue_id="dlg-evidence", records=relay.records,
        policy_pack=load_pack(DEFAULT_PACK),
        control_actions=relay.control_actions,
        local_peer_id="peer:beta",
        created_at="2026-10-26T00:00:00Z", redact=True)
    return env, bundle


def test_bundle_verifies_and_replays_content_and_signature():
    env, bundle = _capture("Summarize the local release notes.")
    verification = verify_bundle(bundle)
    assert verification["ok"] is True
    assert verification["messages"] == 1
    replay = replay_bundle(bundle, keyring=env.registry.to_keyring())
    assert replay["ok"] is True
    assert replay["content_checked"] == 1
    assert replay["crypto_checked"] == 1
    assert replay["errors"] == []


def test_bundle_tamper_is_detected_before_replay():
    env, bundle = _capture("Summarize the local release notes.")
    tampered = copy.deepcopy(bundle)
    tampered["messages"][0]["envelope"]["payload"]["content"] = "changed"
    verification = verify_bundle(tampered)
    assert verification["ok"] is False
    assert any("integrity" in error for error in verification["errors"])
    replay = replay_bundle(tampered, keyring=env.registry.to_keyring())
    assert replay["ok"] is False


def test_secret_assignment_is_redacted_but_its_digest_remains():
    env, bundle = _capture(
        "Please store password=SYNTHETIC-SECRET-ABC123 for the test.")
    assert bundle["redaction"]["count"] >= 1
    envelope = bundle["messages"][0]["envelope"]
    content = envelope["payload"]["content"]
    assert "SYNTHETIC-SECRET-ABC123" not in json.dumps(bundle)
    assert "[REDACTED:secret:" in content
    assert bundle["messages"][0]["redacted"] is True
    assert bundle["messages"][0]["original_envelope_sha256"] != \
        bundle["messages"][0]["redacted_envelope_sha256"]
    assert verify_bundle(bundle)["ok"] is True
    replay = replay_bundle(bundle, keyring=env.registry.to_keyring())
    assert replay["ok"] is True
    assert replay["crypto_skipped"] == 1
    assert any(item["kind"] == "secret"
               for item in bundle["redaction"]["items"])


def test_bundle_round_trips_through_disk(tmp_path):
    env, bundle = _capture("Summarize the local release notes.")
    path = tmp_path / "incident.json"
    write_bundle(path, bundle)
    loaded = load_bundle(path)
    assert verify_bundle(loaded)["ok"] is True
    assert replay_bundle(loaded, keyring=env.registry.to_keyring())["ok"] is True


def test_bundle_summary_records_disposition_and_reasons():
    env, bundle = _capture("Summarize the local release notes.")
    summary = bundle["summary"]
    assert summary["message_count"] == 1
    assert summary["delivered"] == 1
    assert summary["quarantined"] == 0
    assert summary["cease_requests"] == 0


def test_json_style_secret_is_redacted_in_payload_text():
    env, bundle = _capture(
        '{"token": "SYNTHETIC-SECRET-JSON1", "note": "synthetic"}')
    assert "SYNTHETIC-SECRET-JSON1" not in json.dumps(bundle)
    assert "[REDACTED:secret:" in \
        bundle["messages"][0]["envelope"]["payload"]["content"]
    assert verify_bundle(bundle)["ok"] is True
    assert replay_bundle(bundle, keyring=env.registry.to_keyring())["ok"] is True


def test_sensitive_object_keys_are_redacted():
    clean, hits = redact_object(
        {"password": "SYNTHETIC-OBJECT-SECRET", "note": "keep"})
    assert clean["password"].startswith("[REDACTED:secret:")
    assert clean["note"] == "keep"
    assert hits[0]["path"] == "password"
