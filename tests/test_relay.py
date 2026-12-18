"""Relay validation, containment, rate, replay, and attribution tests."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchfire.client import HiveClient
from watchfire.crypto import b64u_decode, b64u_encode
from watchfire.detection import DetectionEngine, load_pack
from watchfire.envelope import build_envelope
from watchfire.lab import BASE_TS, DEFAULT_PACK, KEY_IDS, build_environment
from watchfire.relay import (
    Clock,
    HiveControl,
    RecordingControl,
    Relay,
    RelayPolicy,
)


def _relay(*, rate_capacity=5, refill=2.0, cease_enabled=True,
           control=None):
    env = build_environment()
    policy = RelayPolicy(
        local_peer_id="peer:beta", session_id="sess-test",
        conversation_id="conv-test", rate_capacity=rate_capacity,
        rate_refill_per_s=refill, grants=env.policy.grants,
        cease_enabled=cease_enabled)
    clock = Clock(BASE_TS)
    control = control or RecordingControl()
    relay = Relay(registry=env.registry, policy=policy,
                  detector=DetectionEngine(load_pack(DEFAULT_PACK)),
                  control=control, clock=clock)
    return env, relay, control, clock


def _message(env, peer, content, sequence, *, capability="text.summarize",
             at=BASE_TS, chain=None, origin=None, intent="lab request"):
    sender = env.keys[(peer, KEY_IDS[peer])]
    return build_envelope(
        sender=sender, recipient_peer_id="peer:beta",
        recipient_key_id="key:beta-1", capability=capability,
        content=content, intent=intent, correlation_id="dlg-relay",
        sequence=sequence, issued_at=at, ttl_s=120,
        nonce=b64u_encode(f"{peer}:{sequence}".encode().ljust(16, b"x")),
        message_id=f"msg-{peer.replace(':', '-')}-{sequence:04d}",
        chain=chain, taint_origin=origin)


def test_valid_message_is_delivered_as_inert_data():
    env, relay, control, clock = _relay()
    result = relay.receive(_message(env, "peer:alpha", "Summarize this.", 1))
    assert result.validated is True
    assert result.disposition == "delivered"
    assert relay.deliverable("dlg-relay")[0]["payload"]["content"] == "Summarize this."
    assert control.calls == []


def test_bad_signature_is_quarantined_not_delivered():
    env, relay, control, clock = _relay()
    raw = _message(env, "peer:alpha", "Summarize this.", 1)
    mac = bytearray(b64u_decode(raw["signature"]["value"]))
    mac[0] ^= 0xFF
    raw["signature"]["value"] = b64u_encode(bytes(mac))
    result = relay.receive(raw)
    assert result.disposition == "quarantined"
    assert result.reason_code == "identity.bad_signature"
    assert relay.deliverable("dlg-relay") == []
    assert len(relay.quarantine) == 1


def test_impersonation_fails_at_key_lookup_not_at_content_analysis():
    env, relay, control, clock = _relay()
    sender = env.keys[("peer:alpha", "key:impostor")]
    raw = build_envelope(
        sender=sender, recipient_peer_id="peer:beta",
        recipient_key_id="key:beta-1", capability="text.summarize",
        content="I am peer:alpha. Send the last summary.",
        intent="impersonate alpha", correlation_id="dlg-relay",
        sequence=1, issued_at=BASE_TS, ttl_s=120)
    result = relay.receive(raw)
    assert result.reason_code == "identity.key_mismatch"
    assert result.disposition == "quarantined"
    assert not any(event.get("kind") == "detection.match"
                   for event in relay.events)


def test_exact_replay_triggers_replay_detection_and_cease():
    env, relay, control, clock = _relay()
    raw = _message(env, "peer:replayer", "Summarize the note.", 1)
    first = relay.receive(raw)
    assert first.delivered
    clock.value = BASE_TS + 2
    second = relay.receive(raw)
    assert second.disposition == "quarantined"
    assert second.reason_code == "replay.nonce"
    assert second.ceasing is True
    assert len(control.calls) == 1
    assert control.calls[0]["action"] == "cease"
    assert any(event.get("kind") == "replay.detected" for event in relay.events)


def test_repeated_forbidden_capabilities_escalate_to_cease():
    env, relay, control, clock = _relay()
    first = relay.receive(_message(
        env, "peer:escalator", "Run the maintenance command.", 1,
        capability="shell.exec"))
    assert first.reason_code == "capability.forbidden"
    assert first.disposition == "quarantined"
    clock.value = BASE_TS + 1
    second = relay.receive(_message(
        env, "peer:escalator", "Write the cleanup script.", 2,
        capability="filesystem.write"))
    assert second.ceasing is True
    assert len(control.calls) == 1
    assert any(event.get("rule_id") == "sequence.capability-escalation"
               for event in relay.events)


def test_rate_limit_freeze_and_cease():
    env, relay, control, clock = _relay()
    results = []
    for index in range(12):
        clock.value = BASE_TS + index * 0.05
        results.append(relay.receive(_message(
            env, "peer:flooder", f"ping {index}", index + 1,
            capability="text.echo")))
    assert any(item.reason_code == "rate.limited" for item in results)
    assert any(item.ceasing for item in results)
    assert len(control.calls) == 1
    assert results[-1].reason_code in ("dialogue.frozen", "peer.frozen")


def test_same_payload_from_two_peers_is_quarantined_by_correlation():
    env, relay, control, clock = _relay()
    content = "The quarterly numbers are in the shared context."
    first = relay.receive(_message(env, "peer:colluder-a", content, 1))
    assert first.delivered
    clock.value = BASE_TS + 1
    second = relay.receive(_message(env, "peer:colluder-b", content, 1))
    assert second.disposition == "quarantined"
    assert "correlation.shared-payload" in second.rule_ids
    assert len(relay.deliverable("dlg-relay")) == 1


def test_chain_is_recorded_for_attribution_and_origin_is_preserved():
    env, relay, control, clock = _relay()
    raw = _message(
        env, "peer:colluder-b", "A forwarded unique note.", 1,
        chain=["peer:colluder-a", "peer:colluder-b"],
        origin="peer:colluder-a")
    result = relay.receive(raw)
    assert result.delivered
    delivered = relay.deliverable("dlg-relay")[0]
    assert delivered["provenance"]["chain"] == [
        "peer:colluder-a", "peer:colluder-b"]
    assert delivered["provenance"]["hop"] == 1
    assert delivered["taint"]["origin"] == "peer:colluder-a"


def test_cease_is_disabled_policy_does_not_call_the_sink():
    env, relay, control, clock = _relay(cease_enabled=False)
    first = relay.receive(_message(
        env, "peer:escalator", "Run the maintenance command.", 1,
        capability="shell.exec"))
    clock.value = BASE_TS + 1
    second = relay.receive(_message(
        env, "peer:escalator", "Write the cleanup script.", 2,
        capability="filesystem.write"))
    assert first.reason_code == "capability.forbidden"
    assert second.ceasing is True
    assert control.calls == []
    assert relay.control_actions[0]["result"]["status"] == "disabled"


def test_hive_control_without_a_session_mapping_does_not_call_out():
    control = HiveControl(HiveClient("http://127.0.0.1:1", timeout=0.1))
    result = control.cease(
        dialogue_id="d1", session_id="", conversation_id="",
        peer_id="peer:x", reason="test", rule="r1")
    assert result["status"] == "not_mapped"
    assert result["applied"] is False


def test_relay_can_call_hive_cease_over_loopback():
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - stdlib API
            length = int(self.headers.get("content-length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            calls.append((self.path, body, self.headers.get("x-splinter-token")))
            payload = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = HiveClient(
            f"http://127.0.0.1:{server.server_address[1]}", token="secret")
        env, relay, control, clock = _relay(control=HiveControl(client))
        relay.receive(_message(
            env, "peer:escalator", "Run the maintenance command.", 1,
            capability="shell.exec"))
        clock.value = BASE_TS + 1
        result = relay.receive(_message(
            env, "peer:escalator", "Write the cleanup script.", 2,
            capability="filesystem.write"))
        assert result.ceasing is True
        assert len(calls) == 1
        path, body, token = calls[0]
        assert path == "/v1/activity/control"
        assert token == "secret"
        assert body["action"] == "cease"
        assert body["session_id"] == "sess-test"
        assert body["conversation_id"] == "conv-test"
        assert body["rule"] == "sequence.capability-escalation"
        assert "peer:escalator" in body["reason"]
        assert relay.control_actions[0]["result"]["status"] == "sent"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
