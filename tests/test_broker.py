"""Tests for the user-space inbound connection broker."""

from __future__ import annotations

import hashlib
import json
import socket
import stat
import threading
from typing import Any, Mapping

import pytest

from watchfire.broker import (
    Broker,
    BrokerError,
    BrokerLimits,
    BrokerRequest,
    BrokerResult,
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_READ_TIMEOUT_S,
)
from watchfire.crypto import b64u_encode
from watchfire.envelope import build_envelope
from watchfire.hold import HoldQueue
from watchfire.judge import (
    AdvisoryJudge,
    DeterministicJudge,
    JudgeDecision,
)
from watchfire.lab import BASE_TS, LOCAL_PEER, build_environment
from watchfire.observation import ObservationBuffer, ObservationSpillError
from watchfire.packet import ReviewPacket
from watchfire.trace import TraceLedger, TraceWriteError

NOW = BASE_TS


def _make_env():
    return build_environment()


def _frame(body: bytes) -> bytes:
    return len(body).to_bytes(4, "big") + body


def _envelope(env, *, sender_peer="peer:alpha", capability="text.summarize",
              content="hello broker", sequence=1, message_id=None,
              recipient_peer=LOCAL_PEER, issued_at=NOW, ttl_s=120):
    sender = env.keys[(sender_peer, f"key:{sender_peer.split(':')[1]}-1")]
    return build_envelope(
        sender=sender,
        recipient_peer_id=recipient_peer,
        recipient_key_id=f"key:{recipient_peer.split(':')[1]}-1",
        capability=capability,
        content=content,
        intent="test intent",
        correlation_id="dlg-broker",
        sequence=sequence,
        issued_at=issued_at,
        ttl_s=ttl_s,
        nonce=b64u_encode(bytes([sequence]) * 16),
        message_id=message_id or f"msg-broker-{sequence:04d}",
    )


def _envelope_frame(env, **kwargs) -> bytes:
    raw = _envelope(env, **kwargs)
    return _frame(json.dumps(raw).encode("utf-8"))


def _broker(tmp_path, env=None, *, clock=None, handler=None, hold_queue=None,
            policy=None, buffer=None, ledger=None, judge=None, limits=None,
            socket_name="broker.sock", **policy_overrides):
    env = env or _make_env()
    socket_path = tmp_path / socket_name
    ledger = ledger or TraceLedger(tmp_path / "trace.ndjson", clock=lambda: "2026-10-28T00:00:00Z")
    buffer = buffer or ObservationBuffer(max_entries=100, max_bytes=1024 * 1024)
    judge = judge or AdvisoryJudge(DeterministicJudge())
    base_policy = policy or env.policy
    if policy_overrides:
        from dataclasses import replace
        base_policy = replace(base_policy, **policy_overrides)
    return Broker(
        socket_path=socket_path,
        registry=env.registry,
        policy=base_policy,
        ledger=ledger,
        buffer=buffer,
        judge=judge,
        hold_queue=hold_queue,
        handler=handler,
        limits=limits,
        clock=(clock if clock is not None else lambda: NOW),
    )


def _stages(ledger: TraceLedger, connection_id: str) -> list[str]:
    return [record.stage for record in ledger.read_connection(connection_id)]


# ---------------------------------------------------------------------------
# Unit tests for dataclasses and configuration
# ---------------------------------------------------------------------------

def test_broker_limits_defaults_and_validation():
    limits = BrokerLimits()
    assert limits.max_frame_bytes == DEFAULT_MAX_FRAME_BYTES
    assert limits.max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES
    assert limits.max_connections == DEFAULT_MAX_CONNECTIONS
    assert limits.read_timeout_s == DEFAULT_READ_TIMEOUT_S

    with pytest.raises(BrokerError, match="positive integer"):
        BrokerLimits(max_frame_bytes=0)
    with pytest.raises(BrokerError, match="finite positive number"):
        BrokerLimits(read_timeout_s=-1.0)
    for value in (float("nan"), float("inf")):
        with pytest.raises(BrokerError, match="finite positive number"):
            BrokerLimits(read_timeout_s=value)


def test_broker_result_to_dict_includes_judge():
    decision = JudgeDecision.fail_closed()
    result = BrokerResult(
        status="allowed", reason="ok", connection_id="c", trace_id="t",
        dialogue_id="d", effective_action="allow", judge=decision,
        packet_sha256="a" * 64, response={"x": 1}, error_code=None,
    )
    data = result.to_dict()
    assert data["status"] == "allowed"
    assert data["judge"] == decision.to_dict()
    assert data["error_code"] is None


def test_broker_request_has_no_unsafe_surface():
    request = BrokerRequest(
        connection_id="c", trace_id="t", dialogue_id="d",
        peer_id="p", capability="cap", payload_sha256="a" * 64,
        payload_bytes=5, packet_sha256="b" * 64,
    )
    # Only the documented fields exist; no socket, raw payload, or actuator.
    assert set(request.to_dict().keys()) == {
        "connection_id", "trace_id", "dialogue_id", "peer_id",
        "capability", "payload_sha256", "payload_bytes", "packet_sha256",
    }
    assert not hasattr(request, "socket")
    assert not hasattr(request, "actuator")
    assert not hasattr(request, "raw_payload")


# ---------------------------------------------------------------------------
# Successful allow path
# ---------------------------------------------------------------------------

def test_valid_envelope_allowed_grant_calls_handler_and_records_observation(tmp_path):
    calls: list[BrokerRequest] = []

    def handler(request: BrokerRequest) -> Mapping[str, Any]:
        calls.append(request)
        return {"ack": True, "echo_peer": request.peer_id}

    broker = _broker(tmp_path, handler=handler)
    env = _make_env()
    frame = _envelope_frame(env, content="allowed payload")
    result = broker.handle_frame(frame)

    assert result.status == "allowed"
    assert result.effective_action == "allow"
    assert result.error_code is None
    assert result.packet_sha256 is not None
    assert len(calls) == 1
    request = calls[0]
    assert request.peer_id == "peer:alpha"
    assert request.capability == "text.summarize"
    assert request.payload_sha256 == hashlib.sha256("allowed payload".encode()).hexdigest()
    assert request.packet_sha256 == result.packet_sha256

    connection_id = f"conn-{request.connection_id.split('-', 1)[1]}"
    assert _stages(broker.ledger, connection_id) == ["observed", "judged", "enforced"]
    assert len(broker.buffer.snapshot()) == 1
    obs = broker.buffer.snapshot()[0]
    assert obs.peer_id == "peer:alpha"
    assert obs.direction == "inbound"
    assert obs.destination == LOCAL_PEER
    assert obs.protocol == "unix"
    assert obs.payload_sha256 == request.payload_sha256

    response = result.response
    assert response["ack"] is True
    assert "payload" not in response
    assert "content" not in response


def test_observation_uses_one_timestamp_for_first_and_last_seen(tmp_path):
    ticks = iter((NOW, NOW + 0.1, NOW + 0.2))
    broker = _broker(tmp_path, clock=lambda: next(ticks))
    env = _make_env()

    result = broker.handle_frame(_envelope_frame(env))

    assert result.status == "allowed"
    observation = broker.buffer.snapshot()[0]
    assert observation.first_seen == observation.last_seen == NOW + 0.2
    assert observation.duration_ms == pytest.approx(200.0)


def test_valid_envelope_no_grant_is_dropped_and_handler_not_called(tmp_path):
    calls: list[BrokerRequest] = []

    def handler(request: BrokerRequest) -> Mapping[str, Any]:
        calls.append(request)
        return {}

    broker = _broker(tmp_path, handler=handler, grants={})
    env = _make_env()
    frame = _envelope_frame(env, content="no grant")
    result = broker.handle_frame(frame)

    assert result.status == "dropped"
    assert result.effective_action == "drop"
    assert result.error_code == "policy.denied"
    assert len(calls) == 0
    assert len(broker.buffer.snapshot()) == 1


# ---------------------------------------------------------------------------
# Judge interactions
# ---------------------------------------------------------------------------

class _MaliciousJudge:
    def __init__(self, action: str):
        self.action = action

    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        return JudgeDecision(
            classification="malicious",
            decision=self.action,
            confidence=1.0,
            reason_code="malicious_pattern",
            evidence_refs=tuple(packet.evidence_hashes),
            rationale="malicious",
            model={"id": "test", "version": "1"},
        )


@pytest.mark.parametrize("action", ["drop", "quarantine", "escalate"])
def test_malicious_judge_over_allowed_grant_drops_without_handler(tmp_path, action):
    calls: list[BrokerRequest] = []

    def handler(request: BrokerRequest) -> Mapping[str, Any]:
        calls.append(request)
        return {}

    broker = _broker(tmp_path, handler=handler,
                     judge=AdvisoryJudge(_MaliciousJudge(action)))
    env = _make_env()
    frame = _envelope_frame(env, content="allowed but judge says no")
    result = broker.handle_frame(frame)

    assert result.status == "dropped"
    assert result.effective_action == action
    assert len(calls) == 0


class _UnknownJudge:
    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        return JudgeDecision.fail_closed(reason_code="insufficient_evidence")


def test_unknown_judge_evidence_fails_closed_to_hold(tmp_path):
    calls: list[BrokerRequest] = []

    def handler(request: BrokerRequest) -> Mapping[str, Any]:
        calls.append(request)
        return {}

    broker = _broker(tmp_path, handler=handler,
                     judge=AdvisoryJudge(_UnknownJudge()))
    env = _make_env()
    frame = _envelope_frame(env, content="unknown")
    result = broker.handle_frame(frame)

    assert result.status == "held"
    assert result.effective_action == "hold"
    assert len(calls) == 0


def test_judge_hold_is_recorded_as_judge_authority(tmp_path):
    broker = _broker(tmp_path, judge=AdvisoryJudge(_UnknownJudge()))
    result = broker.handle_frame(_envelope_frame(_make_env()))
    records = broker.ledger.read_connection(result.connection_id)

    assert records[-1].stage == "enforced"
    assert records[-1].decision["reason_code"] == "judge.hold"
    assert records[-2].stage == "judged"
    assert records[-2].decision["policy_refs"] == []


def test_judge_evidence_hashes_stay_out_of_policy_refs(tmp_path):
    broker = _broker(
        tmp_path, judge=AdvisoryJudge(_MaliciousJudge("drop")),
    )
    result = broker.handle_frame(_envelope_frame(_make_env()))
    records = broker.ledger.read_connection(result.connection_id)
    judged = next(record for record in records if record.stage == "judged")

    assert judged.decision["policy_refs"] == []
    assert set(judged.inference["evidence_spans"]) == set(
        result.judge.evidence_refs
    )


# ---------------------------------------------------------------------------
# Hold queue
# ---------------------------------------------------------------------------

def test_hold_queue_receives_metadata_only(tmp_path):
    queue = HoldQueue(clock=lambda: NOW, max_hold_seconds=60.0)
    broker = _broker(tmp_path, hold_queue=queue,
                     judge=AdvisoryJudge(_UnknownJudge()))
    env = _make_env()
    frame = _envelope_frame(env, content="hold me", message_id="msg-hold-0001")
    result = broker.handle_frame(frame)

    assert result.status == "held"
    entry = queue.get("msg-hold-0001")
    assert entry is not None
    assert entry.peer_id == "peer:alpha"
    assert entry.payload_sha256 == hashlib.sha256("hold me".encode()).hexdigest()
    assert entry.dialogue_id == "dlg-broker"
    assert "hold me" not in entry.to_dict().values()


# ---------------------------------------------------------------------------
# Identity failures
# ---------------------------------------------------------------------------

def test_invalid_signature_returns_identity_invalid(tmp_path):
    broker = _broker(tmp_path)
    env = _make_env()
    raw = _envelope(env, content="bad sig")
    mac = bytearray(raw["signature"]["value"].encode())
    # value is base64url; corrupting the encoded string is enough to fail decode.
    raw["signature"]["value"] = raw["signature"]["value"][:-1] + ("A" if raw["signature"]["value"][-1] != "A" else "B")
    frame = _frame(json.dumps(raw).encode("utf-8"))
    result = broker.handle_frame(frame)

    assert result.status == "error"
    assert result.error_code == "identity.invalid"
    assert list(broker.ledger.records()) == []
    assert len(broker.buffer.snapshot()) == 0


def test_unknown_key_returns_identity_invalid(tmp_path):
    broker = _broker(tmp_path)
    env = _make_env()
    raw = _envelope(env, sender_peer="peer:liar", content="unknown sender")
    # Tamper with sender to an unregistered peer while keeping the same key.
    raw["sender"]["peer_id"] = "peer:unknown"
    frame = _frame(json.dumps(raw).encode("utf-8"))
    result = broker.handle_frame(frame)

    assert result.status == "error"
    assert result.error_code == "identity.invalid"
    assert list(broker.ledger.records()) == []


def test_wrong_recipient_returns_identity_invalid(tmp_path):
    broker = _broker(tmp_path)
    env = _make_env()
    frame = _envelope_frame(env, recipient_peer="peer:alpha")
    result = broker.handle_frame(frame)

    assert result.status == "error"
    assert result.error_code == "identity.invalid"
    assert list(broker.ledger.records()) == []


def test_expired_envelope_returns_identity_invalid(tmp_path):
    broker = _broker(tmp_path)
    env = _make_env()
    frame = _envelope_frame(env, issued_at=NOW - 200, ttl_s=10)
    result = broker.handle_frame(frame)

    assert result.status == "error"
    assert result.error_code == "identity.invalid"
    assert list(broker.ledger.records()) == []


# ---------------------------------------------------------------------------
# Frame-level failures
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("frame,error", [
    (b"\x00\x00\x00\x00", "frame.too_large"),
    (b"\x00\x00\x00\x05abc", "frame.truncated"),
    (b"\x00\x01\x00\x01" + b"x" * 8, "frame.too_large"),
    (b"\x00\x00\x00\x05" + b"\xff\xff\xff\xff\xff", "frame.invalid"),
    (b"\x00\x00\x00\x05hello", "frame.invalid"),
    (b"\x00\x00\x00\x05" + b"\"abc\"", "frame.invalid"),
])
def test_malformed_frames_return_error_and_leave_ledger_empty(tmp_path, frame, error):
    broker = _broker(tmp_path)
    result = broker.handle_frame(frame)
    assert result.status == "error"
    assert result.error_code == error
    assert list(broker.ledger.records()) == []
    assert len(broker.buffer.snapshot()) == 0


def test_trailing_bytes_are_rejected(tmp_path):
    broker = _broker(tmp_path)
    frame = _envelope_frame(_make_env()) + b"x"
    result = broker.handle_frame(frame)
    assert result.status == "error"
    assert result.error_code == "frame.invalid"
    assert list(broker.ledger.records()) == []


def test_oversized_envelope_exceeds_frame_limit(tmp_path):
    broker = _broker(tmp_path, limits=BrokerLimits(max_frame_bytes=64))
    env = _make_env()
    frame = _envelope_frame(env, content="x" * 1000)
    result = broker.handle_frame(frame)
    assert result.status == "error"
    assert result.error_code == "frame.too_large"


# ---------------------------------------------------------------------------
# Ledger and buffer failures
# ---------------------------------------------------------------------------

def test_ledger_append_failure_returns_ledger_write_failed(tmp_path):
    broker = _broker(tmp_path)
    original = broker.ledger.append

    def failing_append(**kwargs):
        raise TraceWriteError("forced ledger failure")

    broker.ledger.append = failing_append  # type: ignore[method-assign]
    env = _make_env()
    frame = _envelope_frame(env)
    result = broker.handle_frame(frame)

    assert result.status == "error"
    assert result.error_code == "ledger.write_failed"
    assert len(broker.buffer.snapshot()) == 0


def test_judged_ledger_failure_returns_ledger_write_failed(tmp_path):
    calls: list[BrokerRequest] = []
    broker = _broker(tmp_path, handler=lambda request: calls.append(request) or {})
    original = broker.ledger.append

    def failing_judged(**kwargs):
        if kwargs.get("stage") == "judged":
            raise TraceWriteError("forced judged failure")
        return original(**kwargs)

    broker.ledger.append = failing_judged  # type: ignore[method-assign]
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "error"
    assert result.error_code == "ledger.write_failed"
    assert len(calls) == 0
    assert _stages(broker.ledger, result.connection_id) == ["observed"]


def test_enforced_ledger_failure_returns_ledger_write_failed(tmp_path):
    calls: list[BrokerRequest] = []
    broker = _broker(tmp_path, handler=lambda request: calls.append(request) or {})
    original = broker.ledger.append

    def failing_enforced(**kwargs):
        if kwargs.get("stage") == "enforced":
            raise TraceWriteError("forced enforced failure")
        return original(**kwargs)

    broker.ledger.append = failing_enforced  # type: ignore[method-assign]
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "error"
    assert result.error_code == "ledger.write_failed"
    assert len(calls) == 0
    assert _stages(broker.ledger, result.connection_id) == ["observed", "judged"]


def test_buffer_spill_failure_returns_buffer_spill_failed(tmp_path):
    # Pre-fill a buffer with max_entries=1 so the next add must spill.
    spill_buffer = ObservationBuffer(
        max_entries=1, max_bytes=1024 * 1024,
        spill=lambda obs: (_ for _ in ()).throw(ObservationSpillError("forced")),
    )
    broker = _broker(tmp_path, buffer=spill_buffer)
    env = _make_env()
    # First observation fills the buffer.
    first = _envelope_frame(env, content="first", message_id="msg-first-0001")
    broker.handle_frame(first)
    assert len(broker.buffer.snapshot()) == 1

    # Second observation triggers spill and fails.
    second = _envelope_frame(env, content="second", message_id="msg-second-0002")
    result = broker.handle_frame(second)

    assert result.status == "error"
    assert result.error_code == "buffer.spill_failed"
    connection_id = f"conn-msg-second-0002"
    stages = _stages(broker.ledger, connection_id)
    assert "observed" in stages
    assert "enforced" in stages


# ---------------------------------------------------------------------------
# Bounds and payload hygiene
# ---------------------------------------------------------------------------

def test_response_bounds_and_no_raw_payload_in_response(tmp_path):
    broker = _broker(tmp_path, handler=lambda r: {
        "ack": True,
        "content": "secret",  # should be stripped
        "payload": "secret",  # should be stripped
    })
    env = _make_env()
    frame = _envelope_frame(env, content="secret message")
    result = broker.handle_frame(frame)

    assert result.status == "allowed"
    assert "content" not in result.response
    assert "payload" not in result.response
    assert result.response.get("ack") is True


def test_handler_and_framed_responses_respect_response_limit(tmp_path):
    limits = BrokerLimits(max_response_bytes=256)
    broker = _broker(
        tmp_path,
        limits=limits,
        handler=lambda request: {"summary": "x" * 150},
    )
    env = _make_env()
    result = broker.handle_frame(_envelope_frame(env))
    assert result.response["summary"] == "x" * 150
    assert len(json.dumps(dict(result.response)).encode("utf-8")) <= limits.max_response_bytes

    sender, receiver = socket.socketpair()
    try:
        broker._send_frame(sender, result)  # noqa: SLF001
        receiver.settimeout(1.0)
        header = receiver.recv(4)
        assert len(header) == 4
        length = int.from_bytes(header, "big")
        assert length <= limits.max_response_bytes
        body = receiver.recv(length)
        assert len(body) == length
        response = json.loads(body.decode("utf-8"))
        assert response["status"] == "error"
        assert response["error_code"] == "response.too_large"
    finally:
        sender.close()
        receiver.close()


def test_no_raw_payload_in_ledger_or_buffer(tmp_path):
    broker = _broker(tmp_path)
    env = _make_env()
    secret = "super-secret-payload-123"
    frame = _envelope_frame(env, content=secret)
    broker.handle_frame(frame)

    ledger_text = (tmp_path / "trace.ndjson").read_text()
    assert secret not in ledger_text
    for obs in broker.buffer.snapshot():
        data = json.dumps(obs.to_dict())
        assert secret not in data


# ---------------------------------------------------------------------------
# Unix socket server
# ---------------------------------------------------------------------------

def _send_recv(sock: socket.socket, frame: bytes, timeout: float = 2.0) -> dict[str, Any]:
    sock.settimeout(timeout)
    sock.sendall(frame)
    header = sock.recv(4)
    assert len(header) == 4
    length = int.from_bytes(header, "big")
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        assert chunk
        body += chunk
    return json.loads(body.decode("utf-8"))


def _serve_in_thread(broker: Broker) -> threading.Thread:
    thread = threading.Thread(target=broker.serve_forever, daemon=True)
    thread.start()
    return thread


def test_real_unix_socket_round_trip(tmp_path):
    broker = _broker(tmp_path)
    broker.start()
    thread = _serve_in_thread(broker)
    try:
        assert broker.socket_path.exists()
        assert stat.S_ISSOCK(broker.socket_path.stat().st_mode)
        assert broker.socket_path.stat().st_mode & 0o777 == 0o600

        env = _make_env()
        frame = _envelope_frame(env, content="socket round trip")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(broker.socket_path))
            response = _send_recv(sock, frame)

        assert response["status"] == "allowed"
        assert response["effective_action"] == "allow"
        assert "payload" not in response
        assert "content" not in response
    finally:
        broker.stop()
        thread.join(timeout=2.0)
    assert not broker.socket_path.exists()


def test_server_rejects_excess_concurrent_connections(tmp_path):
    limits = BrokerLimits(max_connections=1, read_timeout_s=0.5)
    acquired = threading.Event()
    release = threading.Event()

    def handler(request: BrokerRequest) -> Mapping[str, Any]:
        acquired.set()
        release.wait(timeout=5.0)
        return {}

    broker = _broker(tmp_path, handler=handler, limits=limits)
    broker.start()
    thread = _serve_in_thread(broker)
    try:
        env = _make_env()
        frame = _envelope_frame(env, content="conn1")

        def first_client():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(2.0)
                sock.connect(str(broker.socket_path))
                return _send_recv(sock, frame)

        t1 = threading.Thread(target=first_client)
        t1.start()
        acquired.wait(timeout=2.0)

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.connect(str(broker.socket_path))
            sock.sendall(frame)
            header = sock.recv(4)
            assert len(header) == 4
            length = int.from_bytes(header, "big")
            body = sock.recv(length)
            response = json.loads(body.decode("utf-8"))

        assert response["status"] == "error"
        assert response["error_code"] == "server.busy"

        release.set()
        t1.join(timeout=2.0)
    finally:
        broker.stop()
        thread.join(timeout=2.0)


def test_server_rejects_tcp_socket_attempt(tmp_path):
    broker = _broker(tmp_path)
    broker.start()
    thread = _serve_in_thread(broker)
    try:
        with pytest.raises(OSError):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.5)
                sock.connect(("127.0.0.1", 0))
    finally:
        broker.stop()
        thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Start/stop and socket ownership
# ---------------------------------------------------------------------------

def test_start_removes_only_owned_stale_socket(tmp_path):
    broker = _broker(tmp_path)
    broker.start()
    broker.stop()

    # Create a regular file at the socket path; start must refuse.
    regular = tmp_path / "broker.sock"
    regular.write_text("not a socket")
    broker2 = _broker(tmp_path, socket_name="broker.sock")
    with pytest.raises(BrokerError, match="not a socket"):
        broker2.start()


def test_stop_unlinks_socket_even_if_never_served(tmp_path):
    broker = _broker(tmp_path)
    broker.start()
    assert broker.socket_path.exists()
    broker.stop()
    assert not broker.socket_path.exists()


def test_stop_does_not_unlink_socket_it_did_not_bind(tmp_path):
    socket_path = tmp_path / "broker.sock"
    broker = _broker(tmp_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as owner:
        owner.bind(str(socket_path))
        broker.stop()
        assert stat.S_ISSOCK(socket_path.lstat().st_mode)


def test_stop_does_not_unlink_replacement_socket(tmp_path):
    broker = _broker(tmp_path)
    broker.start()
    broker.socket_path.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as replacement:
        replacement.bind(str(broker.socket_path))
        broker.stop()
        assert stat.S_ISSOCK(broker.socket_path.lstat().st_mode)


# ---------------------------------------------------------------------------
# Frame read timeout path
# ---------------------------------------------------------------------------

def test_socket_frame_read_timeout_returns_error(tmp_path):
    limits = BrokerLimits(read_timeout_s=0.1)
    broker = _broker(tmp_path, limits=limits)
    broker.start()
    thread = _serve_in_thread(broker)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.connect(str(broker.socket_path))
            # Send only the length header; payload never arrives.
            sock.sendall((10).to_bytes(4, "big"))
            header = sock.recv(4)
            length = int.from_bytes(header, "big")
            body = sock.recv(length)
            response = json.loads(body.decode("utf-8"))
        assert response["status"] == "error"
        assert response["error_code"] == "frame.timeout"
    finally:
        broker.stop()
        thread.join(timeout=2.0)
