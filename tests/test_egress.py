"""Tests for the user-space outbound egress broker."""

from __future__ import annotations

import hashlib
import json
import socket
import stat
import threading
import urllib.request
from typing import Any, Mapping

import pytest

from watchfire.crypto import b64u_encode
from watchfire.egress import (
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_MAX_PAYLOAD_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_READ_TIMEOUT_S,
    EgressBroker,
    EgressError,
    EgressLimits,
    EgressPolicy,
    EgressRequest,
    EgressResult,
    EgressRule,
)
from watchfire.envelope import build_envelope
from watchfire.hold import HoldQueue
from watchfire.judge import (
    REASON_CODES,
    AdvisoryJudge,
    DeterministicJudge,
    JudgeDecision,
)
from watchfire.lab import BASE_TS, LOCAL_PEER, build_environment
from watchfire.observation import Observation, ObservationBuffer
from watchfire.packet import ReviewPacket
from watchfire.trace import TraceLedger, TraceWriteError

NOW = BASE_TS
AGENT = "peer:alpha"
DIALOGUE = "dlg-egress"
DESTINATION = "api.example.invalid"
PORT = 443
PROTOCOL = "tcp"
CAPABILITY = "text.summarize"
PAYLOAD_SHA = "a" * 64
REQUEST_ID = "msg-egr-0001"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_env():
    return build_environment()


def _rule(**overrides) -> EgressRule:
    values = {
        "agent_id": AGENT,
        "destination": DESTINATION,
        "port": PORT,
        "protocol": PROTOCOL,
        "capability": CAPABILITY,
    }
    values.update(overrides)
    return EgressRule(**values)


def _policy(*rules: EgressRule) -> EgressPolicy:
    return EgressPolicy(
        local_peer_id=LOCAL_PEER,
        rules=tuple(rules) if rules else (_rule(),),
    )


def _request_object(**overrides) -> dict[str, Any]:
    values = {
        "schema": "watchfire.egress-request/v1",
        "request_id": REQUEST_ID,
        "agent_id": AGENT,
        "destination": DESTINATION,
        "port": PORT,
        "protocol": PROTOCOL,
        "capability": CAPABILITY,
        "payload_sha256": PAYLOAD_SHA,
        "payload_bytes": 1234,
    }
    values.update(overrides)
    return values


def _content(obj: Mapping[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _envelope(
    env,
    *,
    request: Mapping[str, Any] | None = None,
    content: str | None = None,
    sender_peer: str = AGENT,
    capability: str = CAPABILITY,
    request_id: str = REQUEST_ID,
    dialogue_id: str = DIALOGUE,
    recipient_peer: str = LOCAL_PEER,
    issued_at: float = NOW,
    ttl_s: int = 120,
    sequence: int = 1,
    nonce: str | None = None,
    intent: str = "test egress request",
):
    sender_name = sender_peer.split(":", 1)[1]
    sender = env.keys[(sender_peer, f"key:{sender_name}-1")]
    recipient_name = recipient_peer.split(":", 1)[1]
    if content is None:
        content = _content(request if request is not None else _request_object())
    return build_envelope(
        sender=sender,
        recipient_peer_id=recipient_peer,
        recipient_key_id=f"key:{recipient_name}-1",
        capability=capability,
        content=content,
        intent=intent,
        correlation_id=dialogue_id,
        sequence=sequence,
        issued_at=issued_at,
        ttl_s=ttl_s,
        nonce=nonce or b64u_encode(bytes([sequence]) * 16),
        message_id=request_id,
    )


def _frame(body: bytes) -> bytes:
    return len(body).to_bytes(4, "big") + body


def _envelope_frame(env, **kwargs) -> bytes:
    raw = _envelope(env, **kwargs)
    return _frame(json.dumps(raw).encode("utf-8"))


def _broker(
    tmp_path,
    *,
    env=None,
    clock=None,
    handler=None,
    hold_queue=None,
    policy=None,
    buffer=None,
    ledger=None,
    judge=None,
    limits=None,
    socket_name: str = "egress.sock",
) -> EgressBroker:
    env = env or _make_env()
    return EgressBroker(
        socket_path=tmp_path / socket_name,
        registry=env.registry,
        policy=policy if policy is not None else _policy(),
        ledger=ledger if ledger is not None else TraceLedger(
            tmp_path / "trace.ndjson",
            clock=lambda: "2026-10-28T00:00:00Z",
        ),
        buffer=buffer if buffer is not None else ObservationBuffer(
            max_entries=100, max_bytes=1024 * 1024,
        ),
        judge=judge if judge is not None else AdvisoryJudge(DeterministicJudge()),
        hold_queue=hold_queue,
        handler=handler,
        limits=limits,
        clock=clock if clock is not None else (lambda: NOW),
    )


def _stages(ledger: TraceLedger, request_id: str = REQUEST_ID) -> list[str]:
    return [
        record.stage
        for record in ledger.read_connection(f"conn-{request_id}")
    ]


def _records(ledger: TraceLedger):
    return list(ledger.records())


def _seed_observation() -> Observation:
    return Observation(
        observation_id="obs-seed",
        connection_id="conn-seed",
        dialogue_id="dlg-seed",
        peer_id=AGENT,
        direction="outbound",
        destination="seed.example.invalid",
        port=PORT,
        protocol=PROTOCOL,
        payload_sha256="b" * 64,
        bytes=1,
        first_seen=NOW,
        last_seen=NOW,
        count=1,
        labels=(),
        confidence=0.0,
        evidence_spans=(),
    )


class _FixedJudge:
    def __init__(self, action: str) -> None:
        self.action = action

    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        return JudgeDecision(
            classification="malicious",
            decision=self.action,
            confidence=1.0,
            reason_code="malicious_pattern",
            evidence_refs=(packet.evidence_hashes[0],),
            model={"id": "test-judge", "version": "1"},
        )


class _UnknownEvidenceJudge:
    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        return JudgeDecision(
            classification="malicious",
            decision="drop",
            confidence=1.0,
            reason_code="malicious_pattern",
            evidence_refs=("f" * 64,),
            model={"id": "test-judge", "version": "1"},
        )


class _RaisingJudge:
    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        raise RuntimeError("judge exploded")


# ---------------------------------------------------------------------------
# Dataclasses and policy
# ---------------------------------------------------------------------------

def test_limits_defaults_and_validation():
    limits = EgressLimits()
    assert limits.max_frame_bytes == DEFAULT_MAX_FRAME_BYTES
    assert limits.max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES
    assert limits.max_connections == DEFAULT_MAX_CONNECTIONS
    assert limits.read_timeout_s == DEFAULT_READ_TIMEOUT_S
    assert limits.max_payload_bytes == DEFAULT_MAX_PAYLOAD_BYTES

    for name in (
        "max_frame_bytes", "max_response_bytes", "max_connections",
        "max_payload_bytes",
    ):
        with pytest.raises(EgressError, match="positive integer"):
            EgressLimits(**{name: 0})
    for value in (-1.0, 0.0, float("nan"), float("inf")):
        with pytest.raises(EgressError, match="finite positive number"):
            EgressLimits(read_timeout_s=value)


@pytest.mark.parametrize("destination", [
    "*.example.invalid",
    "api.*.invalid",
    "https://api.example.invalid",
    "api.example.invalid/path",
    "api.example.invalid:443",
    "user@api.example.invalid",
    "API.example.invalid",
    "api example.invalid",
    "..",
    "",
])
def test_rule_rejects_unsafe_destinations(destination):
    with pytest.raises(EgressError):
        _rule(destination=destination)


@pytest.mark.parametrize("port", [0, 65536, -1, True, "443"])
def test_rule_rejects_invalid_ports(port):
    with pytest.raises(EgressError):
        _rule(port=port)


@pytest.mark.parametrize("protocol", ["icmp", "TCP", "", None])
def test_rule_rejects_invalid_protocols(protocol):
    with pytest.raises(EgressError):
        _rule(protocol=protocol)


def test_rule_and_policy_validation():
    with pytest.raises(EgressError):
        _rule(capability="")
    with pytest.raises(EgressError):
        _rule(agent_id="alpha")
    with pytest.raises(EgressError):
        EgressPolicy(local_peer_id="beta")
    with pytest.raises(EgressError):
        EgressPolicy(rules=("not-a-rule",))


def test_policy_is_exact_and_immutable():
    policy = _policy()
    rule = policy.rules[0]
    before_refs = policy.refs()

    assert policy.allows(
        agent_id=AGENT, destination=DESTINATION, port=PORT,
        protocol=PROTOCOL, capability=CAPABILITY,
    )
    assert not policy.allows(
        agent_id=AGENT, destination="sub." + DESTINATION, port=PORT,
        protocol=PROTOCOL, capability=CAPABILITY,
    )
    assert not policy.allows(
        agent_id=AGENT, destination=DESTINATION, port=PORT,
        protocol="udp", capability=CAPABILITY,
    )
    assert not policy.allows(
        agent_id=AGENT, destination=DESTINATION, port=PORT + 1,
        protocol=PROTOCOL, capability=CAPABILITY,
    )
    assert not policy.allows(
        agent_id="peer:broker", destination=DESTINATION, port=PORT,
        protocol=PROTOCOL, capability=CAPABILITY,
    )
    assert not policy.allows(
        agent_id=AGENT, destination=DESTINATION, port=PORT,
        protocol=PROTOCOL, capability="text.echo",
    )

    refs = policy.refs()
    assert len(refs) == 1
    assert refs[0]["agent_id"] == rule.agent_id
    assert refs[0]["destination"] == rule.destination
    assert refs[0]["port"] == rule.port
    assert refs[0]["protocol"] == rule.protocol
    assert refs[0]["capability"] == rule.capability
    refs[0]["destination"] = "mutated.example.invalid"
    assert policy.refs() == before_refs
    assert policy.rules == (rule,)


def test_request_and_result_shapes():
    request = EgressRequest(
        request_id=REQUEST_ID,
        agent_id=AGENT,
        dialogue_id=DIALOGUE,
        destination=DESTINATION,
        port=PORT,
        protocol=PROTOCOL,
        capability=CAPABILITY,
        payload_sha256=PAYLOAD_SHA,
        payload_bytes=0,
        request_sha256="c" * 64,
    )
    assert set(request.to_dict()) == {
        "request_id", "agent_id", "dialogue_id", "destination", "port",
        "protocol", "capability", "payload_sha256", "payload_bytes",
        "request_sha256",
    }
    for unsafe in (
        "socket", "raw_payload", "payload", "urlopen", "url_opener",
        "dns", "resolve", "connect", "actuator",
    ):
        assert not hasattr(request, unsafe)

    decision = JudgeDecision.fail_closed()
    result = EgressResult(
        status="allowed", reason="ok", request_id=REQUEST_ID,
        trace_id="trace-" + REQUEST_ID, dialogue_id=DIALOGUE,
        effective_action="allow", judge=decision, packet_sha256="d" * 64,
        response={"ack": True}, error_code=None,
    )
    data = result.to_dict()
    assert data["judge"] == decision.to_dict()
    assert data["response"] == {"ack": True}
    with pytest.raises(EgressError):
        EgressResult(
            status="unknown", reason="x", request_id="", trace_id="",
            dialogue_id="", effective_action="allow", judge=None,
            packet_sha256=None, response={}, error_code=None,
        )
    with pytest.raises(EgressError):
        EgressResult(
            status="error", reason="x", request_id="", trace_id="",
            dialogue_id="", effective_action="drop", judge=None,
            packet_sha256=None, response={}, error_code="invented.code",
        )


# ---------------------------------------------------------------------------
# Allow and deny paths
# ---------------------------------------------------------------------------

def test_valid_signed_request_with_exact_rule_is_allowed(tmp_path):
    calls: list[EgressRequest] = []

    def handler(request: EgressRequest) -> Mapping[str, Any]:
        calls.append(request)
        return {"ack": True, "agent": request.agent_id}

    broker = _broker(tmp_path, handler=handler)
    env = _make_env()
    result = broker.handle_frame(_envelope_frame(env))

    assert result.status == "allowed"
    assert result.effective_action == "allow"
    assert result.error_code is None
    assert result.packet_sha256 is not None
    assert len(calls) == 1
    request = calls[0]
    assert request.request_id == REQUEST_ID
    assert request.agent_id == AGENT
    assert request.dialogue_id == DIALOGUE
    assert request.destination == DESTINATION
    assert request.port == PORT
    assert request.protocol == PROTOCOL
    assert request.capability == CAPABILITY
    assert request.payload_sha256 == PAYLOAD_SHA
    assert request.payload_bytes == 1234
    assert request.request_sha256 == hashlib.sha256(
        _content(_request_object()).encode("utf-8")
    ).hexdigest()

    assert _stages(broker.ledger) == ["observed", "judged", "enforced"]
    observations = broker.buffer.snapshot()
    assert len(observations) == 1
    observation = observations[0]
    assert observation.peer_id == AGENT
    assert observation.direction == "outbound"
    assert observation.destination == DESTINATION
    assert observation.port == PORT
    assert observation.protocol == PROTOCOL
    assert observation.payload_sha256 == PAYLOAD_SHA
    assert observation.bytes == 1234
    assert observation.first_seen == observation.last_seen == NOW
    assert observation.labels == ()
    assert observation.confidence == 0.0
    assert observation.evidence_spans == ()

    assert result.response["ack"] is True
    assert "content" not in result.response
    assert "payload" not in result.response


def test_observation_uses_one_timestamp(tmp_path):
    timestamp = NOW + 0.1
    broker = _broker(tmp_path, clock=lambda: timestamp)
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "allowed"
    observation = broker.buffer.snapshot()[0]
    assert observation.first_seen == observation.last_seen == timestamp


def test_no_rule_is_dropped_without_handler(tmp_path):
    calls: list[EgressRequest] = []
    broker = _broker(
        tmp_path,
        policy=EgressPolicy(local_peer_id=LOCAL_PEER, rules=()),
        handler=lambda request: calls.append(request) or {},
    )
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "dropped"
    assert result.effective_action == "drop"
    assert result.error_code == "policy.denied"
    assert calls == []
    assert _stages(broker.ledger) == ["observed", "judged", "enforced"]
    enforced = broker.ledger.read_connection("conn-" + REQUEST_ID)[-1]
    assert enforced.decision["action"] == "drop"
    assert enforced.decision["reason_code"] == "policy.denied"


@pytest.mark.parametrize("mismatch", [
    {"destination": "other.example.invalid"},
    {"port": 8443},
    {"protocol": "udp"},
    {"capability": "text.echo"},
])
def test_exact_rule_mismatch_is_dropped(tmp_path, mismatch):
    calls: list[EgressRequest] = []
    request = _request_object(**mismatch)
    envelope = _envelope(
        _make_env(),
        request=request,
        capability=str(request["capability"]),
    )
    broker = _broker(tmp_path, handler=lambda req: calls.append(req) or {})
    result = broker.handle_frame(_frame(json.dumps(envelope).encode("utf-8")))

    assert result.status == "dropped"
    assert result.error_code == "policy.denied"
    assert calls == []


def test_agent_rule_mismatch_is_dropped(tmp_path):
    calls: list[EgressRequest] = []
    request = _request_object(agent_id="peer:broker")
    envelope = _envelope(_make_env(), request=request, sender_peer="peer:broker")
    broker = _broker(tmp_path, handler=lambda req: calls.append(req) or {})
    result = broker.handle_frame(_frame(json.dumps(envelope).encode("utf-8")))

    assert result.status == "dropped"
    assert result.error_code == "policy.denied"
    assert calls == []


def test_exact_subdomain_does_not_match(tmp_path):
    broker = _broker(tmp_path)
    request = _request_object(destination="sub." + DESTINATION)
    result = broker.handle_frame(
        _frame(json.dumps(_envelope(_make_env(), request=request)).encode("utf-8"))
    )
    assert result.status == "dropped"
    assert result.error_code == "policy.denied"
    assert broker.buffer.snapshot()[0].destination == "sub." + DESTINATION


# ---------------------------------------------------------------------------
# Request content and identity failures
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("request_id,agent_id,capability", [
    ("msg-egr-other", AGENT, CAPABILITY),
    (REQUEST_ID, "peer:broker", CAPABILITY),
    (REQUEST_ID, AGENT, "text.echo"),
])
def test_envelope_request_inconsistency_is_request_invalid(
    tmp_path, request_id, agent_id, capability,
):
    calls: list[EgressRequest] = []
    request = _request_object(
        request_id=request_id, agent_id=agent_id, capability=capability,
    )
    envelope = _envelope(
        _make_env(),
        request=request,
        request_id=REQUEST_ID,
        capability=CAPABILITY,
    )
    broker = _broker(tmp_path, handler=lambda req: calls.append(req) or {})
    result = broker.handle_frame(_frame(json.dumps(envelope).encode("utf-8")))

    assert result.status == "error"
    assert result.error_code == "request.invalid"
    assert calls == []
    assert _records(broker.ledger) == []
    assert broker.buffer.snapshot() == []


def test_payload_bytes_above_limit_is_request_invalid(tmp_path):
    limits = EgressLimits(max_payload_bytes=100)
    request = _request_object(payload_bytes=101)
    broker = _broker(tmp_path, limits=limits)
    result = broker.handle_frame(
        _frame(json.dumps(_envelope(_make_env(), request=request)).encode("utf-8"))
    )

    assert result.status == "error"
    assert result.error_code == "request.invalid"
    assert _records(broker.ledger) == []
    assert broker.buffer.snapshot() == []


@pytest.mark.parametrize("content", [
    "not json",
    "[]",
    '{"schema": "watchfire.egress-request/v1"}',
    '{"schema": "watchfire.egress-request/v1", "unknown": true}',
])
def test_malformed_request_content_is_request_invalid(tmp_path, content):
    broker = _broker(tmp_path)
    envelope = _envelope(_make_env(), content=content)
    result = broker.handle_frame(_frame(json.dumps(envelope).encode("utf-8")))

    assert result.status == "error"
    assert result.error_code == "request.invalid"
    assert _records(broker.ledger) == []
    assert broker.buffer.snapshot() == []


@pytest.mark.parametrize("case", [
    "bad_signature", "unknown_key", "wrong_recipient", "expired", "revoked",
    "missing_signature",
])
def test_identity_failures_write_nothing(tmp_path, case):
    env = _make_env()
    kwargs: dict[str, Any] = {}
    if case == "bad_signature":
        raw = _envelope(env)
        raw["signature"]["value"] = b64u_encode(b"\x00" * 32)
    elif case == "unknown_key":
        raw = _envelope(env)
        sender = env.keys[(AGENT, "key:impostor")]
        raw = build_envelope(
            sender=sender,
            recipient_peer_id=LOCAL_PEER,
            recipient_key_id="key:beta-1",
            capability=CAPABILITY,
            content=_content(_request_object()),
            intent="test",
            correlation_id=DIALOGUE,
            sequence=1,
            issued_at=NOW,
            ttl_s=120,
            message_id=REQUEST_ID,
        )
    elif case == "wrong_recipient":
        raw = _envelope(env, recipient_peer="peer:broker")
    elif case == "expired":
        kwargs = {"issued_at": NOW - 1000}
        raw = _envelope(env, **kwargs)
    elif case == "revoked":
        env.registry.revoke_key(AGENT, "key:alpha-1")
        raw = _envelope(env)
    else:
        raw = _envelope(env)
        raw.pop("signature")

    broker = _broker(tmp_path, env=env)
    result = broker.handle_frame(_frame(json.dumps(raw).encode("utf-8")))

    assert result.status == "error"
    assert result.error_code == "identity.invalid"
    assert _records(broker.ledger) == []
    assert broker.buffer.snapshot() == []


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------

def test_replayed_signed_request_is_rejected(tmp_path):
    calls: list[EgressRequest] = []
    broker = _broker(tmp_path, handler=lambda req: calls.append(req) or {"ok": True})
    frame = _envelope_frame(_make_env())

    first = broker.handle_frame(frame)
    second = broker.handle_frame(frame)

    assert first.status == "allowed"
    assert second.status == "error"
    assert second.error_code == "request.replay"
    assert len(calls) == 1
    assert _stages(broker.ledger) == ["observed", "judged", "enforced"]
    assert len(broker.buffer.snapshot()) == 1


def test_same_request_id_from_another_agent_is_replay(tmp_path):
    calls: list[EgressRequest] = []
    policy = _policy(_rule(), _rule(agent_id="peer:broker"))
    broker = _broker(
        tmp_path, policy=policy,
        handler=lambda req: calls.append(req) or {"ok": True},
    )

    first = broker.handle_frame(_envelope_frame(_make_env()))
    second = broker.handle_frame(_envelope_frame(
        _make_env(),
        request=_request_object(agent_id="peer:broker"),
        sender_peer="peer:broker",
        request_id=REQUEST_ID,
        dialogue_id="dlg-other",
    ))

    assert first.status == "allowed"
    assert second.status == "error"
    assert second.error_code == "request.replay"
    assert len(calls) == 1
    assert _stages(broker.ledger) == ["observed", "judged", "enforced"]
    assert len(broker.buffer.snapshot()) == 1


# ---------------------------------------------------------------------------
# Judge merge
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", ["drop", "quarantine", "escalate"])
def test_malicious_judge_restricts_an_allowed_rule(tmp_path, action):
    calls: list[EgressRequest] = []
    judge = AdvisoryJudge(_FixedJudge(action))
    broker = _broker(
        tmp_path, judge=judge,
        handler=lambda req: calls.append(req) or {"ok": True},
    )
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "dropped"
    assert result.effective_action == action
    assert result.judge is not None
    assert result.judge.reason_code in REASON_CODES
    assert calls == []
    records = broker.ledger.read_connection("conn-" + REQUEST_ID)
    assert [record.stage for record in records] == [
        "observed", "judged", "enforced",
    ]
    assert records[-1].decision["action"] == action


def test_unknown_judge_evidence_fails_closed_to_hold(tmp_path):
    calls: list[EgressRequest] = []
    hold_queue = HoldQueue(clock=lambda: NOW)
    broker = _broker(
        tmp_path,
        judge=AdvisoryJudge(_UnknownEvidenceJudge()),
        hold_queue=hold_queue,
        handler=lambda req: calls.append(req) or {"ok": True},
    )
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "held"
    assert result.effective_action == "hold"
    assert result.judge is not None
    assert result.judge.decision == "hold"
    assert result.judge.reason_code in REASON_CODES
    assert calls == []
    entries = hold_queue.list()
    assert len(entries) == 1
    assert entries[0].peer_id == AGENT
    assert entries[0].message_id == REQUEST_ID
    assert entries[0].dialogue_id == DIALOGUE
    assert entries[0].payload_sha256 == PAYLOAD_SHA
    assert "content" not in entries[0].to_dict()
    assert "payload" not in entries[0].to_dict()


def test_raising_judge_fails_closed_to_hold(tmp_path):
    broker = _broker(tmp_path, judge=AdvisoryJudge(_RaisingJudge()))
    result = broker.handle_frame(_envelope_frame(_make_env()))
    assert result.status == "held"
    assert result.effective_action == "hold"


# ---------------------------------------------------------------------------
# Ledger and buffer failures
# ---------------------------------------------------------------------------

def test_ledger_append_failure_leaves_buffer_empty(tmp_path, monkeypatch):
    calls: list[EgressRequest] = []
    broker = _broker(tmp_path, handler=lambda req: calls.append(req) or {})

    def fail_append(**kwargs):
        raise TraceWriteError("ledger unavailable")

    monkeypatch.setattr(broker.ledger, "append", fail_append)
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "error"
    assert result.error_code == "ledger.write_failed"
    assert calls == []
    assert broker.buffer.snapshot() == []
    assert _records(broker.ledger) == []


def test_late_ledger_failure_blocks_delivery(tmp_path, monkeypatch):
    calls: list[EgressRequest] = []
    broker = _broker(tmp_path, handler=lambda req: calls.append(req) or {})
    original = broker.ledger.append

    def fail_judged(**kwargs):
        if kwargs.get("stage") == "judged":
            raise TraceWriteError("judged append failed")
        return original(**kwargs)

    monkeypatch.setattr(broker.ledger, "append", fail_judged)
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "error"
    assert result.error_code == "ledger.write_failed"
    assert calls == []
    assert _stages(broker.ledger) == ["observed"]


def test_buffer_spill_failure_appends_enforced_drop(tmp_path):
    calls: list[EgressRequest] = []
    buffer = ObservationBuffer(
        max_entries=1,
        max_bytes=1024 * 1024,
        max_per_peer=1,
        max_per_dialogue=1,
        ttl_seconds=300.0,
    )
    buffer.add(_seed_observation())
    broker = _broker(
        tmp_path, buffer=buffer,
        handler=lambda req: calls.append(req) or {},
    )
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "error"
    assert result.error_code == "buffer.spill_failed"
    assert result.effective_action == "drop"
    assert calls == []
    records = broker.ledger.read_connection("conn-" + REQUEST_ID)
    assert [record.stage for record in records] == ["observed", "enforced"]
    assert records[-1].decision["action"] == "drop"
    assert records[-1].decision["reason_code"] == "buffer.spill_failed"


# ---------------------------------------------------------------------------
# Frame parsing and response bounds
# ---------------------------------------------------------------------------

def test_malformed_frames_write_nothing(tmp_path):
    broker = _broker(tmp_path)
    env = _make_env()
    valid_body = json.dumps(_envelope(env)).encode("utf-8")
    cases = [
        b"",
        b"\x00\x00",
        (0).to_bytes(4, "big"),
        (DEFAULT_MAX_FRAME_BYTES + 1).to_bytes(4, "big"),
        (10).to_bytes(4, "big") + b"abc",
        _frame(b"\xff\xfe\xfd"),
        _frame(b"[]"),
        _frame(b"{"),
        _frame(valid_body) + b"x",
    ]
    for frame in cases:
        result = broker.handle_frame(frame)
        assert result.status == "error"
        assert result.error_code is not None
        assert result.error_code.startswith("frame.")
    assert _records(broker.ledger) == []
    assert broker.buffer.snapshot() == []


def test_frame_size_limit_is_enforced(tmp_path):
    broker = _broker(tmp_path, limits=EgressLimits(max_frame_bytes=32))
    body = json.dumps(_envelope(_make_env())).encode("utf-8")
    result = broker.handle_frame(_frame(body))
    assert result.status == "error"
    assert result.error_code == "frame.too_large"


def test_handler_response_is_sanitized_and_bounded(tmp_path):
    limits = EgressLimits(max_response_bytes=256)
    broker = _broker(
        tmp_path,
        limits=limits,
        handler=lambda request: {
            "summary": "x" * 150,
            "content": "raw-secret",
            "payload": {"bytes": "raw"},
            "safe": True,
        },
    )
    result = broker.handle_frame(_envelope_frame(_make_env()))
    assert result.status == "allowed"
    assert result.response["summary"] == "x" * 150
    assert result.response["safe"] is True
    assert "content" not in result.response
    assert "payload" not in result.response
    assert len(json.dumps(dict(result.response)).encode("utf-8")) <= 256

    sender, receiver = socket.socketpair()
    try:
        broker._send_frame(sender, result)  # noqa: SLF001
        receiver.settimeout(1.0)
        header = receiver.recv(4)
        assert len(header) == 4
        length = int.from_bytes(header, "big")
        assert length <= limits.max_response_bytes
        body = receiver.recv(length)
        framed = json.loads(body.decode("utf-8"))
    finally:
        sender.close()
        receiver.close()
    assert framed["status"] == "error"
    assert framed["error_code"] == "response.too_large"


# ---------------------------------------------------------------------------
# Raw payload and network isolation
# ---------------------------------------------------------------------------

def test_no_raw_content_or_payload_marker_leaks(tmp_path):
    marker = "super-secret-payload-marker-123"
    calls: list[EgressRequest] = []

    def handler(request: EgressRequest) -> Mapping[str, Any]:
        calls.append(request)
        return {"content": marker, "payload": marker, "safe": True}

    env = _make_env()
    broker = _broker(tmp_path, handler=handler)
    raw = _envelope(env, intent=marker)
    content_text = raw["payload"]["content"]
    frame = _frame(json.dumps(raw).encode("utf-8"))
    result = broker.handle_frame(frame)

    assert result.status == "allowed"
    ledger_text = (tmp_path / "trace.ndjson").read_text(encoding="utf-8")
    assert marker not in ledger_text
    assert content_text not in ledger_text
    buffer_text = json.dumps(
        [observation.to_dict() for observation in broker.buffer.snapshot()]
    )
    assert marker not in buffer_text
    assert marker not in json.dumps(calls[0].to_dict())
    assert marker not in json.dumps(result.to_dict())
    assert marker not in json.dumps(dict(result.response))
    assert result.response["safe"] is True


def test_allowed_flow_never_calls_network_functions(tmp_path, monkeypatch):
    calls: list[tuple[str, Any]] = []

    def forbidden(name):
        def fail(*args, **kwargs):
            calls.append((name, args))
            raise AssertionError(f"{name} must not be called")
        return fail

    monkeypatch.setattr(socket, "create_connection", forbidden("create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", forbidden("getaddrinfo"))
    monkeypatch.setattr(urllib.request, "urlopen", forbidden("urlopen"))

    broker = _broker(tmp_path)
    result = broker.handle_frame(_envelope_frame(_make_env()))

    assert result.status == "allowed"
    assert calls == []


def test_repeated_allowed_requests_do_not_change_policy(tmp_path):
    calls: list[EgressRequest] = []
    policy = _policy()
    broker = _broker(
        tmp_path, policy=policy,
        handler=lambda req: calls.append(req) or {"ok": True},
    )
    before_rules = policy.rules
    before_refs = policy.refs()

    first = broker.handle_frame(_envelope_frame(
        _make_env(), request=_request_object(request_id="msg-egr-0001"),
        request_id="msg-egr-0001",
    ))
    second = broker.handle_frame(_envelope_frame(
        _make_env(), request=_request_object(request_id="msg-egr-0002"),
        request_id="msg-egr-0002",
    ))
    denied_request = _request_object(
        request_id="msg-egr-0003", capability="text.echo",
    )
    denied_request_again = _request_object(
        request_id="msg-egr-0004", capability="text.echo",
    )
    denied = broker.handle_frame(_envelope_frame(
        _make_env(), request=denied_request, capability="text.echo",
        request_id="msg-egr-0003",
    ))
    denied_again = broker.handle_frame(_envelope_frame(
        _make_env(), request=denied_request_again, capability="text.echo",
        request_id="msg-egr-0004",
    ))

    assert first.status == second.status == "allowed"
    assert denied.status == denied_again.status == "dropped"
    assert denied.effective_action == denied_again.effective_action == "drop"
    assert denied.error_code == denied_again.error_code == "policy.denied"
    assert policy.rules == before_rules
    assert policy.refs() == before_refs
    assert len(calls) == 2


# ---------------------------------------------------------------------------
# Unix socket server
# ---------------------------------------------------------------------------

def _send_recv(
    sock: socket.socket, frame: bytes, timeout: float = 2.0,
) -> dict[str, Any]:
    sock.settimeout(timeout)
    sock.sendall(frame)
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        assert chunk
        header += chunk
    length = int.from_bytes(header, "big")
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        assert chunk
        body += chunk
    return json.loads(body.decode("utf-8"))


def _serve_in_thread(broker: EgressBroker) -> threading.Thread:
    thread = threading.Thread(target=broker.serve_forever, daemon=True)
    thread.start()
    return thread


def test_real_unix_socket_round_trip(tmp_path, monkeypatch):
    calls: list[tuple[str, Any]] = []

    def forbidden(name):
        def fail(*args, **kwargs):
            calls.append((name, args))
            raise AssertionError(f"{name} must not be called")
        return fail

    monkeypatch.setattr(socket, "create_connection", forbidden("create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", forbidden("getaddrinfo"))
    monkeypatch.setattr(urllib.request, "urlopen", forbidden("urlopen"))

    broker = _broker(tmp_path)
    broker.start()
    thread = _serve_in_thread(broker)
    try:
        assert broker.address == str(tmp_path / "egress.sock")
        assert broker.socket_path.exists()
        assert stat.S_ISSOCK(broker.socket_path.stat().st_mode)
        assert broker.socket_path.stat().st_mode & 0o777 == 0o600

        frame = _envelope_frame(_make_env())
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(broker.socket_path))
            response = _send_recv(sock, frame)

        assert response["status"] == "allowed"
        assert response["effective_action"] == "allow"
        assert response["request_id"] == REQUEST_ID
        assert "judge" not in response
        assert "content" not in response
        assert "payload" not in response
    finally:
        broker.stop()
        thread.join(timeout=2.0)

    assert not broker.socket_path.exists()
    assert calls == []


def test_server_rejects_excess_concurrent_connections(tmp_path):
    limits = EgressLimits(max_connections=1, read_timeout_s=0.5)
    acquired = threading.Event()
    release = threading.Event()

    def handler(request: EgressRequest) -> Mapping[str, Any]:
        acquired.set()
        release.wait(timeout=5.0)
        return {}

    broker = _broker(tmp_path, handler=handler, limits=limits)
    broker.start()
    thread = _serve_in_thread(broker)
    try:
        frame_one = _envelope_frame(
            _make_env(), request=_request_object(request_id="msg-egr-1001"),
            request_id="msg-egr-1001",
        )
        frame_two = _envelope_frame(
            _make_env(), request=_request_object(request_id="msg-egr-1002"),
            request_id="msg-egr-1002",
        )

        def first_client():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.connect(str(broker.socket_path))
                return _send_recv(sock, frame_one)

        first = threading.Thread(target=first_client)
        first.start()
        assert acquired.wait(timeout=2.0)

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.connect(str(broker.socket_path))
            response = _send_recv(sock, frame_two)

        assert response["status"] == "error"
        assert response["error_code"] == "server.busy"

        release.set()
        first.join(timeout=2.0)
    finally:
        broker.stop()
        thread.join(timeout=2.0)


def test_socket_frame_read_timeout_returns_error(tmp_path):
    broker = _broker(
        tmp_path, limits=EgressLimits(read_timeout_s=0.1, max_connections=1),
    )
    broker.start()
    thread = _serve_in_thread(broker)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.connect(str(broker.socket_path))
            sock.sendall((10).to_bytes(4, "big"))
            header = sock.recv(4)
            length = int.from_bytes(header, "big")
            body = b""
            while len(body) < length:
                chunk = sock.recv(length - len(body))
                assert chunk
                body += chunk
            response = json.loads(body.decode("utf-8"))
        assert response["status"] == "error"
        assert response["error_code"] == "frame.timeout"
    finally:
        broker.stop()
        thread.join(timeout=2.0)


def test_socket_start_stop_and_stale_path_semantics(tmp_path):
    broker = _broker(tmp_path)
    broker.start()
    assert broker.socket_path.exists()
    broker.stop()
    assert not broker.socket_path.exists()

    regular = tmp_path / "egress.sock"
    regular.write_text("not a socket", encoding="utf-8")
    broker_two = _broker(tmp_path)
    with pytest.raises(EgressError, match="not a socket"):
        broker_two.start()


def test_stop_does_not_unlink_a_replacement_socket(tmp_path):
    broker = _broker(tmp_path)
    broker.start()
    broker.socket_path.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as replacement:
        replacement.bind(str(broker.socket_path))
        broker.stop()
        assert stat.S_ISSOCK(broker.socket_path.lstat().st_mode)
