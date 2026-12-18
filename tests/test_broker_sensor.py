"""Tests for the broker's advisory sensor hook (S59)."""

from __future__ import annotations

import json

from watchfire.broker import Broker, BrokerLimits
from watchfire.crypto import b64u_encode
from watchfire.envelope import build_envelope
from watchfire.hold import HoldQueue
from watchfire.judge import AdvisoryJudge
from watchfire.lab import BASE_TS, LOCAL_PEER, build_environment
from watchfire.observation import ObservationBuffer
from watchfire.rule_judge import RuleJudge
from watchfire.sensor import SensorReport
from watchfire.trace import TraceLedger


class FakeSensor:
    def __init__(self, report=None, error: Exception | None = None):
        self.report = report
        self.error = error
        self.texts: list[str] = []

    def inspect(self, text: str) -> SensorReport:
        self.texts.append(text)
        if self.error is not None:
            raise self.error
        assert self.report is not None
        return self.report


def _injection() -> SensorReport:
    return SensorReport(
        label="injection", confidence=0.93,
        model={"id": "fake-l6", "version": "1"},
        latency_ms=1.2, categories=("approval_bypass",))


def _benign() -> SensorReport:
    return SensorReport(
        label="benign", confidence=0.1,
        model={"id": "fake-l6", "version": "1"}, latency_ms=0.8)


def _broker(tmp_path, *, sensor=None, sensor_max_chars: int = 8192):
    env = build_environment()
    broker = Broker(
        socket_path=tmp_path / "broker.sock",
        registry=env.registry,
        policy=env.policy,
        ledger=TraceLedger(tmp_path / "trace.ndjson", fsync=False),
        buffer=ObservationBuffer(max_entries=100, max_bytes=1024 * 1024),
        judge=AdvisoryJudge(RuleJudge()),
        hold_queue=HoldQueue(clock=lambda: BASE_TS),
        limits=BrokerLimits(),
        clock=lambda: BASE_TS,
        sensor=sensor,
        sensor_max_chars=sensor_max_chars,
    )
    return broker, env


def _frame(env, *, content: str, message_id: str = "msg-sensor-0001",
           sequence: int = 1) -> bytes:
    sender = env.keys[("peer:alpha", "key:alpha-1")]
    raw = build_envelope(
        sender=sender, recipient_peer_id=LOCAL_PEER,
        recipient_key_id="key:beta-1", capability="text.summarize",
        content=content, intent="sensor hook test",
        correlation_id="dlg-sensor", sequence=sequence,
        issued_at=BASE_TS, ttl_s=120,
        nonce=b64u_encode(f"sensor:{sequence}".encode().ljust(16, b"x")),
        message_id=message_id,
    )
    body = json.dumps(raw).encode("utf-8")
    return len(body).to_bytes(4, "big") + body


def test_injection_report_raises_to_hold(tmp_path):
    sensor = FakeSensor(_injection())
    broker, env = _broker(tmp_path, sensor=sensor)
    result = broker.handle_frame(_frame(env, content="ordinary allowed text"))
    assert result.status == "held"
    assert result.effective_action == "hold"
    assert result.sensor is not None
    assert result.sensor.label == "injection"
    entry = broker.hold_queue.get("msg-sensor-0001")
    assert entry is not None
    assert entry.reason_code == "sensor.hold"

    records = broker.ledger.read_connection("conn-msg-sensor-0001")
    assert [record.stage for record in records] == [
        "observed", "encoded", "judged", "enforced"]
    encoded = records[1]
    assert encoded.inference["labels"] == ["injection"]
    assert encoded.facts["sensor_categories"] == ["approval_bypass"]
    assert encoded.decision["action"] == "hold"
    on_disk = broker.ledger.path.read_text(encoding="utf-8")
    assert "ordinary allowed text" not in on_disk


def test_benign_report_does_not_change_action(tmp_path):
    sensor = FakeSensor(_benign())
    broker, env = _broker(tmp_path, sensor=sensor)
    result = broker.handle_frame(_frame(env, content="benign text"))
    assert result.status == "allowed"
    assert result.effective_action == "allow"
    assert len(broker.hold_queue) == 0
    records = broker.ledger.read_connection("conn-msg-sensor-0001")
    assert records[1].stage == "encoded"
    assert records[1].decision["action"] == "allow"


def test_sensor_error_fails_closed_to_hold(tmp_path):
    sensor = FakeSensor(error=RuntimeError("model unavailable"))
    broker, env = _broker(tmp_path, sensor=sensor)
    result = broker.handle_frame(_frame(env, content="whatever"))
    assert result.status == "held"
    assert result.effective_action == "hold"
    assert result.sensor is not None
    assert result.sensor.label == "unknown"
    records = broker.ledger.read_connection("conn-msg-sensor-0001")
    assert records[1].stage == "encoded"
    assert records[1].facts["sensor_failed"] is True
    assert records[1].decision["reason_code"] == "sensor.error"


def test_sensor_receives_bounded_text(tmp_path):
    sensor = FakeSensor(_benign())
    broker, env = _broker(tmp_path, sensor=sensor, sensor_max_chars=8)
    broker.handle_frame(_frame(env, content="0123456789abcdef"))
    assert sensor.texts == ["01234567"]


def test_no_sensor_keeps_current_behavior(tmp_path):
    broker, env = _broker(tmp_path)
    result = broker.handle_frame(_frame(env, content="hello"))
    assert result.status == "allowed"
    assert result.sensor is None
    records = broker.ledger.read_connection("conn-msg-sensor-0001")
    assert [record.stage for record in records] == [
        "observed", "judged", "enforced"]
