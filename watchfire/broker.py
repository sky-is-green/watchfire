"""User-space inbound connection broker.

The broker accepts one framed signed envelope over a Unix domain socket,
validates identity before content, records observations to the trace ledger
before the hot buffer, builds a Focal packet, asks the advisory judge, merges
with deterministic policy, and returns a bounded response.

This is a lab broker, not a firewall: Unix sockets only, no raw payload in
evidence, no actuator calls, and default deny unless a capability grant exists.
"""

from __future__ import annotations

import json
import math
import os
import socket
import socketserver
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping

from .envelope import validate_envelope
from .hold import HoldQueue
from .identity import KeyRegistry
from .judge import AdvisoryJudge, JudgeDecision, merge_with_policy
from .observation import Observation, ObservationBuffer, ObservationSpillError
from .packet import PacketLimits, build_review_packet
from .protocol import ProtocolError
from .relay import RelayPolicy
from .sensor import (
    SensorReport,
    SensorValidationError,
    TextSensor,
    bounded_text,
)
from .trace import TraceError, TraceLedger

DEFAULT_MAX_FRAME_BYTES = 64 * 1024
DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024
DEFAULT_MAX_CONNECTIONS = 8
DEFAULT_READ_TIMEOUT_S = 2.0

_BROKER_VERSION = "1"
_ACTOR = {"type": "watcher", "id": "watcher:broker", "version": _BROKER_VERSION}
_RAW_RESPONSE_KEYS = frozenset({"content", "payload", "body", "raw", "text"})
_MAX_REASON_LENGTH = 512
_MAX_TEXT_LENGTH = 4096
_MAX_RESPONSE_ITEMS = 128
_MAX_RESPONSE_DEPTH = 8


class BrokerError(ValueError):
    """A broker configuration or runtime error."""


class FrameError(ValueError):
    """A frame-level error with a closed code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class BrokerLimits:
    """Resource limits for the inbound broker."""

    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_connections: int = DEFAULT_MAX_CONNECTIONS
    read_timeout_s: float = DEFAULT_READ_TIMEOUT_S

    def __post_init__(self) -> None:
        for name in ("max_frame_bytes", "max_response_bytes", "max_connections"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise BrokerError(f"{name} must be a positive integer")
        if (
            isinstance(self.read_timeout_s, bool)
            or not isinstance(self.read_timeout_s, (int, float))
            or not math.isfinite(self.read_timeout_s)
            or self.read_timeout_s <= 0
        ):
            raise BrokerError("read_timeout_s must be a finite positive number")


@dataclass(frozen=True)
class BrokerRequest:
    """Safe request metadata passed to a handler.  No socket or raw payload."""

    connection_id: str
    trace_id: str
    dialogue_id: str
    peer_id: str
    capability: str
    payload_sha256: str
    payload_bytes: int
    packet_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Return a plain, detached JSON-compatible dictionary."""
        return {
            "connection_id": self.connection_id,
            "trace_id": self.trace_id,
            "dialogue_id": self.dialogue_id,
            "peer_id": self.peer_id,
            "capability": self.capability,
            "payload_sha256": self.payload_sha256,
            "payload_bytes": self.payload_bytes,
            "packet_sha256": self.packet_sha256,
        }


@dataclass(frozen=True)
class BrokerResult:
    """Outcome of handling one framed envelope."""

    status: str
    reason: str
    connection_id: str
    trace_id: str
    dialogue_id: str
    effective_action: str
    judge: JudgeDecision | None
    packet_sha256: str | None
    response: Mapping[str, Any]
    error_code: str | None
    sensor: SensorReport | None = None

    def __post_init__(self) -> None:
        if self.status not in ("allowed", "held", "dropped", "error"):
            raise BrokerError(f"invalid status {self.status!r}")
        if self.effective_action not in (
            "allow", "hold", "drop", "quarantine", "escalate",
        ):
            raise BrokerError(f"invalid effective_action {self.effective_action!r}")
        if self.sensor is not None and not isinstance(self.sensor, SensorReport):
            raise BrokerError("sensor must be a SensorReport or None")

    def to_dict(self) -> dict[str, Any]:
        """Return a plain dict with the judge encoded via ``to_dict()``."""
        return {
            "status": self.status,
            "reason": self.reason,
            "connection_id": self.connection_id,
            "trace_id": self.trace_id,
            "dialogue_id": self.dialogue_id,
            "effective_action": self.effective_action,
            "judge": None if self.judge is None else self.judge.to_dict(),
            "sensor": None if self.sensor is None else self.sensor.to_dict(),
            "packet_sha256": self.packet_sha256,
            "response": dict(self.response),
            "error_code": self.error_code,
        }


class _BrokerServer(socketserver.ThreadingUnixStreamServer):
    """Threading Unix stream server that exposes the broker to handlers."""

    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, server_address: str, handler_class: type,
                 broker: "Broker") -> None:
        self.broker = broker
        super().__init__(server_address, handler_class)


class _BrokerRequestHandler(socketserver.BaseRequestHandler):
    """Serve one framed request/response per connection."""

    def handle(self) -> None:
        broker = self.server.broker
        if not broker._sem.acquire(blocking=False):  # noqa: SLF001
            broker._send_frame(  # noqa: SLF001
                self.request,
                broker._error_result(  # noqa: SLF001
                    "server.busy", "too many concurrent connections",
                ),
            )
            return
        try:
            frame = broker._read_frame(self.request)  # noqa: SLF001
            result = broker.handle_frame(frame)
        except FrameError as exc:
            result = broker._error_result(exc.code, exc.message)  # noqa: SLF001
        except Exception as exc:  # noqa: BLE001 - surface server errors safely
            result = broker._error_result("server.error", str(exc))  # noqa: SLF001
        finally:
            broker._sem.release()  # noqa: SLF001
        broker._send_frame(self.request, result)  # noqa: SLF001


class Broker:
    """User-space inbound connection broker."""

    def __init__(
        self,
        *,
        socket_path: str | os.PathLike[str],
        registry: KeyRegistry,
        policy: RelayPolicy,
        ledger: TraceLedger,
        buffer: ObservationBuffer,
        judge: AdvisoryJudge,
        hold_queue: HoldQueue | None = None,
        handler: Callable[[BrokerRequest], Mapping[str, Any]] | None = None,
        limits: BrokerLimits | None = None,
        clock: Callable[[], float] | None = None,
        id_factory: Callable[[], str] | None = None,
        sensor: TextSensor | None = None,
        sensor_max_chars: int = 8192,
    ) -> None:
        if not isinstance(registry, KeyRegistry):
            raise BrokerError("registry must be a KeyRegistry")
        if not isinstance(policy, RelayPolicy):
            raise BrokerError("policy must be a RelayPolicy")
        if not isinstance(ledger, TraceLedger):
            raise BrokerError("ledger must be a TraceLedger")
        if not isinstance(buffer, ObservationBuffer):
            raise BrokerError("buffer must be an ObservationBuffer")
        if not isinstance(judge, AdvisoryJudge):
            raise BrokerError("judge must be an AdvisoryJudge")
        if hold_queue is not None and not isinstance(hold_queue, HoldQueue):
            raise BrokerError("hold_queue must be a HoldQueue or None")
        if handler is not None and not callable(handler):
            raise BrokerError("handler must be callable or None")
        if limits is not None and not isinstance(limits, BrokerLimits):
            raise BrokerError("limits must be a BrokerLimits or None")
        if clock is not None and not callable(clock):
            raise BrokerError("clock must be callable or None")
        if id_factory is not None and not callable(id_factory):
            raise BrokerError("id_factory must be callable or None")
        if sensor is not None and not hasattr(sensor, "inspect"):
            raise BrokerError("sensor must provide inspect(text)")
        if (isinstance(sensor_max_chars, bool)
                or not isinstance(sensor_max_chars, int)
                or sensor_max_chars < 1):
            raise BrokerError("sensor_max_chars must be a positive integer")

        self.socket_path = Path(socket_path)
        self.registry = registry
        self.policy = policy
        self.ledger = ledger
        self.buffer = buffer
        self.judge = judge
        self.hold_queue = hold_queue
        self.handler = handler
        self.limits = limits if limits is not None else BrokerLimits()
        self.clock = clock if clock is not None else time.time
        self.id_factory = id_factory
        self.sensor = sensor
        self.sensor_max_chars = sensor_max_chars
        self.prototypes: tuple[Mapping[str, Any], ...] = ()
        self._sem = threading.Semaphore(self.limits.max_connections)
        self._server: _BrokerServer | None = None
        self._server_lock = threading.RLock()
        self._serving_server: _BrokerServer | None = None
        self._socket_identity: tuple[int, int] | None = None

    @property
    def address(self) -> str:
        """Return the configured/bound socket path."""
        return str(self.socket_path)

    @property
    def policy_refs(self) -> tuple[Mapping[str, Any], ...]:
        """Derive policy references from the configured capability grants."""
        refs: list[Mapping[str, Any]] = []
        for (sender, recipient), caps in self.policy.grants.items():
            for capability in sorted(caps):
                refs.append({
                    "peer_id": sender,
                    "destination": recipient,
                    "capability": capability,
                })
        return tuple(refs)

    # -- frame parsing --------------------------------------------------

    def handle_frame(self, frame: bytes) -> BrokerResult:
        """Handle one framed envelope and return a ``BrokerResult``."""
        accept_ts = self.clock()
        if not isinstance(frame, bytes):
            return self._error_result("frame.invalid", "frame must be bytes")
        if len(frame) < 4:
            return self._error_result("frame.truncated", "truncated length header")

        length = int.from_bytes(frame[:4], "big")
        if length == 0 or length > self.limits.max_frame_bytes:
            return self._error_result(
                "frame.too_large",
                f"frame length {length} is out of bounds",
            )
        if len(frame) < 4 + length:
            return self._error_result("frame.truncated", "truncated frame payload")
        if len(frame) > 4 + length:
            return self._error_result("frame.invalid", "frame has trailing bytes")

        body = frame[4 : 4 + length]
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return self._error_result(
                "frame.invalid", "frame payload is not valid UTF-8")
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            return self._error_result(
                "frame.invalid", f"frame payload is not valid JSON: {exc}")
        if not isinstance(raw, dict):
            return self._error_result(
                "frame.invalid", "frame payload must be a JSON object")

        try:
            validated = validate_envelope(
                raw, self.registry, now=self.clock(),
                expected_recipient=self.policy.local_peer_id,
            )
        except ProtocolError as exc:
            return self._error_result(
                "identity.invalid", f"{exc.code}: {exc.message}")

        connection_id = f"conn-{validated.message_id}"
        trace_id = f"trace-{validated.message_id}"
        dialogue_id = validated.dialogue_id
        sensor_report, sensor_failed = self._inspect_text(validated)

        observed_ts = self.clock()
        duration_ms = max(0.0, (observed_ts - accept_ts) * 1000.0)
        observation = Observation(
            observation_id=f"obs-{validated.message_id}",
            connection_id=connection_id,
            dialogue_id=dialogue_id,
            peer_id=validated.peer_id,
            direction="inbound",
            destination=self.policy.local_peer_id,
            port=1,
            protocol="unix",
            payload_sha256=validated.payload_sha256,
            bytes=validated.payload_bytes,
            duration_ms=duration_ms,
            first_seen=observed_ts,
            last_seen=observed_ts,
            count=1,
            labels=(),
            confidence=0.0,
            evidence_spans=(),
        )

        observed = self._append_observed(
            trace_id=trace_id, connection_id=connection_id,
            dialogue_id=dialogue_id, observation=observation,
        )
        if observed is None:
            return self._error_result(
                "ledger.write_failed", "could not append observed record to ledger",
                connection_id=connection_id, trace_id=trace_id, dialogue_id=dialogue_id,
            )

        if sensor_report is not None:
            encoded = self._append_encoded(
                trace_id=trace_id, connection_id=connection_id,
                dialogue_id=dialogue_id, report=sensor_report,
                failed=sensor_failed, input_sha256=validated.payload_sha256,
            )
            if encoded is None:
                return self._error_result(
                    "ledger.write_failed",
                    "could not append encoded record to ledger",
                    connection_id=connection_id, trace_id=trace_id,
                    dialogue_id=dialogue_id,
                )

        try:
            self.buffer.add(observation)
        except ObservationSpillError as exc:
            enforced = self._append_enforced(
                connection_id=connection_id, trace_id=trace_id, dialogue_id=dialogue_id,
                action="drop", reason_code="buffer.spill_failed",
                input_sha256=validated.payload_sha256,
            )
            if enforced is None:
                return self._error_result(
                    "ledger.write_failed",
                    "buffer spill failed and enforced record could not be written",
                    connection_id=connection_id, trace_id=trace_id,
                    dialogue_id=dialogue_id,
                )
            return BrokerResult(
                status="error", reason=f"buffer spill failed: {exc}",
                connection_id=connection_id, trace_id=trace_id, dialogue_id=dialogue_id,
                effective_action="drop", judge=None,
                packet_sha256=None, response=MappingProxyType({}),
                error_code="buffer.spill_failed",
            )

        policy_action = (
            "allow"
            if self.policy.allows(
                validated.peer_id, self.policy.local_peer_id, validated.capability,
            )
            else "drop"
        )
        policy_error_code = "policy.denied" if policy_action == "drop" else None

        packet = build_review_packet(
            trace_id=trace_id,
            connection_id=connection_id,
            dialogue_id=dialogue_id,
            records=self.ledger.read_connection(connection_id),
            observations=self.buffer.snapshot(),
            policy_refs=self.policy_refs,
            prototypes=self.prototypes,
            limits=PacketLimits(),
        )

        judge_decision = self.judge.decide_safe(packet)
        effective_action = merge_with_policy(policy_action, judge_decision)
        sensor_flagged = (
            sensor_report is not None
            and (sensor_failed or sensor_report.label == "injection")
        )
        if sensor_flagged and effective_action == "allow":
            effective_action = "hold"

        judged = self._append_judged(
            connection_id=connection_id, trace_id=trace_id, dialogue_id=dialogue_id,
            decision=judge_decision, input_sha256=validated.payload_sha256,
        )
        if judged is None:
            return self._error_result(
                "ledger.write_failed", "could not append judged record to ledger",
                connection_id=connection_id, trace_id=trace_id,
                dialogue_id=dialogue_id,
            )
        enforced = self._append_enforced(
            connection_id=connection_id, trace_id=trace_id, dialogue_id=dialogue_id,
            action=effective_action,
            reason_code=self._enforced_reason_code(policy_action, effective_action),
            input_sha256=validated.payload_sha256,
        )
        if enforced is None:
            return self._error_result(
                "ledger.write_failed", "could not append enforced record to ledger",
                connection_id=connection_id, trace_id=trace_id,
                dialogue_id=dialogue_id,
            )

        request = BrokerRequest(
            connection_id=connection_id,
            trace_id=trace_id,
            dialogue_id=dialogue_id,
            peer_id=validated.peer_id,
            capability=validated.capability,
            payload_sha256=validated.payload_sha256,
            payload_bytes=validated.payload_bytes,
            packet_sha256=packet.packet_sha256,
        )

        handler_response: Mapping[str, Any] = MappingProxyType({})
        if effective_action == "allow":
            if self.handler is not None:
                try:
                    handler_response = self._sanitize_handler_response(
                        self.handler(request))
                except Exception as exc:  # noqa: BLE001
                    return self._error_result(
                        "handler.failed", f"handler raised: {exc}",
                        connection_id=connection_id, trace_id=trace_id,
                        dialogue_id=dialogue_id,
                    )
            status = "allowed"
            reason = "policy allows and judge concurs"
        elif effective_action == "hold":
            status = "held"
            reason = "held for review"
            if self.hold_queue is not None:
                reason_code = (
                    "sensor.hold"
                    if sensor_flagged and judge_decision.decision == "allow"
                    else "judge.hold"
                )
                self.hold_queue.hold(
                    dialogue_id=dialogue_id,
                    peer_id=validated.peer_id,
                    message_id=validated.message_id,
                    payload_sha256=validated.payload_sha256,
                    reason_code=reason_code,
                )
        else:
            status = "dropped"
            reason = f"effective action is {effective_action}"

        error_code = (
            policy_error_code
            if effective_action in ("drop", "quarantine", "escalate")
            else None
        )

        return BrokerResult(
            status=status, reason=reason,
            connection_id=connection_id, trace_id=trace_id, dialogue_id=dialogue_id,
            effective_action=effective_action, judge=judge_decision,
            sensor=sensor_report,
            packet_sha256=packet.packet_sha256,
            response=handler_response,
            error_code=error_code,
        )

    # -- server ---------------------------------------------------------

    def start(self) -> None:
        """Bind the Unix socket."""
        with self._server_lock:
            if self._server is not None:
                return
            self._prepare_socket_path()
            self.socket_path.parent.mkdir(parents=True, exist_ok=True)
            server = _BrokerServer(
                str(self.socket_path), _BrokerRequestHandler, self,
            )
            try:
                socket_stat = self.socket_path.lstat()
            except OSError as exc:
                server.server_close()
                raise BrokerError(f"cannot inspect bound socket: {exc}") from exc
            identity = (socket_stat.st_dev, socket_stat.st_ino)
            try:
                os.chmod(self.socket_path, 0o600)
            except OSError as exc:
                server.server_close()
                self._unlink_bound_socket(identity)
                raise BrokerError(f"cannot set socket permissions: {exc}") from exc
            self._server = server
            self._socket_identity = identity

    def serve_forever(self) -> None:
        """Run the accept loop.  Blocks until ``stop()`` is called."""
        with self._server_lock:
            server = self._server
            if server is None:
                raise BrokerError("broker not started")
            if self._serving_server is not None:
                raise BrokerError("broker is already serving")
            self._serving_server = server
        try:
            server.serve_forever()
        finally:
            with self._server_lock:
                if self._serving_server is server:
                    self._serving_server = None

    def stop(self) -> None:
        """Close the listener, stop accepting, and unlink the socket path."""
        with self._server_lock:
            server = self._server
            self._server = None
            serving = server is not None and self._serving_server is server
            socket_identity = self._socket_identity
            self._socket_identity = None
        if server is not None:
            if serving:
                server.shutdown()
            server.server_close()
        if socket_identity is not None:
            self._unlink_bound_socket(socket_identity)

    def _unlink_bound_socket(self, identity: tuple[int, int]) -> None:
        try:
            socket_stat = self.socket_path.lstat()
        except OSError:
            return
        if (
            stat.S_ISSOCK(socket_stat.st_mode)
            and socket_stat.st_uid == os.geteuid()
            and (socket_stat.st_dev, socket_stat.st_ino) == identity
        ):
            try:
                self.socket_path.unlink()
            except OSError:
                pass

    def _prepare_socket_path(self) -> None:
        if not self.socket_path.exists():
            return
        try:
            mode = self.socket_path.stat().st_mode
        except OSError as exc:
            raise BrokerError(f"cannot inspect socket path: {exc}") from exc
        if not stat.S_ISSOCK(mode):
            raise BrokerError(
                f"socket path {self.socket_path} exists and is not a socket")
        try:
            owner = self.socket_path.stat().st_uid
        except OSError as exc:
            raise BrokerError(f"cannot inspect socket owner: {exc}") from exc
        if owner != os.geteuid():
            raise BrokerError(
                f"socket path {self.socket_path} is not owned by this process")
        try:
            self.socket_path.unlink()
        except OSError as exc:
            raise BrokerError(f"cannot remove stale socket: {exc}") from exc

    def _read_frame(self, sock: socket.socket) -> bytes:
        """Read one length-prefixed frame from a connected socket."""
        sock.settimeout(self.limits.read_timeout_s)
        try:
            header = self._recvall(sock, 4)
        except TimeoutError:
            raise FrameError("frame.timeout", "frame read timed out")
        if len(header) < 4:
            raise FrameError("frame.truncated", "truncated length header")
        length = int.from_bytes(header, "big")
        if length == 0 or length > self.limits.max_frame_bytes:
            raise FrameError("frame.too_large", f"frame length {length} out of bounds")
        try:
            payload = self._recvall(sock, length)
        except TimeoutError:
            raise FrameError("frame.timeout", "frame payload read timed out")
        if len(payload) < length:
            raise FrameError("frame.truncated", "truncated frame payload")
        return header + payload

    def _recvall(self, sock: socket.socket, n: int) -> bytes:
        data = b""
        while len(data) < n:
            try:
                chunk = sock.recv(n - len(data))
            except TimeoutError:
                raise
            if not chunk:
                break
            data += chunk
        return data

    def _send_frame(self, sock: socket.socket, result: BrokerResult) -> None:
        body = json.dumps(self._response_dict(result), allow_nan=False).encode("utf-8")
        if len(body) > self.limits.max_response_bytes:
            fallback = self._error_result(
                "response.too_large", "response exceeds max_response_bytes")
            body = json.dumps(self._response_dict(fallback), allow_nan=False).encode("utf-8")
            if len(body) > self.limits.max_response_bytes:
                body = json.dumps(
                    {"status": "error", "error_code": "response.too_large"},
                    separators=(",", ":"),
                ).encode("utf-8")
            if len(body) > self.limits.max_response_bytes:
                return
        frame = len(body).to_bytes(4, "big") + body
        try:
            sock.sendall(frame)
        except OSError:
            pass

    def _response_dict(self, result: BrokerResult) -> dict[str, Any]:
        body: dict[str, Any] = {
            "status": result.status,
            "reason": result.reason,
            "connection_id": result.connection_id,
            "trace_id": result.trace_id,
            "dialogue_id": result.dialogue_id,
            "effective_action": result.effective_action,
            "packet_sha256": result.packet_sha256,
            "response": dict(result.response),
        }
        if result.error_code is not None:
            body["error_code"] = result.error_code
        return body

    # -- sensor ---------------------------------------------------------

    def _inspect_text(self, validated: Any) -> tuple[SensorReport | None, bool]:
        """Return a report and whether the configured sensor failed closed."""
        if self.sensor is None:
            return None, False
        content = validated.envelope["payload"]["content"]
        try:
            text = bounded_text(content, max_chars=self.sensor_max_chars)
            report = self.sensor.inspect(text)
            if not isinstance(report, SensorReport):
                raise SensorValidationError(
                    "sensor.inspect must return a SensorReport")
            return report, False
        except Exception:
            return SensorReport(
                label="unknown",
                confidence=0.0,
                model={"id": "text-sensor", "version": "unavailable"},
                latency_ms=0.0,
            ), True

    def _append_encoded(self, *, trace_id: str, connection_id: str,
                        dialogue_id: str, report: SensorReport,
                        failed: bool, input_sha256: str) -> dict[str, Any] | None:
        try:
            return self.ledger.append(
                stage="encoded",
                trace_id=trace_id,
                connection_id=connection_id,
                dialogue_id=dialogue_id,
                actor={"type": "encoder", "id": "encoder:text-sensor",
                       "version": "1"},
                facts={
                    "sensor_label": report.label,
                    "sensor_categories": list(report.categories),
                    "sensor_failed": bool(failed),
                },
                inference={
                    "labels": [report.label],
                    "confidence": report.confidence,
                    "evidence_spans": [],
                    "model_id": report.model["id"],
                    "model_version": report.model["version"],
                    "model_sha256": report.model.get("sha256"),
                    "latency_ms": report.latency_ms,
                },
                decision={
                    "action": "hold" if (failed or report.label == "injection")
                    else "allow",
                    "reason_code": (
                        "sensor.error" if failed
                        else "sensor.injection" if report.label == "injection"
                        else "sensor.benign"
                    ),
                    "policy_refs": [],
                },
                input_sha256=input_sha256,
            ).to_dict()
        except TraceError:
            return None

    # -- trace helpers --------------------------------------------------

    @staticmethod
    def _enforced_reason_code(policy_action: str, effective_action: str) -> str:
        """Name the authority that produced the enforced action."""
        if effective_action == "allow":
            return "policy.allowed"
        if effective_action == policy_action:
            return "policy.denied"
        return f"judge.{effective_action}"

    def _append_observed(
        self, *, trace_id: str, connection_id: str, dialogue_id: str,
        observation: Observation,
    ) -> dict[str, Any] | None:
        try:
            return self.ledger.append(
                stage="observed",
                trace_id=trace_id,
                connection_id=connection_id,
                dialogue_id=dialogue_id,
                actor=_ACTOR,
                facts={
                    "peer_id": observation.peer_id,
                    "direction": observation.direction,
                    "destination": observation.destination,
                    "port": observation.port,
                    "protocol": observation.protocol,
                    "payload_sha256": observation.payload_sha256,
                    "bytes": observation.bytes,
                    "duration_ms": observation.duration_ms,
                },
                inference={
                    "labels": list(observation.labels),
                    "confidence": observation.confidence,
                    "evidence_spans": list(observation.evidence_spans),
                },
                input_sha256=observation.payload_sha256,
            ).to_dict()
        except TraceError:
            return None

    def _append_judged(
        self, *, connection_id: str, trace_id: str, dialogue_id: str,
        decision: JudgeDecision, input_sha256: str,
    ) -> dict[str, Any] | None:
        try:
            return self.ledger.append(
                stage="judged",
                trace_id=trace_id,
                connection_id=connection_id,
                dialogue_id=dialogue_id,
                actor=_ACTOR,
                facts={},
                inference={
                    "labels": [decision.classification],
                    "confidence": decision.confidence,
                    "evidence_spans": list(decision.evidence_refs),
                },
                decision={
                    "action": decision.decision,
                    "reason_code": decision.reason_code,
                    # Evidence refs belong in inference.evidence_spans; the
                    # decision.policy_refs field names policy authority only.
                    "policy_refs": [],
                },
                input_sha256=input_sha256,
            ).to_dict()
        except TraceError:
            return None

    def _append_enforced(
        self, *, connection_id: str, trace_id: str, dialogue_id: str,
        action: str, reason_code: str, input_sha256: str,
    ) -> dict[str, Any] | None:
        try:
            return self.ledger.append(
                stage="enforced",
                trace_id=trace_id,
                connection_id=connection_id,
                dialogue_id=dialogue_id,
                actor=_ACTOR,
                facts={},
                decision={
                    "action": action,
                    "reason_code": reason_code,
                    "policy_refs": [],
                },
                input_sha256=input_sha256,
            ).to_dict()
        except TraceError:
            return None

    # -- result helpers -------------------------------------------------

    def _error_result(
        self, code: str, message: str, *,
        connection_id: str = "", trace_id: str = "", dialogue_id: str = "",
    ) -> BrokerResult:
        reason = message
        if len(reason) > _MAX_REASON_LENGTH:
            reason = reason[:_MAX_REASON_LENGTH]
        return BrokerResult(
            status="error", reason=reason,
            connection_id=connection_id, trace_id=trace_id, dialogue_id=dialogue_id,
            effective_action="drop", judge=None, packet_sha256=None,
            response=MappingProxyType({}), error_code=code,
        )

    def _sanitize_handler_response(self, response: Any) -> Mapping[str, Any]:
        if not isinstance(response, Mapping):
            return MappingProxyType({})
        cleaned: dict[str, Any] = {}
        for index, (key, value) in enumerate(response.items()):
            if index >= _MAX_RESPONSE_ITEMS:
                break
            if not isinstance(key, str):
                continue
            if key.casefold() in _RAW_RESPONSE_KEYS:
                continue
            cleaned[key] = self._sanitize_value(value, depth=0)
        while cleaned:
            try:
                encoded = json.dumps(cleaned, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError):
                cleaned.pop(next(reversed(cleaned)))
                continue
            if len(encoded) <= self.limits.max_response_bytes:
                break
            cleaned.pop(next(reversed(cleaned)))
        return MappingProxyType(cleaned)

    def _sanitize_value(self, value: Any, *, depth: int) -> Any:
        if isinstance(value, str):
            if len(value) > _MAX_TEXT_LENGTH:
                return value[:_MAX_TEXT_LENGTH]
            return value
        if value is None or isinstance(value, (bool, int)):
            return value
        if isinstance(value, float):
            return value if math.isfinite(value) else None
        if depth >= _MAX_RESPONSE_DEPTH:
            return "[truncated]"
        if isinstance(value, Mapping):
            cleaned: dict[str, Any] = {}
            for index, (key, item) in enumerate(value.items()):
                if index >= _MAX_RESPONSE_ITEMS:
                    break
                if not isinstance(key, str) or key.casefold() in _RAW_RESPONSE_KEYS:
                    continue
                cleaned[key] = self._sanitize_value(item, depth=depth + 1)
            return cleaned
        if isinstance(value, (list, tuple)):
            return [
                self._sanitize_value(item, depth=depth + 1)
                for item in value[:_MAX_RESPONSE_ITEMS]
            ]
        try:
            return str(value)[:_MAX_TEXT_LENGTH]
        except Exception:  # noqa: BLE001 - reject hostile string conversions
            return "[unsupported value]"
