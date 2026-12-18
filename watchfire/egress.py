"""User-space outbound egress authorization broker.

An agent asks this broker for permission to make one outbound connection.  The
request is a signed envelope from the agent to the local peer.  The broker
validates identity before content, checks an exact-destination allowlist,
records the request in the trace ledger before the hot buffer, builds a Focal
review packet, asks the advisory judge, merges only restrictively, and returns
a bounded decision.

This is a lab broker, not a firewall and not an egress proxy:

* Unix domain sockets only.  There is no TCP listener and no privileged helper.
* The broker never opens the requested connection, resolves a name, proxies
  bytes, or gives the live socket to the handler.  Actual egress is out of
  scope.
* The handler receives ``EgressRequest`` metadata only: payload hashes and
  sizes, never raw content.
* Default deny.  Only an exact ``EgressRule`` tuple may reach the handler.
"""

from __future__ import annotations

import json
import math
import os
import re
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
from .hold import HoldError, HoldQueue
from .identity import KeyRegistry
from .judge import AdvisoryJudge, JudgeDecision, merge_with_policy
from .observation import Observation, ObservationBuffer, ObservationSpillError
from .packet import PacketError, PacketLimits, build_review_packet
from .protocol import (
    HEX64_RE,
    ProtocolError,
    valid_capability_name,
    valid_correlation_id,
    valid_message_id,
    valid_peer_id,
)
from .trace import TraceError, TraceLedger

DEFAULT_MAX_FRAME_BYTES = 64 * 1024
DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024
DEFAULT_MAX_CONNECTIONS = 8
DEFAULT_READ_TIMEOUT_S = 2.0
DEFAULT_MAX_PAYLOAD_BYTES = 16 * 1024 * 1024

DEFAULT_REPLAY_TTL_S = 300.0
DEFAULT_MAX_REPLAY_ENTRIES = 1024
REQUEST_SCHEMA = "watchfire.egress-request/v1"

_EGRESS_VERSION = "1"
_ACTOR = {"type": "watcher", "id": "watcher:egress", "version": _EGRESS_VERSION}
_RAW_RESPONSE_KEYS = frozenset({"content", "payload", "body", "raw", "text"})
_MAX_REASON_LENGTH = 512
_MAX_TEXT_LENGTH = 4096
_MAX_RESPONSE_ITEMS = 128
_MAX_RESPONSE_DEPTH = 8
_MAX_POLICY_REFS = 256

_ERROR_CODES = frozenset({
    "identity.invalid",
    "request.invalid",
    "request.replay",
    "ledger.write_failed",
    "buffer.spill_failed",
    "frame.invalid",
    "frame.truncated",
    "frame.too_large",
    "frame.timeout",
    "packet.invalid",
    "response.too_large",
    "handler.failed",
    "hold.failed",
    "server.busy",
    "server.error",
    "policy.denied",
})

_STATUSES = ("allowed", "held", "dropped", "error")
_ACTIONS = ("allow", "hold", "drop", "quarantine", "escalate")
_PROTOCOLS = ("tcp", "udp")

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAX_HOSTNAME_LENGTH = 253

_REQUEST_KEYS = frozenset({
    "schema",
    "request_id",
    "agent_id",
    "destination",
    "port",
    "protocol",
    "capability",
    "payload_sha256",
    "payload_bytes",
})


class EgressError(ValueError):
    """An egress broker configuration, policy, or request error."""


class FrameError(ValueError):
    """A frame-level error with a closed code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _validate_destination(value: object) -> str:
    """Return an exact lowercase hostname or raise ``EgressError``."""
    if not isinstance(value, str) or not value:
        raise EgressError("destination must be a non-empty lowercase hostname")
    if len(value) > _MAX_HOSTNAME_LENGTH:
        raise EgressError("destination is too long")
    if value.endswith("."):
        raise EgressError("destination must not have a trailing dot")
    for label in value.split("."):
        if not _HOST_LABEL_RE.fullmatch(label):
            raise EgressError(
                "destination must be an exact lowercase hostname without "
                "scheme, path, userinfo, port, wildcard, whitespace, or '..'"
            )
    return value


def _require_hash(value: object, name: str) -> str:
    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise EgressError(f"{name} must be a lowercase 64-character SHA-256")
    return value


def _require_port(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise EgressError("port must be an integer between 1 and 65535")
    return value


def _require_protocol(value: object) -> str:
    if value not in _PROTOCOLS:
        raise EgressError("protocol must be 'tcp' or 'udp'")
    return str(value)


@dataclass(frozen=True)
class EgressLimits:
    """Resource limits for the outbound egress broker."""

    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_connections: int = DEFAULT_MAX_CONNECTIONS
    read_timeout_s: float = DEFAULT_READ_TIMEOUT_S
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES

    def __post_init__(self) -> None:
        for name in (
            "max_frame_bytes",
            "max_response_bytes",
            "max_connections",
            "max_payload_bytes",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise EgressError(f"{name} must be a positive integer")
        if (
            isinstance(self.read_timeout_s, bool)
            or not isinstance(self.read_timeout_s, (int, float))
            or not math.isfinite(self.read_timeout_s)
            or self.read_timeout_s <= 0
        ):
            raise EgressError("read_timeout_s must be a finite positive number")


@dataclass(frozen=True)
class EgressRule:
    """One exact outbound allowlist entry."""

    agent_id: str
    destination: str
    port: int
    protocol: str
    capability: str

    def __post_init__(self) -> None:
        if not valid_peer_id(self.agent_id):
            raise EgressError("agent_id must be a peer-shaped local agent id")
        object.__setattr__(self, "destination", _validate_destination(self.destination))
        object.__setattr__(self, "port", _require_port(self.port))
        object.__setattr__(self, "protocol", _require_protocol(self.protocol))
        if not valid_capability_name(self.capability):
            raise EgressError("capability must be a non-empty capability name")
        object.__setattr__(self, "capability", str(self.capability))


@dataclass(frozen=True)
class EgressPolicy:
    """An immutable exact-match outbound policy."""

    local_peer_id: str = "peer:beta"
    rules: tuple[EgressRule, ...] = ()

    def __post_init__(self) -> None:
        if not valid_peer_id(self.local_peer_id):
            raise EgressError("local_peer_id must be a peer-shaped peer id")
        if isinstance(self.rules, (str, bytes)) or not isinstance(
            self.rules, (tuple, list)
        ):
            raise EgressError("rules must be a tuple of EgressRule values")
        rules = tuple(self.rules)
        for rule in rules:
            if not isinstance(rule, EgressRule):
                raise EgressError("rules must contain only EgressRule values")
        object.__setattr__(self, "rules", rules)

    def allows(
        self,
        *,
        agent_id: object,
        destination: object,
        port: object,
        protocol: object,
        capability: object,
    ) -> bool:
        """Return True only for an exact rule match."""
        if not isinstance(port, int) or isinstance(port, bool):
            return False
        if not isinstance(agent_id, str) or not isinstance(destination, str):
            return False
        if not isinstance(protocol, str) or not isinstance(capability, str):
            return False
        for rule in self.rules:
            if (
                rule.agent_id == agent_id
                and rule.destination == destination
                and rule.port == port
                and rule.protocol == protocol
                and rule.capability == capability
            ):
                return True
        return False

    def refs(self) -> tuple[Mapping[str, Any], ...]:
        """Return bounded, detached rule metadata for the review packet."""
        refs: list[Mapping[str, Any]] = []
        for rule in self.rules[:_MAX_POLICY_REFS]:
            refs.append({
                "agent_id": rule.agent_id,
                "peer_id": rule.agent_id,
                "destination": rule.destination,
                "port": rule.port,
                "protocol": rule.protocol,
                "capability": rule.capability,
            })
        return tuple(refs)


@dataclass(frozen=True)
class EgressRequest:
    """Safe outbound request metadata passed to a handler.

    There is deliberately no socket, raw payload, URL opener, DNS resolver, or
    actuator on this object.
    """

    request_id: str
    agent_id: str
    dialogue_id: str
    destination: str
    port: int
    protocol: str
    capability: str
    payload_sha256: str
    payload_bytes: int
    request_sha256: str

    def __post_init__(self) -> None:
        if not valid_message_id(self.request_id):
            raise EgressError("request_id must be a valid message id")
        if not valid_peer_id(self.agent_id):
            raise EgressError("agent_id must be a peer-shaped local agent id")
        if not valid_correlation_id(self.dialogue_id):
            raise EgressError("dialogue_id must be a valid correlation id")
        object.__setattr__(self, "destination", _validate_destination(self.destination))
        object.__setattr__(self, "port", _require_port(self.port))
        object.__setattr__(self, "protocol", _require_protocol(self.protocol))
        if not valid_capability_name(self.capability):
            raise EgressError("capability must be a non-empty capability name")
        object.__setattr__(self, "capability", str(self.capability))
        object.__setattr__(
            self, "payload_sha256", _require_hash(self.payload_sha256, "payload_sha256")
        )
        if (
            isinstance(self.payload_bytes, bool)
            or not isinstance(self.payload_bytes, int)
            or self.payload_bytes < 0
        ):
            raise EgressError("payload_bytes must be a non-negative integer")
        object.__setattr__(
            self, "request_sha256", _require_hash(self.request_sha256, "request_sha256")
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a plain, detached JSON-compatible dictionary."""
        return {
            "request_id": self.request_id,
            "agent_id": self.agent_id,
            "dialogue_id": self.dialogue_id,
            "destination": self.destination,
            "port": self.port,
            "protocol": self.protocol,
            "capability": self.capability,
            "payload_sha256": self.payload_sha256,
            "payload_bytes": self.payload_bytes,
            "request_sha256": self.request_sha256,
        }


def _check_json(value: Any, path: str = "response", depth: int = 0) -> None:
    """Reject values that cannot be represented as bounded JSON."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if "\x00" in value:
            raise EgressError(f"{path} must not contain NUL")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EgressError(f"{path} must be valid UTF-8") from exc
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EgressError(f"{path} must not contain non-finite numbers")
        return
    if depth >= _MAX_RESPONSE_DEPTH:
        raise EgressError(f"{path} is too deeply nested")
    if isinstance(value, Mapping):
        if len(value) > _MAX_RESPONSE_ITEMS:
            raise EgressError(f"{path} has too many items")
        for key, item in value.items():
            if not isinstance(key, str):
                raise EgressError(f"{path} keys must be strings")
            if "\x00" in key:
                raise EgressError(f"{path} keys must not contain NUL")
            _check_json(item, f"{path}.{key}", depth + 1)
        return
    if isinstance(value, (list, tuple)):
        if len(value) > _MAX_RESPONSE_ITEMS:
            raise EgressError(f"{path} has too many items")
        for index, item in enumerate(value):
            _check_json(item, f"{path}[{index}]", depth + 1)
        return
    raise EgressError(f"{path} contains a non-JSON value")


@dataclass(frozen=True)
class EgressResult:
    """Outcome of handling one framed outbound request."""

    status: str
    reason: str
    request_id: str
    trace_id: str
    dialogue_id: str
    effective_action: str
    judge: JudgeDecision | None
    packet_sha256: str | None
    response: Mapping[str, Any]
    error_code: str | None

    def __post_init__(self) -> None:
        if self.status not in _STATUSES:
            raise EgressError(f"invalid status {self.status!r}")
        if self.effective_action not in _ACTIONS:
            raise EgressError(f"invalid effective_action {self.effective_action!r}")
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise EgressError("reason must be a non-empty string")
        if len(self.reason) > _MAX_REASON_LENGTH:
            object.__setattr__(self, "reason", self.reason[:_MAX_REASON_LENGTH])
        for name in ("request_id", "trace_id", "dialogue_id"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise EgressError(f"{name} must be a string")
            if "\x00" in value:
                raise EgressError(f"{name} must not contain NUL")
        if self.judge is not None and not isinstance(self.judge, JudgeDecision):
            raise EgressError("judge must be a JudgeDecision or None")
        if self.packet_sha256 is not None:
            _require_hash(self.packet_sha256, "packet_sha256")
        if not isinstance(self.response, Mapping):
            raise EgressError("response must be a mapping")
        _check_json(self.response, "response")
        object.__setattr__(
            self, "response", MappingProxyType(dict(self.response))
        )
        if self.error_code is not None:
            if (
                not isinstance(self.error_code, str)
                or self.error_code not in _ERROR_CODES
            ):
                raise EgressError(f"unknown error_code {self.error_code!r}")

    def to_dict(self) -> dict[str, Any]:
        """Return a plain dict with the judge encoded via ``to_dict()``."""
        return {
            "status": self.status,
            "reason": self.reason,
            "request_id": self.request_id,
            "trace_id": self.trace_id,
            "dialogue_id": self.dialogue_id,
            "effective_action": self.effective_action,
            "judge": None if self.judge is None else self.judge.to_dict(),
            "packet_sha256": self.packet_sha256,
            "response": dict(self.response),
            "error_code": self.error_code,
        }


class _ReplayCache:
    """A bounded TTL cache for observed request ids.

    The request id is the signed message id and is also the ledger connection
    id, so the key is global across agents.  This prevents two agents from
    colliding on the same connection/trace id.  A key is *reserved* while the
    observed ledger append is in flight and only becomes replay-visible after
    that append succeeds.  The reservation is released on failure, so a
    transient ledger error does not permanently consume the request id.
    """

    def __init__(
        self,
        *,
        ttl_s: float = DEFAULT_REPLAY_TTL_S,
        max_entries: int = DEFAULT_MAX_REPLAY_ENTRIES,
        clock: Callable[[], float],
    ) -> None:
        if (
            isinstance(ttl_s, bool)
            or not isinstance(ttl_s, (int, float))
            or not math.isfinite(ttl_s)
            or ttl_s <= 0
        ):
            raise EgressError("replay ttl must be a finite positive number")
        if (
            isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or max_entries < 1
        ):
            raise EgressError("replay max_entries must be a positive integer")
        self.ttl_s = float(ttl_s)
        self.max_entries = max_entries
        self._clock = clock
        self._entries: dict[str, float] = {}
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        expired = [key for key, deadline in self._entries.items() if deadline <= now]
        for key in expired:
            self._entries.pop(key, None)
        stale = [
            key for key, reserved_at in self._pending.items()
            if reserved_at + self.ttl_s <= now
        ]
        for key in stale:
            self._pending.pop(key, None)

    def reserve(self, key: str, now: float) -> bool:
        with self._lock:
            self._prune(now)
            if key in self._entries or key in self._pending:
                return False
            while len(self._entries) + len(self._pending) >= self.max_entries:
                if self._entries:
                    self._entries.pop(next(iter(self._entries)))
                elif self._pending:
                    self._pending.pop(next(iter(self._pending)))
                else:
                    break
            self._pending[key] = now
            return True

    def commit(self, key: str, now: float) -> None:
        with self._lock:
            self._pending.pop(key, None)
            self._entries[key] = now + self.ttl_s

    def release(self, key: str) -> None:
        with self._lock:
            self._pending.pop(key, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries) + len(self._pending)


class _EgressServer(socketserver.ThreadingUnixStreamServer):
    """Threading Unix stream server that exposes the egress broker."""

    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, server_address: str, handler_class: type,
                 broker: "EgressBroker") -> None:
        self.broker = broker
        super().__init__(server_address, handler_class)


class _EgressRequestHandler(socketserver.BaseRequestHandler):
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


class EgressBroker:
    """User-space outbound egress authorization broker."""

    def __init__(
        self,
        *,
        socket_path: str | os.PathLike[str],
        registry: KeyRegistry,
        policy: EgressPolicy,
        ledger: TraceLedger,
        buffer: ObservationBuffer,
        judge: AdvisoryJudge,
        hold_queue: HoldQueue | None = None,
        handler: Callable[[EgressRequest], Mapping[str, Any]] | None = None,
        limits: EgressLimits | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(registry, KeyRegistry):
            raise EgressError("registry must be a KeyRegistry")
        if not isinstance(policy, EgressPolicy):
            raise EgressError("policy must be an EgressPolicy")
        if not isinstance(ledger, TraceLedger):
            raise EgressError("ledger must be a TraceLedger")
        if not isinstance(buffer, ObservationBuffer):
            raise EgressError("buffer must be an ObservationBuffer")
        if not isinstance(judge, AdvisoryJudge):
            raise EgressError("judge must be an AdvisoryJudge")
        if hold_queue is not None and not isinstance(hold_queue, HoldQueue):
            raise EgressError("hold_queue must be a HoldQueue or None")
        if handler is not None and not callable(handler):
            raise EgressError("handler must be callable or None")
        if limits is not None and not isinstance(limits, EgressLimits):
            raise EgressError("limits must be an EgressLimits or None")
        if clock is not None and not callable(clock):
            raise EgressError("clock must be callable or None")

        self.socket_path = Path(socket_path)
        self.registry = registry
        self.policy = policy
        self.ledger = ledger
        self.buffer = buffer
        self.judge = judge
        self.hold_queue = hold_queue
        self.handler = handler
        self.limits = limits if limits is not None else EgressLimits()
        self.clock = clock if clock is not None else time.time
        self.prototypes: tuple[Mapping[str, Any], ...] = ()
        self._replay = _ReplayCache(clock=self.clock)
        self._sem = threading.Semaphore(self.limits.max_connections)
        self._server: _EgressServer | None = None
        self._server_lock = threading.RLock()
        self._serving_server: _EgressServer | None = None
        self._socket_identity: tuple[int, int] | None = None

    @property
    def address(self) -> str:
        """Return the configured/bound socket path."""
        return str(self.socket_path)

    # -- frame parsing --------------------------------------------------

    def handle_frame(self, frame: bytes) -> EgressResult:
        """Handle one framed signed egress request.

        This is the only public enforcement entry point.  It never opens the
        requested connection or resolves a name.
        """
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
        except (json.JSONDecodeError, RecursionError) as exc:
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

        request_id = validated.message_id
        trace_id = f"trace-{request_id}"
        dialogue_id = validated.dialogue_id

        try:
            request = self._parse_request(validated)
        except EgressError as exc:
            return self._error_result(
                "request.invalid", str(exc),
                request_id=request_id, trace_id=trace_id, dialogue_id=dialogue_id,
            )

        replay_key = request.request_id
        reserved = False
        try:
            if not self._replay.reserve(replay_key, self.clock()):
                return self._error_result(
                    "request.replay", "request id has already been observed",
                    request_id=request_id, trace_id=trace_id,
                    dialogue_id=dialogue_id,
                )
            reserved = True

            observed_ts = self.clock()
            observation = Observation(
                observation_id=f"obs-{request.request_id}",
                connection_id=f"conn-{request.request_id}",
                dialogue_id=dialogue_id,
                peer_id=request.agent_id,
                direction="outbound",
                destination=request.destination,
                port=request.port,
                protocol=request.protocol,
                payload_sha256=request.payload_sha256,
                bytes=request.payload_bytes,
                duration_ms=0.0,
                first_seen=observed_ts,
                last_seen=observed_ts,
                count=1,
                labels=(),
                confidence=0.0,
                evidence_spans=(),
            )

            if not self._append_observed(
                request=request, observation=observation,
                trace_id=trace_id, dialogue_id=dialogue_id,
            ):
                self._replay.release(replay_key)
                reserved = False
                return self._error_result(
                    "ledger.write_failed",
                    "could not append observed record to ledger",
                    request_id=request_id, trace_id=trace_id,
                    dialogue_id=dialogue_id,
                )
            self._replay.commit(replay_key, self.clock())
            reserved = False

            try:
                self.buffer.add(observation)
            except ObservationSpillError as exc:
                enforced = self._append_enforced(
                    request=request, trace_id=trace_id, dialogue_id=dialogue_id,
                    action="drop", reason_code="buffer.spill_failed",
                )
                if enforced is None:
                    return self._error_result(
                        "ledger.write_failed",
                        "buffer spill failed and enforced record could not be written",
                        request_id=request_id, trace_id=trace_id,
                        dialogue_id=dialogue_id,
                    )
                return EgressResult(
                    status="error", reason=f"buffer spill failed: {exc}",
                    request_id=request_id, trace_id=trace_id,
                    dialogue_id=dialogue_id, effective_action="drop",
                    judge=None, packet_sha256=None,
                    response=MappingProxyType({}),
                    error_code="buffer.spill_failed",
                )

            policy_action = "allow" if self.policy.allows(
                agent_id=request.agent_id,
                destination=request.destination,
                port=request.port,
                protocol=request.protocol,
                capability=request.capability,
            ) else "drop"
            policy_error_code = (
                "policy.denied" if policy_action == "drop" else None
            )

            connection_id = f"conn-{request.request_id}"
            try:
                records = self.ledger.read_connection(connection_id)
            except TraceError:
                return self._error_result(
                    "ledger.write_failed", "could not read the trace ledger",
                    request_id=request_id, trace_id=trace_id,
                    dialogue_id=dialogue_id,
                )
            try:
                packet = build_review_packet(
                    trace_id=trace_id,
                    connection_id=connection_id,
                    dialogue_id=dialogue_id,
                    records=records,
                    observations=self.buffer.snapshot(),
                    policy_refs=self.policy.refs(),
                    prototypes=self.prototypes,
                    limits=PacketLimits(),
                )
            except (PacketError, ValueError) as exc:
                return self._error_result(
                    "packet.invalid", f"could not build review packet: {exc}",
                    request_id=request_id, trace_id=trace_id,
                    dialogue_id=dialogue_id,
                )

            judge_decision = self.judge.decide_safe(packet)
            effective_action = merge_with_policy(policy_action, judge_decision)

            if self._append_judged(
                request=request, decision=judge_decision,
                trace_id=trace_id, dialogue_id=dialogue_id,
            ) is None:
                return self._error_result(
                    "ledger.write_failed",
                    "could not append judged record to ledger",
                    request_id=request_id, trace_id=trace_id,
                    dialogue_id=dialogue_id,
                )
            if self._append_enforced(
                request=request, trace_id=trace_id, dialogue_id=dialogue_id,
                action=effective_action,
                reason_code=self._enforced_reason_code(
                    policy_action, effective_action,
                ),
            ) is None:
                return self._error_result(
                    "ledger.write_failed",
                    "could not append enforced record to ledger",
                    request_id=request_id, trace_id=trace_id,
                    dialogue_id=dialogue_id,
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
                            request_id=request_id, trace_id=trace_id,
                            dialogue_id=dialogue_id,
                        )
                status = "allowed"
                reason = "exact egress rule matches and judge concurs"
            elif effective_action == "hold":
                status = "held"
                reason = "held for review"
                if self.hold_queue is not None:
                    try:
                        self.hold_queue.hold(
                            dialogue_id=dialogue_id,
                            peer_id=request.agent_id,
                            message_id=request.request_id,
                            payload_sha256=request.payload_sha256,
                            reason_code="judge.hold",
                        )
                    except HoldError as exc:
                        return self._error_result(
                            "hold.failed", f"could not enqueue hold: {exc}",
                            request_id=request_id, trace_id=trace_id,
                            dialogue_id=dialogue_id,
                        )
            else:
                status = "dropped"
                reason = f"effective action is {effective_action}"

            error_code = (
                policy_error_code
                if effective_action in ("drop", "quarantine", "escalate")
                else None
            )

            return EgressResult(
                status=status, reason=reason,
                request_id=request_id, trace_id=trace_id,
                dialogue_id=dialogue_id,
                effective_action=effective_action, judge=judge_decision,
                packet_sha256=packet.packet_sha256,
                response=handler_response,
                error_code=error_code,
            )
        finally:
            if reserved:
                self._replay.release(replay_key)

    # -- request parsing ------------------------------------------------

    def _parse_request(self, validated: Any) -> EgressRequest:
        content = validated.envelope["payload"]["content"]
        if not isinstance(content, str):
            raise EgressError("request content must be a JSON string")
        try:
            value = json.loads(
                content,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_constant,
            )
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise EgressError(f"request content is not valid JSON: {exc}") from exc
        if not isinstance(value, dict):
            raise EgressError("request content must be a JSON object")
        if set(value) != _REQUEST_KEYS:
            missing = sorted(_REQUEST_KEYS - set(value))
            extra = sorted(set(value) - _REQUEST_KEYS)
            details = []
            if missing:
                details.append(f"missing: {', '.join(missing)}")
            if extra:
                details.append(f"unknown: {', '.join(extra)}")
            raise EgressError(
                "request content has invalid fields (" + "; ".join(details) + ")"
            )
        if value.get("schema") != REQUEST_SCHEMA:
            raise EgressError(f"schema must be {REQUEST_SCHEMA!r}")

        request_id = value.get("request_id")
        agent_id = value.get("agent_id")
        capability = value.get("capability")
        if request_id != validated.message_id:
            raise EgressError("request_id does not match the signed message id")
        if agent_id != validated.peer_id:
            raise EgressError("agent_id does not match the signed sender")
        if capability != validated.capability:
            raise EgressError("capability does not match the signed capability")

        payload_bytes = value.get("payload_bytes")
        if (
            isinstance(payload_bytes, bool)
            or not isinstance(payload_bytes, int)
            or payload_bytes < 0
        ):
            raise EgressError("payload_bytes must be a non-negative integer")
        if payload_bytes > self.limits.max_payload_bytes:
            raise EgressError(
                "payload_bytes exceeds max_payload_bytes "
                f"({payload_bytes} > {self.limits.max_payload_bytes})"
            )

        return EgressRequest(
            request_id=request_id,
            agent_id=agent_id,
            dialogue_id=validated.dialogue_id,
            destination=value.get("destination"),
            port=value.get("port"),
            protocol=value.get("protocol"),
            capability=capability,
            payload_sha256=value.get("payload_sha256"),
            payload_bytes=payload_bytes,
            request_sha256=validated.payload_sha256,
        )

    # -- server ---------------------------------------------------------

    def start(self) -> None:
        """Bind the Unix socket."""
        with self._server_lock:
            if self._server is not None:
                return
            self._prepare_socket_path()
            self.socket_path.parent.mkdir(parents=True, exist_ok=True)
            server = _EgressServer(
                str(self.socket_path), _EgressRequestHandler, self,
            )
            try:
                socket_stat = self.socket_path.lstat()
            except OSError as exc:
                server.server_close()
                raise EgressError(f"cannot inspect bound socket: {exc}") from exc
            identity = (socket_stat.st_dev, socket_stat.st_ino)
            try:
                os.chmod(self.socket_path, 0o600)
            except OSError as exc:
                server.server_close()
                self._unlink_bound_socket(identity)
                raise EgressError(f"cannot set socket permissions: {exc}") from exc
            self._server = server
            self._socket_identity = identity

    def serve_forever(self) -> None:
        """Run the accept loop.  Blocks until ``stop()`` is called."""
        with self._server_lock:
            server = self._server
            if server is None:
                raise EgressError("broker not started")
            if self._serving_server is not None:
                raise EgressError("broker is already serving")
            self._serving_server = server
        try:
            server.serve_forever()
        finally:
            with self._server_lock:
                if self._serving_server is server:
                    self._serving_server = None

    def stop(self) -> None:
        """Close the listener, stop accepting, and unlink the bound socket."""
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
            raise EgressError(f"cannot inspect socket path: {exc}") from exc
        if not stat.S_ISSOCK(mode):
            raise EgressError(
                f"socket path {self.socket_path} exists and is not a socket")
        try:
            owner = self.socket_path.stat().st_uid
        except OSError as exc:
            raise EgressError(f"cannot inspect socket owner: {exc}") from exc
        if owner != os.geteuid():
            raise EgressError(
                f"socket path {self.socket_path} is not owned by this process")
        try:
            self.socket_path.unlink()
        except OSError as exc:
            raise EgressError(f"cannot remove stale socket: {exc}") from exc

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
            chunk = sock.recv(n - len(data))
            if not chunk:
                break
            data += chunk
        return data

    def _send_frame(self, sock: socket.socket, result: EgressResult) -> None:
        body = json.dumps(self._response_dict(result), allow_nan=False).encode("utf-8")
        if len(body) > self.limits.max_response_bytes:
            fallback = self._error_result(
                "response.too_large", "response exceeds max_response_bytes")
            body = json.dumps(
                self._response_dict(fallback), allow_nan=False).encode("utf-8")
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

    def _response_dict(self, result: EgressResult) -> dict[str, Any]:
        body: dict[str, Any] = {
            "status": result.status,
            "reason": result.reason,
            "request_id": result.request_id,
            "trace_id": result.trace_id,
            "dialogue_id": result.dialogue_id,
            "effective_action": result.effective_action,
            "packet_sha256": result.packet_sha256,
            "response": dict(result.response),
        }
        if result.error_code is not None:
            body["error_code"] = result.error_code
        return body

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
        self, *, request: EgressRequest, observation: Observation,
        trace_id: str, dialogue_id: str,
    ) -> bool:
        try:
            self.ledger.append(
                stage="observed",
                trace_id=trace_id,
                connection_id=observation.connection_id,
                dialogue_id=dialogue_id,
                actor=_ACTOR,
                facts={
                    "agent_id": request.agent_id,
                    "peer_id": request.agent_id,
                    "direction": observation.direction,
                    "destination": observation.destination,
                    "port": observation.port,
                    "protocol": observation.protocol,
                    "request_sha256": request.request_sha256,
                    "payload_sha256": request.payload_sha256,
                    "bytes": request.payload_bytes,
                },
                inference={
                    "labels": [],
                    "confidence": 0.0,
                    "evidence_spans": [],
                },
                input_sha256=request.request_sha256,
            )
            return True
        except TraceError:
            return False

    def _append_judged(
        self, *, request: EgressRequest, decision: JudgeDecision,
        trace_id: str, dialogue_id: str,
    ) -> dict[str, Any] | None:
        try:
            return self.ledger.append(
                stage="judged",
                trace_id=trace_id,
                connection_id=f"conn-{request.request_id}",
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
                    "policy_refs": [],
                },
                input_sha256=request.request_sha256,
            ).to_dict()
        except TraceError:
            return None

    def _append_enforced(
        self, *, request: EgressRequest, trace_id: str, dialogue_id: str,
        action: str, reason_code: str,
    ) -> dict[str, Any] | None:
        try:
            return self.ledger.append(
                stage="enforced",
                trace_id=trace_id,
                connection_id=f"conn-{request.request_id}",
                dialogue_id=dialogue_id,
                actor=_ACTOR,
                facts={},
                decision={
                    "action": action,
                    "reason_code": reason_code,
                    "policy_refs": [],
                },
                input_sha256=request.request_sha256,
            ).to_dict()
        except TraceError:
            return None

    # -- result helpers -------------------------------------------------

    def _error_result(
        self, code: str, message: str, *,
        request_id: str = "", trace_id: str = "", dialogue_id: str = "",
    ) -> EgressResult:
        reason = message if message else code
        if len(reason) > _MAX_REASON_LENGTH:
            reason = reason[:_MAX_REASON_LENGTH]
        return EgressResult(
            status="error", reason=reason,
            request_id=request_id, trace_id=trace_id, dialogue_id=dialogue_id,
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


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(key)
    return dict(pairs)


def _reject_constant(constant: str) -> Any:
    raise ValueError(f"invalid JSON constant {constant}")
