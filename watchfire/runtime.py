"""Shared Watchfire runtime assembly.

The runtime is the seam the tests and the future CLI use: one validated config
builds the key registry, policies, trace ledger, hot buffers, hold queue,
RuleJudge, inbound broker, and egress broker.  The brokers stay separate
enforcement points; they share the cold ledger, holds, and judge.

It is still a user-space lab runtime.  It opens Unix sockets only, never a TCP
listener, never executes peer content, and never calls a Hive actuator.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from .broker import Broker, BrokerRequest
from .detection import DetectionEngine, load_pack
from .egress import EgressBroker, EgressRequest
from .evidence import build_bundle, load_bundle, verify_bundle, write_bundle
from .hold import HoldEntry, HoldError, HoldQueue, ReviewAction
from .judge import AdvisoryJudge
from .observation import Observation, ObservationBuffer
from .review import (
    MAX_TIMEOUT_SECONDS,
    ReviewCard,
    ReviewDecision,
    ReviewValidationError,
    apply_decision,
    build_review_card,
)
from .relay import Relay
from .rule_judge import RuleJudge
from .runtime_config import RuntimeConfig
from .trace import TraceError, TraceLedger

JUDGE_NAME = "structured-rule-judge"


class WatchfireRuntimeError(ValueError):
    """The runtime could not be assembled or started."""


def _noop_inbound(request: BrokerRequest) -> Mapping[str, Any]:
    return {"accepted": True, "connection_id": request.connection_id}


def _noop_egress(request: EgressRequest) -> Mapping[str, Any]:
    return {"authorized": True, "request_id": request.request_id}


class WatchfireRuntime:
    """A configured inbound broker plus egress broker."""

    def __init__(
        self,
        config: RuntimeConfig,
        *,
        clock: Callable[[], float] | None = None,
        inbound_handler: Callable[[BrokerRequest], Mapping[str, Any]] | None = None,
        egress_handler: Callable[[EgressRequest], Mapping[str, Any]] | None = None,
        fsync: bool = True,
    ) -> None:
        if not isinstance(config, RuntimeConfig):
            raise WatchfireRuntimeError("config must be a RuntimeConfig")
        if config.judge != "rule":
            raise WatchfireRuntimeError(
                f"unsupported runtime judge {config.judge!r}; only 'rule' is wired")
        self.config = config
        self.clock = clock or time.time
        self.fsync = bool(fsync)
        self.judge = AdvisoryJudge(RuleJudge())
        self.judge_name = JUDGE_NAME
        self.registry = config.build_registry(now=self.clock())
        self.relay_policy = config.build_relay_policy()
        self.egress_policy = config.build_egress_policy()

        config.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        config.socket_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        config.evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        config.trace_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

        self.ledger = TraceLedger(
            config.trace_path, fsync=self.fsync, clock=self.clock)
        self.hold_queue = HoldQueue(**dict(config.hold_settings), clock=self.clock)
        self.inbound_buffer = self._make_buffer(config, "inbound")
        self.egress_buffer = self._make_buffer(config, "egress")

        self.sensor = None
        if config.sensor_adapter is not None:
            from .sensor_l6 import L6TextSensor, SensorUnavailable
            try:
                self.sensor = L6TextSensor.from_model_dir(
                    config.sensor_model_dir)
            except SensorUnavailable as exc:
                raise WatchfireRuntimeError(
                    f"cannot load the text sensor: {exc}") from exc

        self.inbound = Broker(
            socket_path=config.inbound_socket(),
            registry=self.registry,
            policy=self.relay_policy,
            ledger=self.ledger,
            buffer=self.inbound_buffer,
            judge=self.judge,
            hold_queue=self.hold_queue,
            handler=inbound_handler or _noop_inbound,
            limits=config.broker_limits,
            clock=self.clock,
            sensor=self.sensor,
            sensor_max_chars=config.sensor_max_chars,
        )
        self.egress = EgressBroker(
            socket_path=config.egress_socket(),
            registry=self.registry,
            policy=self.egress_policy,
            ledger=self.ledger,
            buffer=self.egress_buffer,
            judge=self.judge,
            hold_queue=self.hold_queue,
            handler=egress_handler or _noop_egress,
            limits=config.egress_limits,
            clock=self.clock,
        )
        self.relay: Relay | None = None
        if config.detection_pack is not None:
            detector = DetectionEngine(load_pack(config.detection_pack))
            self.relay = Relay(
                registry=self.registry,
                policy=self.relay_policy,
                detector=detector,
                clock=self.clock,
                hold_queue=self.hold_queue,
                trace_ledger=self.ledger,
            )
        self._started = False
        self._serving = False
        self._threads: list[threading.Thread] = []
        self._lock = threading.RLock()

    # -- assembly -------------------------------------------------------

    def _make_buffer(self, config: RuntimeConfig,
                     direction: str) -> ObservationBuffer:
        def spill(observation: Observation) -> str | None:
            # The observation is already in the ledger before buffer.add().
            return observation.observation_id

        return ObservationBuffer(
            **dict(config.buffer_settings), spill=spill, clock=self.clock)

    # -- lifecycle ------------------------------------------------------

    def start(self) -> None:
        """Bind both Unix sockets.  Does not start the accept loops."""
        with self._lock:
            if self._started:
                return
            self.inbound.start()
            try:
                self.egress.start()
            except Exception:
                self.inbound.stop()
                raise
            self._started = True

    def start_serving(self) -> None:
        """Bind both sockets and run the accept loops in daemon threads."""
        with self._lock:
            if self._serving:
                return
            self.start()
            threads = [
                threading.Thread(target=self.inbound.serve_forever,
                                 name="watchfire-inbound", daemon=True),
                threading.Thread(target=self.egress.serve_forever,
                                 name="watchfire-egress", daemon=True),
            ]
            self._threads = threads
            for thread in threads:
                thread.start()
            self._serving = True

    def serve_forever(self) -> None:
        """Run both accept loops and block until ``stop()``."""
        self.start_serving()
        try:
            for thread in list(self._threads):
                thread.join()
        finally:
            self.stop()

    def stop(self) -> None:
        """Stop both accept loops and unlink their sockets."""
        with self._lock:
            if not self._started and not self._serving:
                return
            self.egress.stop()
            self.inbound.stop()
            threads = list(self._threads)
            self._threads = []
            self._serving = False
            self._started = False
        current = threading.current_thread()
        for thread in threads:
            if thread is not current and thread.is_alive():
                thread.join(timeout=5.0)

    close = stop

    # -- relay ----------------------------------------------------------

    def receive(self, raw: Any, *, transport: str = "jsonl",
                now: float | None = None):
        """Run one peer message through the relay, if configured."""
        if self.relay is None:
            raise WatchfireRuntimeError(
                "relay is not configured; set detection_pack and manifests")
        return self.relay.receive(raw, transport=transport, now=now)

    # -- introspection --------------------------------------------------

    def status(self) -> dict[str, Any]:
        """Return a JSON-safe status snapshot; never starts or mutates."""
        records = sum(1 for _ in self.ledger.records())
        inbound_hot = len(self.inbound_buffer.snapshot())
        egress_hot = len(self.egress_buffer.snapshot())
        return {
            "schema": "watchfire.runtime-status/v1",
            "local_peer_id": self.config.local_peer_id,
            "judge": {"selected": self.config.judge,
                      "model": {"id": self.judge_name, "version": "1"}},
            "started": self._started,
            "serving": self._serving,
            "sockets": {
                "inbound": str(self.config.inbound_socket()),
                "egress": str(self.config.egress_socket()),
            },
            "trace": str(self.config.trace_path),
            "evidence": str(self.config.evidence_dir),
            "records": records,
            "holds": len(self.hold_queue),
            "hot": {"inbound": inbound_hot, "egress": egress_hot},
            "relay": {
                "enabled": self.relay is not None,
                "detection_pack": str(self.config.detection_pack)
                if self.config.detection_pack else None,
            },
            "sensor": {
                "mode": "advisory",
                "adapter": self.config.sensor_adapter,
                "max_chars": self.config.sensor_max_chars,
            } if self.sensor is not None else None,
        }

    # -- holds and review ----------------------------------------------

    def holds(self) -> list[HoldEntry]:
        return self.hold_queue.list()

    def _trace_ids(self, entry: HoldEntry) -> tuple[str, str]:
        return f"trace-{entry.message_id}", f"conn-{entry.message_id}"

    def review_card(self, message_id: str) -> ReviewCard:
        """Build a bounded, sanitized review card for one held message."""
        entry = self.hold_queue.get(message_id)
        if entry is None:
            raise HoldError(f"no hold entry {message_id!r}")
        trace_id, connection_id = self._trace_ids(entry)
        records = self.ledger.read_connection(connection_id)
        stages = [record.stage for record in records]
        confidence = 0.5
        for record in reversed(records):
            if record.stage == "judged":
                value = record.inference.get("confidence")
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    confidence = float(value)
                break
        facts = [
            f"reason: {entry.reason_code}",
            "rules: " + (", ".join(entry.rule_ids) if entry.rule_ids else "none"),
            f"peer: {entry.peer_id}",
            f"dialogue: {entry.dialogue_id}",
            f"payload_sha256: {entry.payload_sha256}",
            f"trace records: {len(records)}",
            "trace stages: " + (", ".join(stages) if stages else "none"),
        ]
        hashes = {
            "payload_sha256": entry.payload_sha256,
            "message_id_sha256": hashlib.sha256(
                entry.message_id.encode("utf-8")).hexdigest(),
            "trace_head": self.ledger.head(),
        }
        now = self.clock()
        remaining = max(0, min(MAX_TIMEOUT_SECONDS,
                               int(round(entry.deadline - now))))
        return build_review_card(
            entry,
            {
                "facts": facts,
                "recommendation": ReviewAction.DROP,
                "confidence": confidence,
                "uncertainty": "judge hold; human review required",
                "timeout_seconds": remaining,
                "evidence_hashes": hashes,
                "streams": ("hold", "trace"),
            },
        )

    def apply_review(self, message_id: str, action: ReviewAction | str,
                     actor: str, reason: str) -> ReviewDecision:
        """Apply one bounded review action and append the audit record."""
        card = self.review_card(message_id)
        result = apply_decision(
            self.hold_queue, card, action, actor, reason)
        entry = result.decision.entry
        trace_action = {
            ReviewAction.DROP.value: "drop",
            ReviewAction.EXTEND_HOLD.value: "hold",
            ReviewAction.RELEASE_TEXT_ONLY.value: "allow",
            ReviewAction.ESCALATE.value: "escalate",
        }.get(result.decision.action.value, "hold")
        trace_id, connection_id = self._trace_ids(entry)
        try:
            self.ledger.append(
                stage="audited",
                trace_id=trace_id,
                connection_id=connection_id,
                dialogue_id=entry.dialogue_id,
                actor={"type": "human", "id": actor, "version": "1"},
                facts={"hold_state": entry.state.value},
                inference={
                    "labels": [entry.state.value],
                    "confidence": 1.0,
                    "evidence_spans": [],
                },
                decision={
                    "action": trace_action,
                    "reason_code": "human_review",
                    "policy_refs": [],
                },
            )
        except TraceError as exc:
            raise ReviewValidationError(
                f"review applied but audit append failed: {exc}") from exc
        return result

    def expire_holds(self) -> list[HoldEntry]:
        """Expire overdue holds and append one drop audit per entry."""
        expired = self.hold_queue.expire(self.clock())
        for entry in expired:
            trace_id, connection_id = self._trace_ids(entry)
            try:
                self.ledger.append(
                    stage="audited",
                    trace_id=trace_id,
                    connection_id=connection_id,
                    dialogue_id=entry.dialogue_id,
                    actor={"type": "watcher", "id": "watcher:runtime",
                           "version": "1"},
                    facts={"hold_state": entry.state.value},
                    inference={
                        "labels": [entry.state.value],
                        "confidence": 1.0,
                        "evidence_spans": [],
                    },
                    decision={
                        "action": "drop",
                        "reason_code": "review.timeout",
                        "policy_refs": [],
                    },
                )
            except TraceError as exc:
                raise ReviewValidationError(
                    f"hold expired but audit append failed: {exc}") from exc
        return expired

    # -- evidence -------------------------------------------------------

    def evidence_path(self, dialogue_id: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", dialogue_id).strip("._")
        if not safe:
            raise WatchfireRuntimeError("dialogue_id must produce a file name")
        return self.config.evidence_dir / f"{safe}.json"

    def build_evidence(self, dialogue_id: str, *, redact: bool = True,
                       write: bool = False) -> dict[str, Any]:
        """Build a bundle from the relay, trace ledger, and shared holds."""
        if self.relay is None:
            raise WatchfireRuntimeError(
                "evidence requires the relay; set detection_pack and manifests")
        records = [
            row for row in self.relay.records
            if isinstance(row.get("result"), Mapping)
            and row["result"].get("dialogue_id") == dialogue_id
        ]
        controls = [
            item for item in self.relay.control_actions
            if item.get("dialogue_id") == dialogue_id
        ]
        trace = [
            record.to_dict() for record in self.ledger.records()
            if record.dialogue_id == dialogue_id
        ]
        holds = [
            entry.to_dict() for entry in self.hold_queue.list()
            if entry.dialogue_id == dialogue_id
        ]
        bundle = build_bundle(
            dialogue_id=dialogue_id,
            records=records,
            policy_pack=self.relay.detector.pack,
            control_actions=controls,
            local_peer_id=self.config.local_peer_id,
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            redact=redact,
            trace_records=trace,
            holds=holds,
        )
        if write:
            write_bundle(self.evidence_path(dialogue_id), bundle)
        return bundle

    def verify_evidence(self, bundle: Mapping[str, Any] | str | Path
                        ) -> dict[str, Any]:
        if isinstance(bundle, (str, Path)):
            loaded = load_bundle(bundle)
        elif isinstance(bundle, Mapping):
            loaded = dict(bundle)
        else:
            raise WatchfireRuntimeError("bundle must be a mapping or path")
        return verify_bundle(loaded)

    # -- evidence helpers ----------------------------------------------

    def verify_ledger(self) -> dict[str, Any]:
        return self.ledger.verify()
