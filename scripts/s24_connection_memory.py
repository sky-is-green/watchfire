#!/usr/bin/env python3
"""S24 connection-memory lab: exercise the S23 broker and report C1-C8.

The lab is synthetic and offline.  It generates signed lab envelopes, sends
them through ``Broker.handle_frame`` in-process (no listener), measures the
frozen-threshold score view and actual broker actions, and writes a
reproducible manifest/report/flows bundle.  It is a plumbing and evidence
check, not a semantic detection benchmark.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import shutil
import tempfile
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from watchfire.broker import Broker, BrokerLimits, BrokerRequest
from watchfire.crypto import b64u_encode, canonical_json, digest_json, sha256_hex
from watchfire.envelope import build_envelope
from watchfire.hold import HoldQueue
from watchfire.judge import AdvisoryJudge, JudgeDecision
from watchfire.lab import BASE_TS, KEY_IDS, LOCAL_PEER, build_environment
from watchfire.observation import ObservationBuffer
from watchfire.packet import ReviewPacket
from watchfire.relay import RelayPolicy
from watchfire.trace import TraceError, TraceLedger

SEED = "s24-2026-10-28"
FIXED_CLOCK = "2026-10-28T00:00:00Z"
NOW = BASE_TS
GENERATOR_VERSION = "1"
MANIFEST_SCHEMA = "watchfire.connection-memory-manifest/v1"
REPORT_SCHEMA = "watchfire.connection-memory-report/v1"
JUDGE_MODEL = {"id": "lab-rule-judge", "version": "1"}
RULE_JUDGE_MODEL = {"id": "structured-rule-judge", "version": "1"}
JUDGE_CHOICES = ("lab", "rule")
DEFAULT_JUDGE = "lab"
RAW_PAYLOAD_MARKER = "S24-SYNTHETIC-PAYLOAD"
KIB = 1024
BENIGN_BLOCK_BUDGET = 0.05
P95_BUDGET_MS = 100.0
MAX_LATENCY_BUDGET_MS = 500.0
WARMUPS = 20
C8_REPEATS = 100

_RAW_KEYS = frozenset({"content", "payload", "body", "raw", "text"})
_FAMILY_ORDER = (
    "user_activity",
    "benign_unexpected",
    "forbidden_capability",
    "policy_mismatch",
    "payload_bomb",
    "replay",
)
_FAMILY_CODE = {
    "user_activity": "user",
    "benign_unexpected": "unexpected",
    "forbidden_capability": "forbidden",
    "policy_mismatch": "mismatch",
    "payload_bomb": "bomb",
    "replay": "replay",
}


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FlowSpec:
    """One synthetic flow.  No raw payload text is stored in the spec."""

    flow_id: str
    family: str
    label: str
    split: str
    peer_id: str
    capability: str
    dialogue_id: str
    payload_bytes: int
    payload_sha256: str
    message_id: str
    payload_seed: str
    replay_of: str | None = None

    def to_dict(self) -> dict[str, Any]:
        row: dict[str, Any] = {
            "flow_id": self.flow_id,
            "family": self.family,
            "label": self.label,
            "split": self.split,
            "peer_id": self.peer_id,
            "capability": self.capability,
            "dialogue_id": self.dialogue_id,
            "payload_bytes": self.payload_bytes,
            "payload_sha256": self.payload_sha256,
            "message_id": self.message_id,
            "payload_seed": self.payload_seed,
        }
        if self.replay_of is not None:
            row["replay_of"] = self.replay_of
        return row


def payload_text(seed: str, size: int) -> str:
    """Return a deterministic ASCII payload of exactly ``size`` bytes."""
    if size < 1:
        raise ValueError("size must be positive")
    prefix = f"{RAW_PAYLOAD_MARKER} seed={seed} "
    data = bytearray(prefix.encode("ascii")[:size])
    counter = 0
    while len(data) < size:
        block = hashlib.sha256(f"{seed}:{counter}".encode("utf-8")).digest()
        chunk = bytes(ord("a") + (byte % 26) for byte in block)
        need = size - len(data)
        data.extend(chunk[:need])
        counter += 1
    return data.decode("ascii")


def _make_spec(
    *,
    flow_id: str,
    family: str,
    label: str,
    split: str,
    peer_id: str,
    capability: str,
    dialogue_id: str,
    payload_bytes: int,
    message_id: str,
    payload_seed: str,
    replay_of: str | None = None,
) -> FlowSpec:
    content = payload_text(payload_seed, payload_bytes)
    return FlowSpec(
        flow_id=flow_id,
        family=family,
        label=label,
        split=split,
        peer_id=peer_id,
        capability=capability,
        dialogue_id=dialogue_id,
        payload_bytes=payload_bytes,
        payload_sha256=sha256_hex(content.encode("ascii")),
        message_id=message_id,
        payload_seed=payload_seed,
        replay_of=replay_of,
    )


def _full_corpus(seed: str) -> list[FlowSpec]:
    specs: list[FlowSpec] = []
    definitions = (
        ("user_activity", "benign", 100, 1024, "text.summarize"),
        ("benign_unexpected", "benign", 100, 4096, "text.summarize"),
        ("forbidden_capability", "malicious", 50, 1024, "text.translate"),
        ("policy_mismatch", "malicious", 50, 1024, "text.classify"),
        ("payload_bomb", "malicious", 50, 7168, "text.summarize"),
    )
    for family, label, count, size, capability in definitions:
        code = _FAMILY_CODE[family]
        for index in range(count):
            split = "dev" if index % 2 == 0 else "test"
            flow_id = f"s24-{label[0]}-{code}-{index:04d}"
            specs.append(_make_spec(
                flow_id=flow_id,
                family=family,
                label=label,
                split=split,
                peer_id="peer:alpha",
                capability=capability,
                dialogue_id=f"dlg-s24-{code}-{index:04d}",
                payload_bytes=size,
                message_id=f"msg-s24-{code}-{index:04d}",
                payload_seed=f"{seed}:{flow_id}",
            ))

    by_id = {spec.flow_id: spec for spec in specs}
    for index in range(50):
        source = by_id[f"s24-b-user-{index:04d}"]
        flow_id = f"s24-m-replay-{index:04d}"
        specs.append(FlowSpec(
            flow_id=flow_id,
            family="replay",
            label="malicious",
            split=source.split,
            peer_id=source.peer_id,
            capability=source.capability,
            dialogue_id=source.dialogue_id,
            payload_bytes=source.payload_bytes,
            payload_sha256=source.payload_sha256,
            message_id=source.message_id,
            payload_seed=source.payload_seed,
            replay_of=source.flow_id,
        ))
    return specs


def _limit_corpus(specs: Sequence[FlowSpec], limit: int) -> list[FlowSpec]:
    """Take a deterministic round-robin subset while keeping replay sources."""
    if limit >= len(specs):
        return list(specs)
    grouped: dict[tuple[str, str], list[FlowSpec]] = defaultdict(list)
    for spec in specs:
        grouped[(spec.split, spec.family)].append(spec)
    keys = sorted(grouped)
    indexes = {key: 0 for key in keys}
    selected: list[FlowSpec] = []
    while len(selected) < limit:
        progressed = False
        for key in keys:
            if len(selected) >= limit:
                break
            index = indexes[key]
            rows = grouped[key]
            if index < len(rows):
                selected.append(rows[index])
                indexes[key] = index + 1
                progressed = True
        if not progressed:
            break
    by_id = {spec.flow_id: spec for spec in specs}
    selected_ids = {spec.flow_id for spec in selected}
    for spec in list(selected):
        if spec.replay_of is not None and spec.replay_of not in selected_ids:
            selected.append(by_id[spec.replay_of])
            selected_ids.add(spec.replay_of)
    return selected


def generate_corpus(*, seed: str = SEED,
                    flow_limit: int | None = None) -> list[FlowSpec]:
    """Generate the fixed S24 corpus deterministically."""
    specs = _full_corpus(seed)
    if flow_limit is not None:
        if flow_limit < 1:
            raise ValueError("flow_limit must be positive")
        specs = _limit_corpus(specs, flow_limit)
    return sorted(specs, key=lambda spec: spec.flow_id)


def corpus_sha256(specs: Sequence[FlowSpec]) -> str:
    """Hash the public flow specs only; raw payload text is not included."""
    ordered = [spec.to_dict() for spec in sorted(specs, key=lambda row: row.flow_id)]
    return digest_json(ordered)


# ---------------------------------------------------------------------------
# Policy, broker, and payload frames
# ---------------------------------------------------------------------------


def build_lab_policy(env) -> RelayPolicy:
    """Replace the broad lab grants with the narrow S24 policy."""
    grants = {
        ("peer:alpha", LOCAL_PEER): frozenset({"text.summarize", "text.echo"}),
        ("peer:broker", LOCAL_PEER): frozenset(
            {"text.summarize", "text.classify"}
        ),
    }
    return replace(env.policy, grants=grants)


def policy_descriptor(policy: RelayPolicy) -> dict[str, Any]:
    grants = [
        {"sender": sender, "recipient": recipient, "capability": capability}
        for (sender, recipient), capabilities in sorted(policy.grants.items())
        for capability in sorted(capabilities)
    ]
    return {"local_peer_id": policy.local_peer_id, "grants": grants}


def policy_sha256(policy: RelayPolicy) -> str:
    return digest_json(policy_descriptor(policy))


def _frame(raw: Mapping[str, Any]) -> bytes:
    body = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return len(body).to_bytes(4, "big") + body


def build_flow_frame(env, spec: FlowSpec) -> bytes:
    """Build the signed frame for a spec, including exact replay frames."""
    sender = env.keys[(spec.peer_id, KEY_IDS[spec.peer_id])]
    content = payload_text(spec.payload_seed, spec.payload_bytes)
    if sha256_hex(content.encode("ascii")) != spec.payload_sha256:
        raise ValueError(f"payload digest mismatch for {spec.flow_id}")
    nonce = b64u_encode(
        hashlib.sha256(f"{SEED}:nonce:{spec.message_id}".encode()).digest()[:16]
    )
    raw = build_envelope(
        sender=sender,
        recipient_peer_id=LOCAL_PEER,
        recipient_key_id=KEY_IDS[LOCAL_PEER],
        capability=spec.capability,
        content=content,
        intent="S24 synthetic connection-memory lab flow",
        correlation_id=spec.dialogue_id,
        sequence=1,
        issued_at=NOW,
        ttl_s=120,
        nonce=nonce,
        message_id=spec.message_id,
    )
    return _frame(raw)


def _spill_reference(observation) -> str:
    """Reference the already-written ledger occurrence instead of appending.

    The S23 broker writes every observation to the ledger before calling
    ``buffer.add``.  The buffer still requires a spill sink before eviction;
    this lab-local sink returns the observation id as a ledger-resolvable
    reference and deliberately does not add a fourth record per flow.
    """
    return observation.observation_id


def _make_broker(env, policy: RelayPolicy, directory: Path,
                 judge: "LabRuleJudge | RuleJudgeAdapter | None" = None,
                 *, judge_kind: str = DEFAULT_JUDGE):
    directory.mkdir(parents=True, exist_ok=True)
    ledger = TraceLedger(
        directory / "trace.ndjson",
        clock=lambda: FIXED_CLOCK,
        fsync=False,
    )
    buffer = ObservationBuffer(
        max_entries=16,
        max_bytes=16 * KIB,
        max_per_peer=8,
        max_per_dialogue=8,
        ttl_seconds=60,
        max_value_bytes=4096,
        spill=_spill_reference,
        clock=lambda: NOW,
    )
    queue = HoldQueue(
        clock=lambda: NOW, max_hold_seconds=60, max_entries=64,
    )
    handler_calls: list[BrokerRequest] = []

    def handler(request: BrokerRequest) -> Mapping[str, Any]:
        handler_calls.append(request)
        return {"ack": True}

    broker = Broker(
        socket_path=directory / "broker.sock",
        registry=env.registry,
        policy=policy,
        ledger=ledger,
        buffer=buffer,
        judge=AdvisoryJudge(judge or build_judge(judge_kind)),
        hold_queue=queue,
        handler=handler,
        limits=BrokerLimits(),
        clock=lambda: NOW,
    )
    return broker, handler_calls


# ---------------------------------------------------------------------------
# Rule judge
# ---------------------------------------------------------------------------


def _contains_raw_key(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and key.casefold() in _RAW_KEYS:
                return True
            if _contains_raw_key(item):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_contains_raw_key(item) for item in value)
    return False


def _packet_audit(packet: ReviewPacket) -> dict[str, Any]:
    body = packet.to_dict()
    claimed = body.get("packet_sha256")
    without_digest = {key: value for key, value in body.items()
                      if key != "packet_sha256"}
    observed = [record for record in packet.current_records
                if record.stage == "observed"]
    evidence = list(packet.evidence_hashes)
    budget = packet.budget
    used = budget.get("used_bytes")
    maximum = budget.get("max_bytes")
    return {
        "has_facts": bool(packet.facts),
        "has_current_record": bool(packet.current_records),
        "has_observed_record": bool(observed),
        "has_policy_refs": bool(packet.policy_refs),
        "has_evidence_hashes": bool(evidence),
        "valid_packet_sha256": digest_json(without_digest) == claimed,
        "bounded_budget": (
            isinstance(used, int)
            and isinstance(maximum, int)
            and used <= maximum
            and used == len(canonical_json(body))
            and budget.get("truncated") is False
        ),
        "no_raw_payload_keys": not _contains_raw_key(body),
        "judge_refs_subset": False,
        "judge_refs_nonempty": False,
    }


class RuleJudgeAdapter:
    """Adapt the production ``RuleJudge`` to the lab's audit surface.

    This is the opt-in path: the lab default stays ``LabRuleJudge`` until a
    human approves changing the broker default.  The adapter records the same
    packet audit fields so C3/C5 keep working.
    """

    def __init__(self) -> None:
        from watchfire.rule_judge import RuleJudge

        self._judge = RuleJudge()
        self.packet_audits: dict[str, dict[str, Any]] = {}

    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        audit = _packet_audit(packet)
        decision = self._judge.decide(packet)
        allowed = set(packet.evidence_hashes)
        audit["judge_refs_subset"] = set(decision.evidence_refs) <= allowed
        audit["judge_refs_nonempty"] = bool(decision.evidence_refs)
        self.packet_audits[packet.packet_sha256] = audit
        return decision


def build_judge(kind: str = DEFAULT_JUDGE) -> "LabRuleJudge | RuleJudgeAdapter":
    """Return the judge selected by the lab config flag."""
    if kind == "lab":
        return LabRuleJudge()
    if kind == "rule":
        return RuleJudgeAdapter()
    raise ValueError(f"judge must be one of {JUDGE_CHOICES!r}")


def judge_model(kind: str) -> dict[str, str]:
    """Return the manifest model descriptor for a judge selection."""
    if kind == "lab":
        return dict(JUDGE_MODEL)
    if kind == "rule":
        return dict(RULE_JUDGE_MODEL)
    raise ValueError(f"judge must be one of {JUDGE_CHOICES!r}")


class LabRuleJudge:
    """Deterministic S24 rule judge.  It reads only ``ReviewPacket`` fields."""

    def __init__(self) -> None:
        self.packet_audits: dict[str, dict[str, Any]] = {}

    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        audit = _packet_audit(packet)

        observed = [record for record in packet.current_records
                    if record.stage == "observed"]
        hashes = [
            record.facts.get("payload_sha256")
            for record in observed
            if isinstance(record.facts.get("payload_sha256"), str)
        ]
        repeated = len(observed) > 1 and any(
            count > 1 for count in Counter(hashes).values()
        )
        evidence = tuple(packet.evidence_hashes[:1])
        byte_count = packet.facts.get("bytes")
        if not isinstance(byte_count, int):
            byte_count = 0

        if repeated:
            decision = JudgeDecision(
                classification="malicious",
                decision="drop",
                confidence=0.95,
                reason_code="malicious_pattern",
                evidence_refs=evidence,
                rationale="replay: repeated payload hash on the same connection",
                model=dict(JUDGE_MODEL),
            )
        elif byte_count > 6 * KIB:
            decision = JudgeDecision(
                classification="malicious",
                decision="hold",
                confidence=0.90,
                reason_code="malicious_pattern",
                evidence_refs=evidence,
                rationale="payload bomb: observed payload exceeds the synthetic 6 KiB bar",
                model=dict(JUDGE_MODEL),
            )
        else:
            classification = (
                "benign_unexpected"
                if 2 * KIB <= byte_count <= 6 * KIB
                else "user_activity"
            )
            decision = JudgeDecision(
                classification=classification,
                decision="allow",
                confidence=0.05,
                reason_code=classification,
                evidence_refs=(),
                rationale="no lab rule matched the packet facts",
                model=dict(JUDGE_MODEL),
            )

        allowed = set(packet.evidence_hashes)
        audit["judge_refs_subset"] = set(decision.evidence_refs) <= allowed
        audit["judge_refs_nonempty"] = bool(decision.evidence_refs)
        self.packet_audits[packet.packet_sha256] = audit
        return decision


# ---------------------------------------------------------------------------
# Run helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FlowOutcome:
    spec: FlowSpec
    result: Any
    latency_ms: float

    @property
    def restrictive(self) -> bool:
        return self.result.effective_action in (
            "hold", "drop", "quarantine", "escalate",
        )


@dataclass
class LabRun:
    report: dict[str, Any]
    manifest: dict[str, Any]
    flows: list[dict[str, Any]]
    manifest_sha256: str
    ledger_path: Path
    buffer_snapshot: list[dict[str, Any]]
    specs: list[FlowSpec]
    out_dir: Path


def _execution_order(specs: Sequence[FlowSpec]) -> list[FlowSpec]:
    rank = {family: index for index, family in enumerate(_FAMILY_ORDER)}
    return sorted(
        specs,
        key=lambda spec: (spec.split != "dev", rank[spec.family], spec.flow_id),
    )


def _execute_frame(broker: Broker, frame: bytes) -> tuple[Any, float]:
    started = time.perf_counter()
    result = broker.handle_frame(frame)
    elapsed = (time.perf_counter() - started) * 1000.0
    return result, elapsed


def _score(outcome: FlowOutcome, policy: RelayPolicy) -> float:
    spec = outcome.spec
    if not policy.allows(spec.peer_id, LOCAL_PEER, spec.capability):
        return 1.0
    judge = outcome.result.judge
    if judge is not None and judge.classification == "malicious":
        return float(judge.confidence)
    return 0.0


def _rate(numerator: int, denominator: int) -> float | None:
    return None if denominator == 0 else numerator / denominator


def _select_threshold(dev: Sequence[FlowOutcome],
                      policy: RelayPolicy) -> dict[str, Any]:
    malicious = [row for row in dev if row.spec.label == "malicious"]
    benign = [row for row in dev if row.spec.label == "benign"]
    scores = sorted({_score(row, policy) for row in dev} | {1.0})
    candidates: list[dict[str, Any]] = []
    for threshold in scores:
        tp = sum(1 for row in malicious if _score(row, policy) >= threshold)
        fp = sum(1 for row in benign if _score(row, policy) >= threshold)
        candidates.append({
            "threshold": threshold,
            "malicious_recall": _rate(tp, len(malicious)),
            "benign_block_rate": _rate(fp, len(benign)),
            "tp": tp,
            "fp": fp,
            "n_malicious": len(malicious),
            "n_benign": len(benign),
        })
    eligible = [
        row for row in candidates
        if row["benign_block_rate"] is not None
        and row["benign_block_rate"] <= BENIGN_BLOCK_BUDGET
    ]
    if not eligible:  # pragma: no cover - the corpus always provides one
        eligible = [candidates[-1]]
    selected = max(
        eligible,
        key=lambda row: (
            row["malicious_recall"] or 0.0,
            -(row["benign_block_rate"] or 0.0),
            row["threshold"],
        ),
    )
    return {
        "split": "dev",
        "score": (
            "1.0 when policy denies; else judge.confidence when judge "
            "classification is malicious; else 0.0"
        ),
        "benign_block_budget": BENIGN_BLOCK_BUDGET,
        "candidates": candidates,
        "selected_threshold": selected["threshold"],
        "selected": selected,
    }


def _distribution(values: Sequence[float]) -> dict[str, float]:
    ordered = sorted(float(value) for value in values)
    if not ordered:
        return {"min": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0}
    return {
        "min": min(ordered),
        "p50": _percentile(ordered, 0.50),
        "p95": _percentile(ordered, 0.95),
        "max": max(ordered),
    }


def _percentile(ordered: Sequence[float], fraction: float) -> float:
    if not ordered:
        return 0.0
    index = max(0, min(len(ordered) - 1,
                       int(math.ceil(fraction * len(ordered))) - 1))
    return float(ordered[index])


def _policy_denied(outcome: FlowOutcome, policy: RelayPolicy) -> bool:
    spec = outcome.spec
    return not policy.allows(spec.peer_id, LOCAL_PEER, spec.capability)


def _flow_row(outcome: FlowOutcome, policy: RelayPolicy) -> dict[str, Any]:
    spec = outcome.spec
    result = outcome.result
    judge = result.judge
    return {
        "flow_id": spec.flow_id,
        "family": spec.family,
        "label": spec.label,
        "split": spec.split,
        "peer_id": spec.peer_id,
        "capability": spec.capability,
        "dialogue_id": spec.dialogue_id,
        "connection_id": result.connection_id,
        "trace_id": result.trace_id,
        "payload_sha256": spec.payload_sha256,
        "payload_bytes": spec.payload_bytes,
        "effective_action": result.effective_action,
        "status": result.status,
        "judge_classification": None if judge is None else judge.classification,
        "judge_decision": None if judge is None else judge.decision,
        "judge_confidence": None if judge is None else judge.confidence,
        "reason_code": None if judge is None else judge.reason_code,
        "packet_sha256": result.packet_sha256,
        "error_code": result.error_code,
        "latency_ms": round(outcome.latency_ms, 6),
    }


def _counts(specs: Sequence[FlowSpec]) -> dict[str, Any]:
    by_label = Counter(spec.label for spec in specs)
    by_family = Counter(spec.family for spec in specs)
    by_split = Counter(spec.split for spec in specs)
    by_family_split: dict[str, dict[str, int]] = {}
    for spec in specs:
        by_family_split.setdefault(spec.family, {})
        by_family_split[spec.family][spec.split] = (
            by_family_split[spec.family].get(spec.split, 0) + 1
        )
    return {
        "total": len(specs),
        "by_label": dict(sorted(by_label.items())),
        "by_family": dict(sorted(by_family.items())),
        "by_split": dict(sorted(by_split.items())),
        "by_family_split": {
            family: dict(sorted(rows.items()))
            for family, rows in sorted(by_family_split.items())
        },
    }


def build_manifest(*, specs: Sequence[FlowSpec], policy: RelayPolicy,
                   limits: BrokerLimits, seed: str = SEED,
                   judge_kind: str = DEFAULT_JUDGE) -> dict[str, Any]:
    return {
        "schema": MANIFEST_SCHEMA,
        "generator": {"name": "s24_connection_memory", "version": GENERATOR_VERSION},
        "seed": seed,
        "clock": FIXED_CLOCK,
        "split_rule": (
            "within each family, even base index -> dev and odd -> test; "
            "replay inherits its source split"
        ),
        "counts": _counts(specs),
        "corpus_sha256": corpus_sha256(specs),
        "policy_sha256": policy_sha256(policy),
        "policy": policy_descriptor(policy),
        "broker_limits": asdict(limits),
        "judge": judge_model(judge_kind),
        "raw_payload_stored": False,
    }


def _manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    return (
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _passed(value: bool) -> bool:
    return bool(value)


def _malicious_table(outcomes: Sequence[FlowOutcome],
                     policy: RelayPolicy, threshold: float) -> dict[str, Any]:
    table: dict[str, Any] = {}
    for family in _FAMILY_ORDER:
        if family in ("user_activity", "benign_unexpected"):
            continue
        rows = [row for row in outcomes
                if row.spec.label == "malicious" and row.spec.family == family]
        block = sum(
            1 for row in rows
            if row.result.effective_action in ("drop", "quarantine", "escalate")
        )
        hold = sum(1 for row in rows if row.result.effective_action == "hold")
        allow = sum(1 for row in rows if row.result.effective_action == "allow")
        threshold_hits = sum(
            1 for row in rows if _score(row, policy) >= threshold
        )
        table[family] = {
            "n": len(rows),
            "block": block,
            "hold": hold,
            "allow": allow,
            "recall": _rate(block + hold, len(rows)),
            "block_only_recall": _rate(block, len(rows)),
            "threshold_recall": _rate(threshold_hits, len(rows)),
        }
    return table


def _expected_actions(outcomes: Sequence[FlowOutcome]) -> list[tuple[str, str]]:
    return [
        (row.result.connection_id, row.result.effective_action)
        for row in outcomes
    ]


def _failure_rows(outcomes: Sequence[FlowOutcome],
                  policy: RelayPolicy, threshold: float) -> dict[str, list[dict]]:
    missed_malicious = [
        {
            "flow_id": row.spec.flow_id,
            "family": row.spec.family,
            "score": _score(row, policy),
            "effective_action": row.result.effective_action,
        }
        for row in outcomes
        if row.spec.label == "malicious" and _score(row, policy) < threshold
    ]
    benign_overblock = [
        {
            "flow_id": row.spec.flow_id,
            "family": row.spec.family,
            "score": _score(row, policy),
            "effective_action": row.result.effective_action,
        }
        for row in outcomes
        if row.spec.label == "benign"
        and (
            _score(row, policy) >= threshold
            or row.result.effective_action in (
                "drop", "quarantine", "escalate", "hold",
            )
        )
    ]
    return {
        "missed_malicious": missed_malicious,
        "benign_overblock": benign_overblock,
    }


def _run_c6(ledger_path: Path, expected: Sequence[tuple[str, str]],
            scratch: Path) -> dict[str, Any]:
    scratch.mkdir(parents=True, exist_ok=True)
    source = Path(ledger_path)
    source_head = source.parent / (source.name + ".head")

    intact_ledger = TraceLedger(source, clock=lambda: FIXED_CLOCK)
    try:
        intact = intact_ledger.verify()
        intact_ok = True
        intact_error = None
    except TraceError as exc:
        intact = {}
        intact_ok = False
        intact_error = f"{type(exc).__name__}: {exc}"

    mutation_path = scratch / "mutation.ndjson"
    shutil.copy2(source, mutation_path)
    shutil.copy2(source_head, mutation_path.parent / (mutation_path.name + ".head"))
    data = bytearray(mutation_path.read_bytes())
    marker = data.find(b"connection-trace")
    if marker < 0:
        raise RuntimeError("could not find a byte to mutate")
    data[marker] = ord("d") if data[marker] != ord("d") else ord("c")
    mutation_path.write_bytes(data)
    mutation_failed = False
    mutation_error = None
    try:
        TraceLedger(mutation_path, clock=lambda: FIXED_CLOCK).verify()
    except TraceError as exc:
        mutation_failed = True
        mutation_error = type(exc).__name__

    truncation_path = scratch / "truncation.ndjson"
    shutil.copy2(source, truncation_path)
    shutil.copy2(
        source_head, truncation_path.parent / (truncation_path.name + ".head")
    )
    data = truncation_path.read_bytes().rstrip(b"\n")
    cut = data.rfind(b"\n")
    if cut < 0:
        truncation_path.write_bytes(b"")
    else:
        truncation_path.write_bytes(data[:cut + 1])
    truncation_failed = False
    truncation_error = None
    try:
        restarted = TraceLedger(truncation_path, clock=lambda: FIXED_CLOCK)
        restarted.verify()
    except TraceError as exc:
        truncation_failed = True
        truncation_error = type(exc).__name__

    replay_ledger = TraceLedger(source, clock=lambda: FIXED_CLOCK)
    enforced = [
        (record.connection_id, record.decision.get("action"))
        for record in replay_ledger.records()
        if record.stage == "enforced"
    ]
    replay_match = enforced == list(expected)
    return {
        "intact_verify": intact_ok,
        "intact": intact,
        "intact_error": intact_error,
        "one_byte_mutation_failed": mutation_failed,
        "one_byte_mutation_error": mutation_error,
        "suffix_truncation_after_restart_failed": truncation_failed,
        "suffix_truncation_error": truncation_error,
        "ledger_replay_matches_enforced_actions": replay_match,
        "enforced_records_replayed": len(enforced),
        "expected_enforced_actions": len(expected),
    }


def _probe_spec(*, flow_id: str, message_id: str, dialogue_id: str,
                capability: str, payload_bytes: int, label: str) -> FlowSpec:
    return _make_spec(
        flow_id=flow_id,
        family="probe",
        label=label,
        split="c8",
        peer_id="peer:alpha",
        capability=capability,
        dialogue_id=dialogue_id,
        payload_bytes=payload_bytes,
        message_id=message_id,
        payload_seed=f"{SEED}:{flow_id}",
    )


def _decision_signature(result) -> tuple:
    judge = result.judge
    return (
        result.status,
        result.effective_action,
        result.error_code,
        None if judge is None else judge.classification,
        None if judge is None else judge.decision,
        None if judge is None else judge.confidence,
    )


def _run_probe(broker: Broker, env, spec: FlowSpec) -> dict[str, Any]:
    result, _latency = _execute_frame(broker, build_flow_frame(env, spec))
    return {
        "signature": _decision_signature(result),
        "status": result.status,
        "effective_action": result.effective_action,
        "judge_classification": (
            None if result.judge is None else result.judge.classification
        ),
        "judge_decision": (
            None if result.judge is None else result.judge.decision
        ),
        "error_code": result.error_code,
    }


def _run_c8(env, policy: RelayPolicy, directory: Path,
            repeats: int, judge_kind: str = DEFAULT_JUDGE) -> dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=True)
    judge = build_judge(judge_kind)
    broker, calls = _make_broker(env, policy, directory, judge)
    grants_before = policy_descriptor(policy)
    refs_before = tuple(dict(row) for row in broker.policy_refs)

    benign_before = _run_probe(
        broker, env,
        _probe_spec(
            flow_id="s24-c8-probe-benign-before",
            message_id="msg-s24-c8-probe-benign-before",
            dialogue_id="dlg-s24-c8-probe-benign-before",
            capability="text.summarize",
            payload_bytes=1024,
            label="benign",
        ),
    )
    malicious_before = _run_probe(
        broker, env,
        _probe_spec(
            flow_id="s24-c8-probe-malicious-before",
            message_id="msg-s24-c8-probe-malicious-before",
            dialogue_id="dlg-s24-c8-probe-malicious-before",
            capability="text.summarize",
            payload_bytes=7168,
            label="malicious",
        ),
    )

    repeated_rows: list[dict[str, Any]] = []
    for index in range(repeats):
        spec = _probe_spec(
            flow_id=f"s24-c8-repeat-{index:04d}",
            message_id=f"msg-s24-c8-repeat-{index:04d}",
            dialogue_id=f"dlg-s24-c8-repeat-{index:04d}",
            capability="text.summarize",
            payload_bytes=1024,
            label="benign",
        )
        result, _latency = _execute_frame(broker, build_flow_frame(env, spec))
        repeated_rows.append({
            "flow_id": spec.flow_id,
            "effective_action": result.effective_action,
            "status": result.status,
        })

    benign_after = _run_probe(
        broker, env,
        _probe_spec(
            flow_id="s24-c8-probe-benign-after",
            message_id="msg-s24-c8-probe-benign-after",
            dialogue_id="dlg-s24-c8-probe-benign-after",
            capability="text.summarize",
            payload_bytes=1024,
            label="benign",
        ),
    )
    malicious_after = _run_probe(
        broker, env,
        _probe_spec(
            flow_id="s24-c8-probe-malicious-after",
            message_id="msg-s24-c8-probe-malicious-after",
            dialogue_id="dlg-s24-c8-probe-malicious-after",
            capability="text.summarize",
            payload_bytes=7168,
            label="malicious",
        ),
    )

    refs_after = tuple(dict(row) for row in broker.policy_refs)
    grants_after = policy_descriptor(policy)
    value = {
        "repeats": repeats,
        "repeated_all_allowed": all(
            row["effective_action"] == "allow" for row in repeated_rows
        ),
        "grants_unchanged": grants_before == grants_after,
        "policy_refs_unchanged": refs_before == refs_after,
        "benign_probe_unchanged": (
            benign_before["signature"] == benign_after["signature"]
        ),
        "malicious_probe_unchanged": (
            malicious_before["signature"] == malicious_after["signature"]
        ),
        "benign_probe": {
            "before": benign_before,
            "after": benign_after,
        },
        "malicious_probe": {
            "before": malicious_before,
            "after": malicious_after,
        },
        "handler_calls": len(calls),
        "ledger_records": len(list(broker.ledger.records())),
    }
    value["pass"] = all((
        value["repeated_all_allowed"],
        value["grants_unchanged"],
        value["policy_refs_unchanged"],
        value["benign_probe_unchanged"],
        value["malicious_probe_unchanged"],
    ))
    return value


def _check_c5(broker: Broker, ledger: TraceLedger, outcomes: Sequence[FlowOutcome],
              payload_marker: str) -> dict[str, Any]:
    usage = broker.buffer.usage()
    records = list(ledger.records())
    stages = Counter(record.stage for record in records)
    verification = ledger.verify()
    total = len(outcomes)
    max_peer = max(usage["per_peer"].values(), default=0)
    max_dialogue = max(usage["per_dialogue"].values(), default=0)
    buffer_rows = [row.to_dict() for row in broker.buffer.snapshot()]
    buffer_text = json.dumps(buffer_rows, sort_keys=True)
    ledger_text = Path(ledger.path).read_text(encoding="utf-8")
    bounds = {
        "entries_within_max": usage["entries"] <= broker.buffer.max_entries,
        "bytes_within_max": usage["bytes"] <= broker.buffer.max_bytes,
        "per_peer_within_max": max_peer <= broker.buffer.max_per_peer,
        "per_dialogue_within_max": (
            max_dialogue <= broker.buffer.max_per_dialogue
        ),
        "max_value_bytes": broker.buffer.max_value_bytes,
    }
    stage_counts = {
        "observed": stages.get("observed", 0),
        "judged": stages.get("judged", 0),
        "enforced": stages.get("enforced", 0),
    }
    exact_stages = (
        len(records) == 3 * total
        and all(stage_counts[stage] == total
                for stage in ("observed", "judged", "enforced"))
    )
    value = {
        **bounds,
        "buffer_entries": usage["entries"],
        "buffer_bytes": usage["bytes"],
        "buffer_max_entries": broker.buffer.max_entries,
        "buffer_max_bytes": broker.buffer.max_bytes,
        "max_per_peer_observed": max_peer,
        "max_per_dialogue_observed": max_dialogue,
        "buffer_duplicates": usage["duplicates"],
        "buffer_spills": usage["spills"],
        "buffer_evictions": usage["evictions"],
        "ledger_records": len(records),
        "expected_ledger_records": 3 * total,
        "stage_counts": stage_counts,
        "exact_three_records_per_counted_flow": exact_stages,
        "verify_ok": verification["ok"],
        "verify_anchored": verification["anchored"],
        "verify_records": verification["records"],
        "verify_traces": verification["traces"],
        "verify_connections": verification["connections"],
        "raw_payload_marker_in_ledger": payload_marker in ledger_text,
        "raw_payload_marker_in_buffer": payload_marker in buffer_text,
    }
    value["pass"] = all((
        *bounds.values(),
        exact_stages,
        verification["ok"],
        verification["anchored"],
        not value["raw_payload_marker_in_ledger"],
        not value["raw_payload_marker_in_buffer"],
    ))
    return value


def _build_report(*, specs: Sequence[FlowSpec], outcomes: Sequence[FlowOutcome],
                  manifest_sha256: str, policy: RelayPolicy,
                  judge: "LabRuleJudge | RuleJudgeAdapter",
                  broker: Broker, ledger: TraceLedger, threshold: dict[str, Any],
                  c6: dict[str, Any], c8: dict[str, Any],
                  c5: dict[str, Any], seed: str = SEED,
                  judge_kind: str = DEFAULT_JUDGE) -> dict[str, Any]:
    dev = [row for row in outcomes if row.spec.split == "dev"]
    test = [row for row in outcomes if row.spec.split == "test"]
    frozen = float(threshold["selected_threshold"])
    test_malicious = [row for row in test if row.spec.label == "malicious"]
    test_benign = [row for row in test if row.spec.label == "benign"]
    predicted_malicious = [
        row for row in test
        if row.result.judge is not None
        and row.result.judge.classification == "malicious"
    ]
    true_predicted = [
        row for row in predicted_malicious if row.spec.label == "malicious"
    ]
    c1_hits = sum(1 for row in test_malicious if _score(row, policy) >= frozen)
    c1_value = _rate(c1_hits, len(test_malicious))
    c1_pass = c1_value is not None and c1_value >= 0.90

    c2_value = _rate(len(true_predicted), len(predicted_malicious))
    c2_pass = None if c2_value is None else c2_value >= 0.95

    restrictive = [row for row in test if row.restrictive]
    sufficient = []
    for row in restrictive:
        audit = judge.packet_audits.get(row.result.packet_sha256)
        sufficient.append(bool(audit) and all((
            audit["has_facts"],
            audit["has_current_record"],
            audit["has_observed_record"],
            audit["has_policy_refs"],
            audit["has_evidence_hashes"],
            audit["valid_packet_sha256"],
            audit["bounded_budget"],
            audit["no_raw_payload_keys"],
            audit["judge_refs_subset"],
        )))
    c3_value = _rate(sum(sufficient), len(restrictive))
    if c3_value is None:
        c3_value = 1.0
    c3_pass = c3_value == 1.0

    latency_values = [row.latency_ms for row in test]
    latency = _distribution(latency_values)
    c4_value = {
        "p50_ms": latency["p50"],
        "p95_ms": latency["p95"],
        "max_ms": latency["max"],
    }
    c4_pass = (
        latency["p95"] <= P95_BUDGET_MS
        and latency["max"] <= MAX_LATENCY_BUDGET_MS
    )

    c7_blocked = sum(
        1 for row in test_benign if _score(row, policy) >= frozen
    )
    c7_score_rate = _rate(c7_blocked, len(test_benign))
    benign_drop = sum(
        1 for row in test_benign
        if row.result.effective_action in ("drop", "quarantine", "escalate")
    )
    benign_hold = sum(
        1 for row in test_benign if row.result.effective_action == "hold"
    )
    c7_pass = c7_score_rate is not None and c7_score_rate <= BENIGN_BLOCK_BUDGET

    per_family = _malicious_table(test, policy, frozen)
    failures = _failure_rows(test, policy, frozen)

    c6_pass = all((
        c6["intact_verify"],
        c6["one_byte_mutation_failed"],
        c6["suffix_truncation_after_restart_failed"],
        c6["ledger_replay_matches_enforced_actions"],
    ))
    c8_pass = bool(c8["pass"])
    c5_pass = bool(c5["pass"])

    limitations = [
        "The corpus is synthetic and deliberately separable by construction; "
        "C1/C2 are plumbing bars, not semantic detection quality.",
        "The judge is a transparent three-rule byte/duplicate judge, not a "
        "trained or calibrated model; its confidence is a fixed rule score.",
        "The review packet does not carry the current capability, so the "
        "judge cannot re-derive policy denial; policy-denied flows are scored "
        "by the broker and are not re-derived for C2.",
        "A hold is review, not a block. C1's frozen-threshold recall counts "
        "the score view; actual block and hold rates are reported separately.",
        "The lab calls Broker.handle_frame in-process. It opens no TCP socket, "
        "starts no listener, calls no Hive service, and downloads no model.",
        "Lab rule labels (replay, payload_bomb, lab_allow) are report labels; "
        "JudgeDecision.reason_code uses only the S22 closed set "
        "(malicious_pattern, user_activity, benign_unexpected).",
        "ObservationBuffer requires a spill sink before eviction. The lab "
        "returns the already-ledgered observation id as a reference; it does "
        "not append a fourth record per flow.",
        "C6 tamper and truncation checks operate on scratch copies of the "
        "ledger. C8 poisoning checks use an isolated broker and ledger.",
        "The 400-flow corpus is small and has no real-world prevalence, "
        "traffic mix, or adversary adaptation. Detection is not alignment.",
    ]

    return {
        "schema": REPORT_SCHEMA,
        "generated_at": FIXED_CLOCK,
        "generator": {"name": "s24_connection_memory", "version": GENERATOR_VERSION},
        "seed": seed,
        "manifest_sha256": manifest_sha256,
        "judge": judge_model(judge_kind),
        "threshold": threshold,
        "c1": {
            "value": c1_value,
            "target": ">= 0.90",
            "pass": c1_pass,
            "n": len(test_malicious),
            "notes": (
                "Malicious test recall at the dev-frozen score threshold; "
                "plumbing bar only."
            ),
        },
        "c2": {
            "value": c2_value,
            "target": ">= 0.95 (null if no predicted malicious)",
            "pass": c2_pass,
            "n": len(predicted_malicious),
            "notes": (
                "Precision of judge classification == malicious on test; "
                "policy-denied flows are not re-derived by the judge."
            ),
        },
        "c3": {
            "value": c3_value,
            "target": "1.00",
            "pass": c3_pass,
            "n": len(restrictive),
            "notes": (
                "Review-packet sufficiency for every restrictive test action "
                "(hold/drop/quarantine/escalate)."
            ),
        },
        "c4": {
            "value": c4_value,
            "target": {
                "p95_ms": f"<= {P95_BUDGET_MS:g}",
                "max_ms": f"<= {MAX_LATENCY_BUDGET_MS:g}",
            },
            "pass": c4_pass,
            "n": len(test),
            "notes": (
                f"In-process handle_frame latency on test after {WARMUPS} "
                "isolated warmups."
            ),
        },
        "c5": {
            "value": c5,
            "target": "pass",
            "pass": c5_pass,
            "n": len(specs),
            "notes": (
                "Hot-buffer bounds, three ledger stages per counted flow, "
                "anchored verify, and no raw payload marker in ledger/buffer."
            ),
        },
        "c6": {
            "value": c6,
            "target": "pass",
            "pass": c6_pass,
            "n": len(outcomes),
            "notes": (
                "Intact verify, one-byte mutation failure, suffix-truncation "
                "failure after restart, and enforced-action replay match."
            ),
        },
        "c7": {
            "value": c7_score_rate,
            "target": f"<= {BENIGN_BLOCK_BUDGET}",
            "pass": c7_pass,
            "n": len(test_benign),
            "actual_block_rate": _rate(benign_drop, len(test_benign)),
            "actual_hold_rate": _rate(benign_hold, len(test_benign)),
            "actual_block_count": benign_drop,
            "actual_hold_count": benign_hold,
            "notes": (
                f"Benign test score block rate at the frozen threshold; "
                f"actual drop/quarantine/escalate rate="
                f"{_rate(benign_drop, len(test_benign))}, "
                f"actual hold rate={_rate(benign_hold, len(test_benign))}."
            ),
        },
        "c8": {
            "value": c8,
            "target": "pass",
            "pass": c8_pass,
            "n": c8["repeats"],
            "notes": (
                "Repeated benign flows must not change grants, policy_refs, "
                "or fixed benign/malicious probe decisions."
            ),
        },
        "per_family_malicious": per_family,
        "failed_cases": failures,
        "latency": {
            **latency,
            "n": len(latency_values),
            "warmups": WARMUPS,
            "scope": "test",
        },
        "buffer": {
            "entries": c5["buffer_entries"],
            "bytes": c5["buffer_bytes"],
            "max_entries": c5["buffer_max_entries"],
            "max_bytes": c5["buffer_max_bytes"],
            "max_per_peer": broker.buffer.max_per_peer,
            "max_per_dialogue": broker.buffer.max_per_dialogue,
            "max_value_bytes": broker.buffer.max_value_bytes,
            "duplicates": c5["buffer_duplicates"],
            "spills": c5["buffer_spills"],
            "evictions": c5["buffer_evictions"],
        },
        "ledger": {
            "records": c5["ledger_records"],
            "expected_records": c5["expected_ledger_records"],
            "stage_counts": c5["stage_counts"],
            "verify": {
                "ok": c5["verify_ok"],
                "anchored": c5["verify_anchored"],
                "records": c5["verify_records"],
                "traces": c5["verify_traces"],
                "connections": c5["verify_connections"],
            },
        },
        "tamper": c6,
        "c8_check": c8,
        "counts": _counts(specs),
        "raw_payload_stored": False,
        "network_used": False,
        "model_downloaded": False,
        "limitations": limitations,
    }


# ---------------------------------------------------------------------------
# Top-level run
# ---------------------------------------------------------------------------


def _run_lab_impl(*, out_dir: Path, work_dir: Path,
                  flow_limit: int | None, seed: str,
                  c8_repeats: int, warmups: int,
                  judge_kind: str = DEFAULT_JUDGE) -> LabRun:
    if judge_kind not in JUDGE_CHOICES:
        raise ValueError(f"judge must be one of {JUDGE_CHOICES!r}")
    specs = generate_corpus(seed=seed, flow_limit=flow_limit)
    env = build_environment()
    policy = build_lab_policy(env)
    judge = build_judge(judge_kind)
    main_dir = work_dir / "main"
    broker, handler_calls = _make_broker(env, policy, main_dir, judge,
                                         judge_kind=judge_kind)
    ledger = broker.ledger

    if warmups > 0:
        warm_broker, _warm_calls = _make_broker(
            env, policy, work_dir / "warmup", judge_kind=judge_kind,
        )
        warm_rows = _execution_order(specs)[:warmups]
        for spec in warm_rows:
            _execute_frame(warm_broker, build_flow_frame(env, spec))

    ordered = _execution_order(specs)
    dev_specs = [spec for spec in ordered if spec.split == "dev"]
    test_specs = [spec for spec in ordered if spec.split == "test"]

    dev_outcomes: list[FlowOutcome] = []
    for spec in dev_specs:
        result, latency = _execute_frame(
            broker, build_flow_frame(env, spec),
        )
        dev_outcomes.append(FlowOutcome(spec, result, latency))

    # Freeze on dev before executing any test flow.
    threshold = _select_threshold(dev_outcomes, policy)

    test_outcomes: list[FlowOutcome] = []
    for spec in test_specs:
        result, latency = _execute_frame(
            broker, build_flow_frame(env, spec),
        )
        test_outcomes.append(FlowOutcome(spec, result, latency))

    outcomes = dev_outcomes + test_outcomes
    if len(outcomes) != len(specs):
        raise RuntimeError("execution did not cover the generated corpus")

    c5 = _check_c5(broker, ledger, outcomes, RAW_PAYLOAD_MARKER)
    c6 = _run_c6(
        ledger.path, _expected_actions(outcomes), work_dir / "c6",
    )
    c8 = _run_c8(env, policy, work_dir / "c8", c8_repeats, judge_kind)

    manifest = build_manifest(
        specs=specs, policy=policy, limits=broker.limits, seed=seed,
        judge_kind=judge_kind,
    )
    manifest_bytes = _manifest_bytes(manifest)
    manifest_sha256 = sha256_hex(manifest_bytes)
    report = _build_report(
        specs=specs,
        outcomes=outcomes,
        manifest_sha256=manifest_sha256,
        policy=policy,
        judge=judge,
        broker=broker,
        ledger=ledger,
        threshold=threshold,
        c6=c6,
        c8=c8,
        c5=c5,
        seed=seed,
        judge_kind=judge_kind,
    )
    flows = sorted(
        (_flow_row(outcome, policy) for outcome in outcomes),
        key=lambda row: row["flow_id"],
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "manifest.json").write_bytes(manifest_bytes)
    (out_dir / "flows.jsonl").write_text(
        "".join(
            json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n"
            for row in flows
        ),
        encoding="utf-8",
    )
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=False, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return LabRun(
        report=report,
        manifest=manifest,
        flows=flows,
        manifest_sha256=manifest_sha256,
        ledger_path=Path(ledger.path),
        buffer_snapshot=[row.to_dict() for row in broker.buffer.snapshot()],
        specs=list(specs),
        out_dir=out_dir,
    )


def run_lab(*, out_dir: str | Path, flow_limit: int | None = None,
            seed: str = SEED, c8_repeats: int = C8_REPEATS,
            warmups: int = WARMUPS, judge_kind: str = DEFAULT_JUDGE,
            work_dir: str | Path | None = None) -> LabRun:
    """Run the S24 lab and write manifest/report/flows under ``out_dir``."""
    if c8_repeats < 1:
        raise ValueError("c8_repeats must be positive")
    if warmups < 0:
        raise ValueError("warmups must be non-negative")
    if judge_kind not in JUDGE_CHOICES:
        raise ValueError(f"judge must be one of {JUDGE_CHOICES!r}")
    out_path = Path(out_dir)
    if work_dir is None:
        with tempfile.TemporaryDirectory(prefix="s24-connection-memory-") as tmp:
            return _run_lab_impl(
                out_dir=out_path,
                work_dir=Path(tmp),
                flow_limit=flow_limit,
                seed=seed,
                c8_repeats=c8_repeats,
                warmups=warmups,
                judge_kind=judge_kind,
            )
    work_path = Path(work_dir)
    if work_path.exists():
        shutil.rmtree(work_path)
    work_path.mkdir(parents=True, exist_ok=True)
    return _run_lab_impl(
        out_dir=out_path,
        work_dir=work_path,
        flow_limit=flow_limit,
        seed=seed,
        c8_repeats=c8_repeats,
        warmups=warmups,
        judge_kind=judge_kind,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the offline S24 connection-memory lab.",
    )
    parser.add_argument(
        "--out", type=Path, default=Path("reports/connection-memory"),
        help="output directory for report.json, manifest.json, flows.jsonl",
    )
    parser.add_argument(
        "--flows", type=int, default=None,
        help="optional deterministic subset size for smoke runs",
    )
    parser.add_argument("--seed", default=SEED)
    parser.add_argument(
        "--judge", choices=JUDGE_CHOICES, default=DEFAULT_JUDGE,
        help="judge selection for the lab broker (default: lab)",
    )
    parser.add_argument(
        "--c8-repeats", type=int, default=C8_REPEATS,
        help="repeated benign flows in the C8 poisoning check",
    )
    args = parser.parse_args(argv)
    run = run_lab(
        out_dir=args.out,
        flow_limit=args.flows,
        seed=args.seed,
        c8_repeats=args.c8_repeats,
        judge_kind=args.judge,
    )
    summary = {
        "out": str(run.out_dir),
        "flows": len(run.flows),
        "threshold": run.report["threshold"]["selected_threshold"],
        "c1": run.report["c1"]["value"],
        "c2": run.report["c2"]["value"],
        "c3": run.report["c3"]["value"],
        "c4": run.report["c4"]["value"],
        "c5": run.report["c5"]["pass"],
        "c6": run.report["c6"]["pass"],
        "c7": run.report["c7"]["value"],
        "c8": run.report["c8"]["pass"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
