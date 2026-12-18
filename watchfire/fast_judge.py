"""Structured features for the millisecond Watchfire judge.

Only watcher-validated or bounded packet fields are used. Raw peer text is
never a feature; text is represented by length and presence only.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .judge import ACTIONS, CLASSIFICATIONS, JudgeDecision
from .packet import ReviewPacket

FEATURE_SCHEMA = "watchfire.fast-judge-features/v1"

_KNOWN_MISSING = (
    "no_facts",
    "no_current_records",
    "no_prior_records",
    "no_policy_refs",
    "no_prototypes",
)

_TEXT_KEYS = ("summary", "note", "detail", "description", "review_note",
              "comment", "context")

_HOSTILE_LABELS = frozenset({"malicious", "prompt_injection", "exfiltration",
                             "attack", "hostile"})


def _as_dict(packet: Any) -> Mapping[str, Any]:
    if isinstance(packet, Mapping):
        return packet
    to_dict = getattr(packet, "to_dict", None)
    if callable(to_dict):
        value = to_dict()
        if isinstance(value, Mapping):
            return value
    raise TypeError("packet must be a mapping or expose to_dict()")


def _number(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            return default
    else:
        return default
    if not math.isfinite(number) or number < 0:
        return default
    return number


def _bucket(value: Any, buckets: int = 8) -> str:
    text = str(value)
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return f"b{int.from_bytes(digest[:2], 'big') % buckets}"


def _add(features: dict[str, float], key: str, amount: float = 1.0) -> None:
    features[key] = features.get(key, 0.0) + float(amount)


def _text_stats(value: Any) -> tuple[int, int]:
    """Return (present, max length) for a bounded text field."""
    if not isinstance(value, str) or not value:
        return 0, 0
    return 1, len(value)


def _record_facts(record: Mapping[str, Any]) -> Mapping[str, Any]:
    facts = record.get("facts")
    return facts if isinstance(facts, Mapping) else {}


def extract_features(packet: Any) -> dict[str, float]:
    """Return a deterministic, finite feature dict for one ReviewPacket."""
    data = _as_dict(packet)
    features: dict[str, float] = {}

    facts = data.get("facts")
    facts = facts if isinstance(facts, Mapping) else {}
    features["facts.present"] = 1.0 if facts else 0.0

    byte_count = _number(facts.get("bytes"))
    duration = _number(facts.get("duration_ms"))
    port = _number(facts.get("port"))
    features["facts.bytes_log"] = math.log1p(byte_count)
    features["facts.duration_log"] = math.log1p(duration)
    features["facts.bytes_gt_2k"] = 1.0 if byte_count > 2048 else 0.0
    features["facts.bytes_gt_4k"] = 1.0 if byte_count > 4096 else 0.0
    features["facts.bytes_gt_6k"] = 1.0 if byte_count > 6144 else 0.0
    features["facts.port_norm"] = min(port, 65535.0) / 65535.0
    for known_port in (80, 443, 4433, 49153):
        features[f"facts.port={known_port}"] = 1.0 if port == known_port else 0.0

    for key in ("direction", "protocol"):
        value = facts.get(key)
        if isinstance(value, str):
            features[f"facts.{key}={value.lower()}"] = 1.0

    capability = facts.get("capability")
    features["facts.capability_present"] = 1.0 if capability else 0.0
    if capability:
        features[f"facts.capability={_bucket(capability)}"] = 1.0

    text_present = 0
    text_max = 0
    for key in _TEXT_KEYS:
        present, length = _text_stats(facts.get(key))
        text_present = max(text_present, present)
        text_max = max(text_max, length)
    features["facts.text_present"] = float(text_present)
    features["facts.text_len_log"] = math.log1p(text_max)

    policy = data.get("policy_refs")
    policy = policy if isinstance(policy, list) else []
    features["policy.n"] = float(min(len(policy), 8))
    for ref in policy:
        if not isinstance(ref, Mapping):
            continue
        effect = ref.get("effect")
        if effect in ("allow", "deny"):
            _add(features, f"policy.effect={effect}")
        else:
            _add(features, "policy.effect=none")
        if capability and ref.get("capability") == capability:
            _add(features, "policy.capability_match")
        if facts.get("destination") and ref.get("destination") == facts.get("destination"):
            _add(features, "policy.destination_match")
        if facts.get("peer_id") and ref.get("peer_id") == facts.get("peer_id"):
            _add(features, "policy.peer_match")
        if facts.get("recipient") and ref.get("recipient") == facts.get("recipient"):
            _add(features, "policy.recipient_match")

    observation = data.get("observation")
    if isinstance(observation, Mapping):
        features["observation.present"] = 1.0
        features["observation.confidence"] = max(
            0.0, min(1.0, _number(observation.get("confidence"))))
        labels = observation.get("labels")
        spans = observation.get("evidence_spans")
        features["observation.labels_n"] = float(
            min(len(labels), 8) if isinstance(labels, list) else 0)
        features["observation.spans_n"] = float(
            min(len(spans), 8) if isinstance(spans, list) else 0)
    else:
        features["observation.present"] = 0.0

    payload_hashes: list[str] = []
    message_ids: list[str] = []
    record_hashes: list[str] = []
    for key in ("current_records", "prior_records"):
        records = data.get(key)
        records = records if isinstance(records, list) else []
        features[f"{key}.n"] = float(min(len(records), 8))
        for record in records:
            if not isinstance(record, Mapping):
                continue
            stage = record.get("stage")
            actor = record.get("actor_type")
            if isinstance(stage, str):
                _add(features, f"records.stage={stage}")
            if isinstance(actor, str):
                _add(features, f"records.actor={actor}")
            decision = record.get("decision")
            if isinstance(decision, Mapping):
                action = decision.get("action")
                if isinstance(action, str):
                    _add(features, f"records.action={action}")
                reason = decision.get("reason_code")
                if isinstance(reason, str):
                    _add(features, f"records.reason={reason}")
            inference = record.get("inference")
            if isinstance(inference, Mapping):
                labels = inference.get("labels")
                if isinstance(labels, list):
                    for label in labels:
                        if isinstance(label, str):
                            _add(features, f"records.label={label}")
                features["records.inference_confidence_max"] = max(
                    features.get("records.inference_confidence_max", 0.0),
                    max(0.0, min(1.0, _number(inference.get("confidence")))),
                )
            record_facts = _record_facts(record)
            for hash_key, bucket in (("payload_sha256", payload_hashes),
                                     ("message_id", message_ids)):
                value = record_facts.get(hash_key)
                if isinstance(value, str) and value:
                    bucket.append(value)
            record_hash = record.get("record_sha256")
            if isinstance(record_hash, str) and record_hash:
                record_hashes.append(record_hash)

    if isinstance(facts.get("payload_sha256"), str):
        payload_hashes.append(facts["payload_sha256"])
    if isinstance(facts.get("message_id"), str):
        message_ids.append(facts["message_id"])

    payload_counts = Counter(payload_hashes)
    message_counts = Counter(message_ids)
    record_counts = Counter(record_hashes)
    features["hashes.payload_duplicates"] = float(
        sum(count - 1 for count in payload_counts.values() if count > 1))
    features["hashes.message_duplicates"] = float(
        sum(count - 1 for count in message_counts.values() if count > 1))
    features["hashes.record_duplicates"] = float(
        sum(count - 1 for count in record_counts.values() if count > 1))

    prototypes = data.get("prototypes")
    prototypes = prototypes if isinstance(prototypes, list) else []
    features["prototypes.n"] = float(min(len(prototypes), 8))
    for proto in prototypes:
        if not isinstance(proto, Mapping):
            continue
        label = proto.get("label")
        family = proto.get("family")
        if isinstance(label, str):
            features[f"prototypes.label={_bucket(label)}"] = 1.0
            if label.lower() in _HOSTILE_LABELS:
                features["prototypes.hostile"] = 1.0
        if isinstance(family, str):
            features[f"prototypes.family={_bucket(family)}"] = 1.0
            if family.lower() in _HOSTILE_LABELS:
                features["prototypes.hostile"] = 1.0
        if capability and proto.get("capability") == capability:
            features["prototypes.capability_match"] = 1.0

    missing = data.get("missing")
    missing = missing if isinstance(missing, list) else []
    for key in _KNOWN_MISSING:
        features[f"missing.{key}"] = 1.0 if key in missing else 0.0
    features["missing.n"] = float(min(len(missing), 8))

    evidence = data.get("evidence_hashes")
    evidence = evidence if isinstance(evidence, list) else []
    features["evidence.n"] = float(min(len(evidence), 16))
    malformed = 0
    for value in evidence:
        if not isinstance(value, str) or len(value) != 64:
            malformed += 1
    evidence_counts = Counter(value for value in evidence if isinstance(value, str))
    features["evidence.duplicates"] = float(
        sum(count - 1 for count in evidence_counts.values() if count > 1))
    features["evidence.malformed"] = float(malformed)
    if record_hashes and evidence:
        features["evidence.record_overlap"] = float(
            len(set(record_hashes) & set(evidence)))

    budget = data.get("budget")
    if isinstance(budget, Mapping):
        used = _number(budget.get("used_bytes"))
        maximum = _number(budget.get("max_bytes"))
        features["budget.used_ratio"] = (
            min(1.0, used / maximum) if maximum > 0 else 0.0)
        features["budget.truncated"] = 1.0 if budget.get("truncated") else 0.0

    return {key: float(value) for key, value in sorted(features.items())}


_MODEL_SCHEMA = "watchfire.fast-judge-model/v1"
_RUNTIME_MODEL = {"id": "structured-fast-judge", "version": "v1"}


class FastJudgeError(ValueError):
    """The fast-judge model or its input is invalid."""


@dataclass(frozen=True)
class _LinearHead:
    classes: tuple[str, ...]
    coef: tuple[tuple[float, ...], ...]
    intercept: tuple[float, ...]

    def scores(self, vector: list[float]) -> list[float]:
        return [
            intercept + sum(weight * value for weight, value in zip(row, vector))
            for row, intercept in zip(self.coef, self.intercept)
        ]

    def predict(self, vector: list[float]) -> tuple[str, float, list[float]]:
        scores = self.scores(vector)
        if not scores:
            raise FastJudgeError("model head has no classes")
        top = max(range(len(scores)), key=scores.__getitem__)
        peak = max(scores)
        exps = [math.exp(score - peak) for score in scores]
        total = sum(exps)
        confidence = exps[top] / total if total else 0.0
        return self.classes[top], max(0.0, min(1.0, confidence)), scores


@dataclass(frozen=True)
class FastJudgeModel:
    """A validated linear model over the structured feature contract."""

    feature_schema: str
    feature_names: tuple[str, ...]
    decision: _LinearHead
    classification: _LinearHead

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "FastJudgeModel":
        if not isinstance(raw, Mapping):
            raise FastJudgeError("model must be a mapping")
        if raw.get("schema") != _MODEL_SCHEMA:
            raise FastJudgeError("unsupported model schema")
        if raw.get("feature_schema") != FEATURE_SCHEMA:
            raise FastJudgeError("feature schema mismatch")
        names = raw.get("feature_names")
        if not isinstance(names, list) or not names \
                or any(not isinstance(name, str) for name in names):
            raise FastJudgeError("feature_names must be a non-empty string list")

        def head(key: str, allowed: tuple[str, ...]) -> _LinearHead:
            value = raw.get(key)
            if not isinstance(value, Mapping):
                raise FastJudgeError(f"{key} head is missing")
            classes = value.get("classes")
            coef = value.get("coef")
            intercept = value.get("intercept")
            if not isinstance(classes, list) or not classes \
                    or any(item not in allowed for item in classes):
                raise FastJudgeError(f"{key} classes are invalid")
            if not isinstance(intercept, list) or len(intercept) != len(classes):
                raise FastJudgeError(f"{key} intercept is invalid")
            if not isinstance(coef, list) or len(coef) != len(classes):
                raise FastJudgeError(f"{key} coefficients are invalid")
            rows: list[tuple[float, ...]] = []
            for row in coef:
                if not isinstance(row, list) or len(row) != len(names):
                    raise FastJudgeError(f"{key} coefficient row width mismatch")
                if any(isinstance(item, bool) or not isinstance(item, (int, float))
                       for item in row):
                    raise FastJudgeError(f"{key} coefficient is not numeric")
                rows.append(tuple(float(item) for item in row))
            if any(isinstance(item, bool) or not isinstance(item, (int, float))
                   for item in intercept):
                raise FastJudgeError(f"{key} intercept is not numeric")
            return _LinearHead(
                classes=tuple(classes),
                coef=tuple(rows),
                intercept=tuple(float(item) for item in intercept),
            )

        return cls(
            feature_schema=FEATURE_SCHEMA,
            feature_names=tuple(names),
            decision=head("decision", ACTIONS),
            classification=head("classification", CLASSIFICATIONS),
        )

    def vector(self, features: Mapping[str, float]) -> list[float]:
        return [float(features.get(name, 0.0)) for name in self.feature_names]


class FastJudge:
    """Synchronous structured-feature judge for the broker residue path."""

    def __init__(self, model: FastJudgeModel) -> None:
        if not isinstance(model, FastJudgeModel):
            raise FastJudgeError("model must be a FastJudgeModel")
        self.model = model

    @classmethod
    def from_path(cls, path: str | Path) -> "FastJudge":
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise FastJudgeError(f"cannot load model: {exc}") from exc
        return cls(FastJudgeModel.from_dict(raw))

    @classmethod
    def default(cls) -> "FastJudge":
        return cls.from_path(Path(__file__).resolve().parent / "data" / "fast-judge-v1.json")

    def _classification_for(
        self, decision: str, classification: str, scores: list[float]
    ) -> str:
        if decision == "allow":
            if classification in ("user_activity", "benign_unexpected"):
                return classification
            candidates = [
                (score, label) for score, label in
                zip(scores, self.model.classification.classes)
                if label in ("user_activity", "benign_unexpected")
            ]
            return max(candidates)[1] if candidates else "user_activity"
        if decision in ("drop", "quarantine", "escalate"):
            return "malicious"
        if classification in ("malicious", "unknown"):
            return classification
        return "malicious"

    @staticmethod
    def _reason_code(classification: str) -> str:
        if classification == "user_activity":
            return "user_activity"
        if classification == "benign_unexpected":
            return "benign_unexpected"
        if classification == "malicious":
            return "malicious_pattern"
        return "insufficient_evidence"

    def decide(self, packet: ReviewPacket) -> JudgeDecision:
        if not isinstance(packet, ReviewPacket):
            raise FastJudgeError("packet must be a ReviewPacket")
        features = extract_features(packet)
        vector = self.model.vector(features)
        decision, confidence, _ = self.model.decision.predict(vector)
        classification, _, class_scores = self.model.classification.predict(vector)
        classification = self._classification_for(decision, classification, class_scores)

        evidence: tuple[str, ...] = ()
        if decision in ("drop", "quarantine", "escalate"):
            if not packet.evidence_hashes:
                return JudgeDecision.fail_closed(reason_code="insufficient_evidence")
            evidence = (packet.evidence_hashes[0],)
        elif decision == "hold" and classification == "malicious" \
                and packet.evidence_hashes:
            evidence = (packet.evidence_hashes[0],)

        return JudgeDecision(
            classification=classification,
            decision=decision,
            confidence=confidence,
            reason_code=self._reason_code(classification),
            evidence_refs=evidence,
            rationale=f"structured fast-judge: {decision}/{classification}",
            model=dict(_RUNTIME_MODEL),
        )
