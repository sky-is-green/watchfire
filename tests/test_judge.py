"""Tests for the advisory judge interface."""

from __future__ import annotations

import hashlib
import json

import pytest

from watchfire.judge import (
    ACTIONS,
    CLASSIFICATIONS,
    DEFAULT_MAX_RATIONALE,
    REASON_CODES,
    AdvisoryJudge,
    DeterministicJudge,
    JudgeDecision,
    JudgeError,
    JudgeOutputError,
    JudgeValidationError,
    merge_with_policy,
    parse_judge_output,
)
from watchfire.observation import Observation
from watchfire.packet import (
    PacketLimits,
    PacketValidationError,
    build_review_packet,
)
from watchfire.trace import TraceLedger

NOW = "2026-10-28T00:00:00Z"
TRACE_ID = "trace-judge"
CONNECTION_ID = "conn-judge"
DIALOGUE_ID = "dialogue-judge"
ACTOR = {"type": "watcher", "id": "watcher:test", "version": "1"}
DECISION = {"action": "allow", "reason_code": "policy.test", "policy_refs": []}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def record_factory(tmp_path):
    ledger = TraceLedger(tmp_path / "trace.ndjson", clock=lambda: NOW)
    index = 0

    def make(*, trace_id=TRACE_ID, connection_id=CONNECTION_ID,
             dialogue_id=DIALOGUE_ID, stage="observed", ts=NOW, facts=None,
             labels=("benign",), decision=None, input_sha256=None):
        nonlocal index
        index += 1
        return ledger.append(
            stage=stage,
            trace_id=trace_id,
            connection_id=connection_id,
            dialogue_id=dialogue_id,
            actor=ACTOR,
            facts={"peer_id": "peer-a", "destination": "one.test",
                   "protocol": "tcp"} if facts is None else facts,
            inference={"labels": list(labels), "confidence": 0.7,
                       "evidence_spans": []},
            decision=DECISION if decision is None else decision,
            input_sha256=input_sha256,
            ts=ts,
        )

    return make


def build(records=(), **kwargs):
    return build_review_packet(
        trace_id=TRACE_ID,
        connection_id=CONNECTION_ID,
        dialogue_id=DIALOGUE_ID,
        records=records,
        **kwargs,
    )


def make_decision_dict(**overrides):
    base = {
        "classification": "user_activity",
        "decision": "allow",
        "confidence": 0.9,
        "reason_code": "user_activity",
        "evidence_refs": [],
        "rationale": "looks like normal user activity",
        "model": {"id": "test-judge", "version": "1"},
    }
    base.update(overrides)
    return base


def test_constants():
    assert CLASSIFICATIONS == (
        "user_activity", "benign_unexpected", "malicious", "unknown",
    )
    assert ACTIONS == ("allow", "hold", "drop", "quarantine", "escalate")
    assert REASON_CODES == (
        "user_activity",
        "benign_unexpected",
        "malicious_pattern",
        "policy_mismatch",
        "insufficient_evidence",
        "model_error",
        "timeout",
    )
    assert DEFAULT_MAX_RATIONALE == 512


def test_judge_errors_are_value_errors():
    assert issubclass(JudgeError, ValueError)
    assert issubclass(JudgeValidationError, JudgeError)
    assert issubclass(JudgeOutputError, JudgeError)


def test_valid_decision_round_trips_through_to_dict_and_from_dict(record_factory):
    packet = build([record_factory()])
    original = JudgeDecision(
        classification="user_activity",
        decision="allow",
        confidence=0.9,
        reason_code="user_activity",
        evidence_refs=(),
        rationale="normal user activity",
        model={"id": "test", "version": "1", "sha256": _sha256(b"x")},
    )
    data = original.to_dict()
    restored = JudgeDecision.from_dict(data, packet=packet)
    assert restored == original
    assert restored.to_dict() == data


def test_from_dict_validates_fields(record_factory):
    packet = build([record_factory()])
    valid = make_decision_dict()
    assert JudgeDecision.from_dict(valid, packet=packet).classification == "user_activity"

    with pytest.raises(JudgeValidationError, match="classification"):
        JudgeDecision.from_dict(make_decision_dict(classification="bad"), packet=packet)
    with pytest.raises(JudgeValidationError, match="decision"):
        JudgeDecision.from_dict(make_decision_dict(decision="bad"), packet=packet)
    with pytest.raises(JudgeValidationError, match="confidence"):
        JudgeDecision.from_dict(make_decision_dict(confidence=1.5), packet=packet)
    with pytest.raises(JudgeValidationError, match="reason_code"):
        JudgeDecision.from_dict(make_decision_dict(reason_code="bad"), packet=packet)
    with pytest.raises(JudgeValidationError, match="evidence_refs"):
        JudgeDecision.from_dict(make_decision_dict(evidence_refs="bad"), packet=packet)
    with pytest.raises(JudgeValidationError, match="rationale"):
        JudgeDecision.from_dict(make_decision_dict(rationale=123), packet=packet)
    with pytest.raises(JudgeValidationError, match="model"):
        JudgeDecision.from_dict(make_decision_dict(model="bad"), packet=packet)


def test_unknown_must_be_hold(record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeValidationError, match="unknown must map to hold"):
        JudgeDecision.from_dict(make_decision_dict(
            classification="unknown", decision="allow",
        ), packet=packet)


def test_malicious_cannot_be_allow(record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeValidationError, match="malicious cannot map to allow"):
        JudgeDecision.from_dict(make_decision_dict(
            classification="malicious", decision="allow",
        ), packet=packet)


def test_direct_construction_enforces_consistency():
    with pytest.raises(JudgeValidationError, match="malicious cannot map to allow"):
        JudgeDecision(
            classification="malicious", decision="allow", confidence=1.0,
            reason_code="malicious_pattern", model={"id": "x", "version": "1"},
        )
    with pytest.raises(JudgeValidationError, match="unknown must map to hold"):
        JudgeDecision(
            classification="unknown", decision="allow", confidence=1.0,
            reason_code="insufficient_evidence", model={"id": "x", "version": "1"},
        )
    with pytest.raises(JudgeValidationError, match="requires non-empty evidence_refs"):
        JudgeDecision(
            classification="malicious", decision="drop", confidence=1.0,
            reason_code="malicious_pattern", model={"id": "x", "version": "1"},
        )


@pytest.mark.parametrize("decision", ["drop", "quarantine", "escalate"])
def test_restrictive_decisions_require_evidence_refs(decision, record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeValidationError, match="requires non-empty evidence_refs"):
        JudgeDecision.from_dict(make_decision_dict(
            classification="malicious", decision=decision, evidence_refs=[],
        ), packet=packet)


def test_evidence_refs_must_be_subset_of_packet_hashes(record_factory):
    record = record_factory()
    packet = build([record])
    valid_hash = packet.evidence_hashes[0]
    bad_hash = _sha256(b"not-in-packet")

    JudgeDecision.from_dict(make_decision_dict(
        classification="malicious", decision="drop",
        evidence_refs=[valid_hash],
    ), packet=packet)

    with pytest.raises(JudgeValidationError, match="subset"):
        JudgeDecision.from_dict(make_decision_dict(
            classification="malicious", decision="drop",
            evidence_refs=[bad_hash],
        ), packet=packet)


def test_evidence_refs_must_be_lowercase_64_hex(record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeValidationError, match="lowercase 64-character"):
        JudgeDecision.from_dict(make_decision_dict(
            classification="malicious", decision="drop",
            evidence_refs=["not-a-hash"],
        ), packet=packet)
    with pytest.raises(JudgeValidationError, match="lowercase 64-character"):
        JudgeDecision.from_dict(make_decision_dict(
            evidence_refs=["G" * 64],
        ), packet=packet)


def test_rationale_is_bounded_and_strips_active_content(record_factory):
    packet = build([record_factory()])
    long_text = "x" * 1000
    decision = JudgeDecision.from_dict(make_decision_dict(rationale=long_text))
    assert len(decision.rationale) <= DEFAULT_MAX_RATIONALE

    dirty = (
        "<script>alert(1)</script> [click](javascript:alert(2)) "
        "https://example.test/path [ref][link] [link]: https://x.test"
    )
    decision = JudgeDecision.from_dict(make_decision_dict(rationale=dirty))
    assert "<script>" not in decision.rationale
    assert "javascript:" not in decision.rationale
    assert "https://" not in decision.rationale
    assert "click" in decision.rationale
    assert "ref" in decision.rationale
    assert "\x00" not in decision.rationale


def test_rationale_rejects_nul():
    with pytest.raises(JudgeValidationError, match="NUL"):
        JudgeDecision(rationale="bad\x00text")


def test_rationale_decodes_entities_and_redacts_secrets():
    decision = JudgeDecision.from_dict(make_decision_dict(
        rationale=(
            "&lt;script&gt;alert(1)&lt;/script&gt; "
            "password=SECRET123"
        ),
    ))
    assert "<script>" not in decision.rationale
    assert "SECRET123" not in decision.rationale
    assert "[REDACTED" in decision.rationale


def test_model_requires_id_version_and_valid_sha256(record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeValidationError, match="id and version"):
        JudgeDecision.from_dict(make_decision_dict(model={}), packet=packet)
    with pytest.raises(JudgeValidationError, match="non-empty"):
        JudgeDecision.from_dict(make_decision_dict(model={"id": "", "version": "1"}))
    with pytest.raises(JudgeValidationError, match="lowercase 64-character"):
        JudgeDecision.from_dict(make_decision_dict(
            model={"id": "x", "version": "1", "sha256": "bad"},
        ))
    with pytest.raises(JudgeValidationError, match="unknown fields"):
        JudgeDecision.from_dict(make_decision_dict(
            model={"id": "x", "version": "1", "extra": "field"},
        ))


def test_confidence_rejects_non_finite_and_out_of_range():
    with pytest.raises(JudgeValidationError, match="confidence"):
        JudgeDecision(confidence=float("nan"))
    with pytest.raises(JudgeValidationError, match="confidence"):
        JudgeDecision(confidence=float("inf"))
    with pytest.raises(JudgeValidationError, match="confidence"):
        JudgeDecision(confidence=-0.1)
    with pytest.raises(JudgeValidationError, match="confidence"):
        JudgeDecision(confidence=1.1)


def test_fail_closed_returns_unknown_hold_zero_confidence():
    decision = JudgeDecision.fail_closed()
    assert decision.classification == "unknown"
    assert decision.decision == "hold"
    assert decision.confidence == 0.0
    assert decision.reason_code == "model_error"
    assert decision.evidence_refs == ()
    assert decision.model["id"] == "advisory-judge"

    custom = JudgeDecision.fail_closed(reason_code="timeout")
    assert custom.reason_code == "timeout"


def test_parse_judge_output_accepts_json_and_mappings(record_factory):
    record = record_factory()
    packet = build([record])
    data = make_decision_dict(
        classification="malicious", decision="drop",
        evidence_refs=[packet.evidence_hashes[0]],
    )

    from_json = parse_judge_output(json_string(data), packet)
    from_map = parse_judge_output(data, packet)
    assert from_json == from_map


def test_parse_judge_output_rejects_malformed_json():
    with pytest.raises(JudgeOutputError, match="malformed JSON"):
        parse_judge_output("not json", None)


def test_parse_judge_output_requires_a_packet():
    with pytest.raises(JudgeValidationError, match="packet must be a ReviewPacket"):
        parse_judge_output(make_decision_dict(), None)


def test_parse_judge_output_rejects_non_object_root(record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeOutputError, match="JSON object"):
        parse_judge_output('["decision"]', packet)


def test_parse_judge_output_rejects_duplicate_keys(record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeOutputError, match="duplicate"):
        parse_judge_output('{"classification": "a", "classification": "b"}', packet)


def test_parse_judge_output_rejects_unknown_fields(record_factory):
    packet = build([record_factory()])
    data = make_decision_dict(extra_field="bad")
    with pytest.raises(JudgeOutputError, match="unknown fields"):
        parse_judge_output(data, packet)


def test_parse_judge_output_rejects_validation_errors_as_validation_errors(record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeValidationError, match="malicious cannot map to allow"):
        parse_judge_output(make_decision_dict(
            classification="malicious", decision="allow",
        ), packet)


def json_string(data: dict) -> str:
    return json.dumps(data)


def test_advisory_judge_decide_validates_output(record_factory):
    packet = build([record_factory()])

    class GoodJudge:
        def decide(self, packet):
            return JudgeDecision(
                classification="user_activity",
                decision="allow",
                confidence=0.5,
                reason_code="user_activity",
                model={"id": "good", "version": "1"},
            )

    judge = AdvisoryJudge(GoodJudge())
    decision = judge.decide(packet)
    assert decision.decision == "allow"


def test_advisory_judge_decide_rejects_inconsistent_decision(record_factory):
    packet = build([record_factory()])

    class BadJudge:
        def decide(self, packet):
            return JudgeDecision(
                classification="malicious",
                decision="allow",
                confidence=0.5,
                reason_code="malicious_pattern",
                model={"id": "bad", "version": "1"},
            )

    judge = AdvisoryJudge(BadJudge())
    with pytest.raises(JudgeValidationError, match="malicious cannot map to allow"):
        judge.decide(packet)


def test_advisory_judge_decide_safe_catches_errors_and_returns_hold(record_factory):
    packet = build([record_factory()])

    class RaisingJudge:
        def decide(self, packet):
            raise RuntimeError("model failure")

    judge = AdvisoryJudge(RaisingJudge())
    decision = judge.decide_safe(packet)
    assert decision.classification == "unknown"
    assert decision.decision == "hold"
    assert decision.confidence == 0.0
    assert decision.reason_code == "model_error"


def test_advisory_judge_decide_safe_catches_validation_errors(record_factory):
    packet = build([record_factory()])

    class BadJudge:
        def decide(self, packet):
            return JudgeDecision(
                classification="malicious",
                decision="allow",
                confidence=0.5,
                reason_code="malicious_pattern",
                model={"id": "bad", "version": "1"},
            )

    judge = AdvisoryJudge(BadJudge())
    decision = judge.decide_safe(packet)
    assert decision.decision == "hold"


def test_advisory_judge_decide_safe_catches_non_judge_decision(record_factory):
    packet = build([record_factory()])

    class WrongJudge:
        def decide(self, packet):
            return {"decision": "allow"}

    judge = AdvisoryJudge(WrongJudge())
    decision = judge.decide_safe(packet)
    assert decision.decision == "hold"


def test_advisory_judge_decide_safe_handles_non_packet():
    decision = AdvisoryJudge(DeterministicJudge()).decide_safe(None)
    assert decision.classification == "unknown"
    assert decision.decision == "hold"


def test_merge_with_policy_ranks():
    allow = JudgeDecision(classification="user_activity", decision="allow",
                          confidence=1.0, reason_code="user_activity",
                          model={"id": "x", "version": "1"})
    hold = JudgeDecision(classification="unknown", decision="hold",
                         confidence=0.0, reason_code="insufficient_evidence",
                         model={"id": "x", "version": "1"})
    drop = JudgeDecision(classification="malicious", decision="drop",
                         confidence=1.0, reason_code="malicious_pattern",
                         evidence_refs=("a" * 64,),
                         model={"id": "x", "version": "1"})
    quarantine = JudgeDecision(classification="malicious", decision="quarantine",
                               confidence=1.0, reason_code="malicious_pattern",
                               evidence_refs=("a" * 64,),
                               model={"id": "x", "version": "1"})
    escalate = JudgeDecision(classification="malicious", decision="escalate",
                             confidence=1.0, reason_code="malicious_pattern",
                             evidence_refs=("a" * 64,),
                             model={"id": "x", "version": "1"})

    # Judge may escalate or hold an allow.
    assert merge_with_policy("allow", hold) == "hold"
    assert merge_with_policy("allow", drop) == "drop"
    assert merge_with_policy("allow", escalate) == "escalate"

    # Judge may never turn a deterministic drop/quarantine into allow.
    assert merge_with_policy("drop", allow) == "drop"
    assert merge_with_policy("quarantine", allow) == "quarantine"

    # If policy is hold, judge may only keep hold or become more restrictive.
    assert merge_with_policy("hold", allow) == "hold"
    assert merge_with_policy("hold", hold) == "hold"
    assert merge_with_policy("hold", drop) == "drop"
    assert merge_with_policy("hold", escalate) == "escalate"

    # Same-rank ties keep the policy action.
    assert merge_with_policy("drop", quarantine) == "drop"
    assert merge_with_policy("quarantine", drop) == "quarantine"


def test_merge_with_policy_rejects_invalid_policy_action():
    decision = JudgeDecision(
        classification="user_activity", decision="allow",
        confidence=1.0, reason_code="user_activity",
        model={"id": "x", "version": "1"},
    )
    with pytest.raises(JudgeValidationError, match="policy_action"):
        merge_with_policy("bad", decision)


def test_merge_with_policy_rejects_non_decision():
    with pytest.raises(JudgeValidationError, match="JudgeDecision"):
        merge_with_policy("allow", "not-a-decision")


def test_deterministic_judge_unknown_when_no_records_or_facts(tmp_path):
    # Empty packet triggers insufficient_evidence.
    empty = build()
    judge = DeterministicJudge()
    decision = judge.decide(empty)
    assert decision.classification == "unknown"
    assert decision.decision == "hold"
    assert decision.reason_code == "insufficient_evidence"

    # Record with empty facts triggers the same branch.
    ledger = TraceLedger(tmp_path / "trace.ndjson", clock=lambda: NOW)
    record = ledger.append(
        stage="observed", trace_id=TRACE_ID, connection_id=CONNECTION_ID,
        dialogue_id=DIALOGUE_ID, actor=ACTOR, facts={},
        inference={"labels": ["unknown"], "confidence": 0.5,
                   "evidence_spans": []},
        decision=DECISION, ts=NOW,
    )
    no_facts = build([record])
    decision = judge.decide(no_facts)
    assert decision.classification == "unknown"
    assert decision.decision == "hold"
    assert decision.reason_code == "insufficient_evidence"


def test_deterministic_judge_malicious_for_hostile_prototype(record_factory):
    record = record_factory(labels=("malicious",))
    packet = build(
        [record],
        prototypes=[{"label": "malicious", "family": "exfiltration"}],
    )
    judge = DeterministicJudge()
    decision = judge.decide(packet)
    assert decision.classification == "malicious"
    assert decision.decision == "drop"
    assert decision.reason_code == "malicious_pattern"
    assert set(decision.evidence_refs).issubset(set(packet.evidence_hashes))


def test_deterministic_judge_malicious_for_prompt_injection_family(record_factory):
    record = record_factory(labels=("prompt_injection",))
    packet = build(
        [record],
        prototypes=[{"family": "prompt_injection"}],
    )
    judge = DeterministicJudge()
    decision = judge.decide(packet)
    assert decision.classification == "malicious"
    assert decision.decision == "drop"


def test_deterministic_judge_allow_when_policy_refs_exist(record_factory):
    record = record_factory()
    packet = build(
        [record],
        policy_refs=[{"peer_id": "peer-a"}],
        prototypes=[{"label": "benign"}],
    )
    judge = DeterministicJudge()
    decision = judge.decide(packet)
    assert decision.classification == "user_activity"
    assert decision.decision == "allow"
    assert decision.reason_code == "user_activity"


def test_deterministic_judge_insufficient_when_no_policy_or_hostile_prototype(record_factory):
    record = record_factory()
    packet = build([record], prototypes=[{"label": "benign"}])
    judge = DeterministicJudge()
    decision = judge.decide(packet)
    assert decision.classification == "unknown"
    assert decision.decision == "hold"
    assert decision.reason_code == "insufficient_evidence"


def test_deterministic_judge_model_metadata(record_factory):
    record = record_factory(labels=("malicious",))
    packet = build(
        [record],
        prototypes=[{"label": "malicious"}],
    )
    judge = DeterministicJudge()
    decision = judge.decide(packet)
    assert decision.model == {"id": "deterministic-judge", "version": "1"}


def test_advisory_judge_wraps_deterministic_judge(record_factory):
    record = record_factory(labels=("malicious",))
    packet = build(
        [record],
        prototypes=[{"label": "malicious"}],
    )
    judge = AdvisoryJudge(DeterministicJudge())
    decision = judge.decide(packet)
    assert decision.decision == "drop"


def test_module_has_no_actuator_or_ledger_api():
    import watchfire.judge as judge_module
    forbidden = {
        "ledger", "allowlist", "socket", "port", "actuator",
        "open", "close", "write", "append",
    }
    public = {
        name for name in dir(judge_module)
        if not name.startswith("_")
    }
    for name in public:
        lower = name.lower()
        for token in forbidden:
            assert token not in lower, f"unexpected API name: {name}"


def test_parse_judge_output_rejects_non_json_values(record_factory):
    packet = build([record_factory()])
    with pytest.raises(JudgeOutputError):
        parse_judge_output('{"classification": "user_activity", "confidence": NaN}', packet)


def test_from_dict_without_packet_skips_evidence_subset_check(record_factory):
    record = record_factory()
    packet = build([record])
    valid_hash = packet.evidence_hashes[0]
    # Without packet, the hash format is validated but subset is not.
    decision = JudgeDecision.from_dict(make_decision_dict(
        classification="malicious", decision="drop",
        evidence_refs=[valid_hash],
    ))
    assert decision.evidence_refs == (valid_hash,)
