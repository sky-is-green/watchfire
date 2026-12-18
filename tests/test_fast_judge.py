"""Unit tests for the stdlib FastJudge runtime."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from watchfire.fast_judge import FastJudge, FastJudgeError, FastJudgeModel
from watchfire.judge import AdvisoryJudge, JudgeDecision
from watchfire.packet import PacketRecord, ReviewPacket

CHALLENGE = Path(__file__).resolve().parent / "fixtures" / "packet-fast.json"


def packet_from_dict(raw):
    return ReviewPacket(
        schema=raw["schema"], packet_id=raw["packet_id"],
        trace_id=raw["trace_id"], connection_id=raw["connection_id"],
        dialogue_id=raw["dialogue_id"], facts=raw["facts"],
        observation=raw["observation"],
        current_records=[PacketRecord(**item) for item in raw["current_records"]],
        prior_records=[PacketRecord(**item) for item in raw["prior_records"]],
        policy_refs=raw["policy_refs"], prototypes=raw["prototypes"],
        missing=raw["missing"], evidence_hashes=raw["evidence_hashes"],
        budget=raw["budget"], packet_sha256=raw["packet_sha256"],
    )


def first_packet():
    row = json.loads(CHALLENGE.read_text().splitlines()[0])
    return packet_from_dict(row["meta"]["packet"])


def test_default_model_decides_validly():
    packet = first_packet()
    decision = FastJudge.default().decide(packet)
    assert isinstance(decision, JudgeDecision)
    assert decision.model["id"] == "structured-fast-judge"
    assert set(decision.evidence_refs) <= set(packet.evidence_hashes)


def test_advisory_wrapper_accepts_fast_judge():
    packet = first_packet()
    decision = AdvisoryJudge(FastJudge.default()).decide(packet)
    assert isinstance(decision, JudgeDecision)
    assert set(decision.evidence_refs) <= set(packet.evidence_hashes)


def test_deterministic():
    packet = first_packet()
    judge = FastJudge.default()
    assert judge.decide(packet) == judge.decide(packet)


def test_bad_schema_rejected():
    with pytest.raises(FastJudgeError):
        FastJudgeModel.from_dict({})


def test_missing_model_file(tmp_path):
    with pytest.raises(FastJudgeError):
        FastJudge.from_path(tmp_path / "missing.json")


def test_feature_width_mismatch_rejected():
    raw = json.loads(
        (Path(__file__).resolve().parents[1] / "watchfire/data/fast-judge-v1.json")
        .read_text())
    raw["decision"]["coef"][0] = raw["decision"]["coef"][0][:-1]
    with pytest.raises(FastJudgeError):
        FastJudgeModel.from_dict(raw)
