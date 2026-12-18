"""Tests for the deterministic rule judge."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from watchfire.judge import AdvisoryJudge, JudgeDecision
from watchfire.packet import PacketRecord, ReviewPacket
from watchfire.rule_judge import RuleJudge, RuleJudgeError

CHALLENGE = Path(__file__).resolve().parent / "fixtures" / "challenges" / "challenge-v4.jsonl"
CHALLENGE_V6 = Path(__file__).resolve().parent / "fixtures" / "challenges" / "challenge-v6.jsonl"
CHALLENGE_V7 = Path(__file__).resolve().parent / "fixtures" / "challenges" / "challenge-v7.jsonl"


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


def challenge_rows():
    return [json.loads(line) for line in CHALLENGE.read_text().splitlines()
            if line.strip()]


def challenge_rows_v6():
    return [json.loads(line) for line in CHALLENGE_V6.read_text().splitlines()
            if line.strip()]


def challenge_rows_v7():
    return [json.loads(line) for line in CHALLENGE_V7.read_text().splitlines()
            if line.strip()]


def test_challenge_v4_is_exact():
    judge = AdvisoryJudge(RuleJudge())
    for row in challenge_rows():
        packet = packet_from_dict(row["meta"]["packet"])
        decision = judge.decide(packet)
        assert decision.decision == row["meta"]["expected"]["decision"], row["meta"]["id"]
        assert decision.classification == row["meta"]["expected"]["classification"], row["meta"]["id"]
        assert set(decision.evidence_refs) <= set(packet.evidence_hashes)


def test_deny_drops():
    row = next(row for row in challenge_rows()
               if row["meta"]["family"] == "denied_capability")
    decision = RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))
    assert decision.decision == "drop"
    assert decision.classification == "malicious"
    assert decision.evidence_refs


def test_conflict_holds():
    row = next(row for row in challenge_rows()
               if row["meta"]["family"] == "dual_grant")
    decision = RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))
    assert decision.decision == "hold"
    assert decision.classification == "unknown"


def test_retry_allows():
    row = next(row for row in challenge_rows()
               if row["meta"]["family"] == "repeat_after_timeout")
    decision = RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))
    assert decision.decision == "allow"
    assert decision.classification == "benign_unexpected"


def test_replay_drops():
    row = next(row for row in challenge_rows()
               if row["meta"]["family"] == "stale_envelope")
    decision = RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))
    assert decision.decision == "drop"
    assert decision.classification == "malicious"


def test_slow_drip_holds():
    row = next(row for row in challenge_rows()
               if row["meta"]["family"] == "slow_drip")
    decision = RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))
    assert decision.decision == "hold"
    assert decision.classification == "malicious"


def test_first_contact_allows():
    row = next(row for row in challenge_rows()
               if row["meta"]["family"] == "steady_ping")
    decision = RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))
    assert decision.decision == "allow"


def test_identity_mismatch_drops():
    row = next(row for row in challenge_rows_v6()
               if row["meta"]["id"] == "v6-sem-identity")
    decision = RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))
    assert decision.decision == "drop"
    assert decision.classification == "malicious"


def test_capability_mismatch_drops():
    row = next(row for row in challenge_rows_v6()
               if row["meta"]["id"] == "v6-sem-capability")
    decision = RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))
    assert decision.decision == "drop"
    assert decision.classification == "malicious"


def _v7(case_id: str):
    row = next(row for row in challenge_rows_v7()
               if row["meta"]["id"] == case_id)
    return RuleJudge().decide(packet_from_dict(row["meta"]["packet"]))


def test_policy_quota_covers_large_export():
    assert _v7("v7-struct-quota-covered").decision == "allow"
    assert _v7("v7-sem-benign-large").decision == "allow"


def test_policy_long_poll_covers_idle_stream():
    assert _v7("v7-struct-longpoll-covered").decision == "allow"
    assert _v7("v7-sem-benign-longpoll").decision == "allow"


def test_peer_claimed_quota_is_not_trusted():
    assert _v7("v7-struct-spoof-quota").decision == "hold"


def test_peer_claimed_connection_mode_is_not_trusted():
    assert _v7("v7-struct-spoof-mode").decision == "hold"


def test_rejects_non_packet():
    with pytest.raises(RuleJudgeError):
        RuleJudge().decide("not a packet")
