"""Tests for the CLI status, doctor, rules-init, and judge commands."""

from __future__ import annotations

import json
from pathlib import Path

from watchfire import cli
from watchfire.judge import ACTIONS, JudgeDecision

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "examples/rules.example.json"
PACKET = REPO / "tests" / "fixtures" / "packet.json"


def test_status_json(capsys):
    assert cli.main(["status", "--json", "--rules", str(RULES)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "watchfire.status/v1"
    assert payload["rules"]["ok"] is True
    assert payload["rules"]["rules"] == 5
    assert payload["judge"]["selected"] == "structured-rule-judge"


def test_doctor_json(capsys):
    assert cli.main(["doctor", "--json", "--rules", str(RULES)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    names = {item["name"] for item in payload["checks"]}
    assert {"python", "rules", "rule judge", "text sensor"} <= names


def test_rules_init(tmp_path, capsys):
    target = tmp_path / "rules.json"
    assert cli.main(["rules", "init", "--path", str(target)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["created"] is True
    data = json.loads(target.read_text())
    assert data["enabled"] is False
    assert len(data["rules"]) == 5


def test_rules_init_refuses_overwrite(tmp_path, capsys):
    target = tmp_path / "rules.json"
    target.write_text("{}")
    assert cli.main(["rules", "init", "--path", str(target)]) == 1
    assert "exists" in capsys.readouterr().err


def test_judge_rule_packet(tmp_path, capsys):
    packet_path = tmp_path / "packet.json"
    packet_path.write_text(PACKET.read_text())
    assert cli.main(["judge", "--packet", str(packet_path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["judge"] == "structured-rule-judge"
    decision = payload["decision"]
    assert decision["decision"] in ACTIONS
    assert decision["classification"] in (
        "user_activity", "benign_unexpected", "malicious", "unknown")
    packet = json.loads(PACKET.read_text())["meta"]["packet"]
    assert set(decision["evidence_refs"]) <= set(packet["evidence_hashes"])


def test_judge_linear_packet(tmp_path, capsys):
    packet_path = tmp_path / "packet.json"
    packet_path.write_text(PACKET.read_text())
    assert cli.main(["judge", "--packet", str(packet_path),
                     "--judge", "linear"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["judge"] == "linear-fast-judge"
    assert isinstance(payload["decision"], dict)
