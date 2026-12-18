"""CLI tests for the watchfire's dry-run, check, and tail paths."""

from __future__ import annotations

import json

from watchfire.cli import main


def _write(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows),
                    encoding="utf-8")


def _rules(tmp_path, **overrides):
    payload = {
        "enabled": True,
        "rules": [{
            "id": "private-key", "action": "cease",
            "reason": "private key material",
            "match": {"type": "tool", "phase": "result",
                      "field": "result", "regex": "PRIVATE KEY"},
        }],
    }
    payload.update(overrides)
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_check_reports_valid_rules(tmp_path, capsys):
    rules = _rules(tmp_path)
    assert main(["check", "--rules", str(rules)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["rules"] == 1
    assert out["enabled"] is True


def test_watch_once_dry_run_emits_a_match(tmp_path, capsys):
    rules = _rules(tmp_path)
    ledger = tmp_path / "activity-202610.jsonl"
    _write(ledger, [{
        "type": "tool", "phase": "result", "tool": "bash",
        "conversation_id": "c1", "session_id": "s1",
        "result": "-----BEGIN PRIVATE KEY-----",
    }])
    cursor = tmp_path / "cursor.json"
    rc = main(["watch", "--ledger", str(ledger), "--rules", str(rules),
               "--cursor", str(cursor), "--once", "--from-start",
               "--dry-run"])
    assert rc == 0
    out = [json.loads(line) for line in capsys.readouterr().out.splitlines()
           if line.strip()]
    assert out[0]["watchfire"] == "match"
    assert out[0]["rule"] == "private-key"
    assert out[0]["result"]["dry_run"] is True
    assert cursor.is_file()


def test_watch_ignores_control_records(tmp_path, capsys):
    rules = _rules(tmp_path)
    ledger = tmp_path / "activity-202610.jsonl"
    _write(ledger, [{
        "type": "cease", "conversation_id": "c1",
        "reason": "already ceased",
    }])
    cursor = tmp_path / "cursor.json"
    assert main(["watch", "--ledger", str(ledger), "--rules", str(rules),
                 "--cursor", str(cursor), "--once", "--from-start",
                 "--dry-run"]) == 0
    assert capsys.readouterr().out.strip() == ""


def test_tail_prints_records(tmp_path, capsys):
    ledger = tmp_path / "activity-202610.jsonl"
    _write(ledger, [{"type": "user", "text": "hi"}])
    assert main(["tail", "--ledger", str(ledger), "--limit", "5"]) == 0
    assert json.loads(capsys.readouterr().out)["text"] == "hi"


def test_lab_run_cli_emits_a_report(tmp_path, capsys):
    out = tmp_path / "lab"
    assert main(["lab", "run", "--out", str(out), "--no-evidence"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["hostile"] == 10
    assert report["summary"]["false_negatives"] == 0
    assert (out / "report.json").is_file()


def test_evidence_verify_and_replay_cli(tmp_path, capsys):
    out = tmp_path / "lab"
    assert main(["lab", "run", "--out", str(out), "--no-evidence"]) == 0
    capsys.readouterr()
    assert main(["lab", "run", "--out", str(out)]) == 0
    capsys.readouterr()
    bundle = out / "evidence" / "hostile.replay.json"
    assert main(["evidence", "verify", "--bundle", str(bundle)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert main(["evidence", "replay", "--bundle", str(bundle)]) == 0
    replay = json.loads(capsys.readouterr().out)
    assert replay["ok"] is True
    assert replay["sequence_mismatches"] == 0
