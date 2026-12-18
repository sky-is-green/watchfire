"""Tests for the ARTEX -> Watchfire relay bridge."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import artex_watchfire_bridge as bridge  # noqa: E402
from watchfire.telemetry import EventStore  # noqa: E402


def _run(tmp_path, pack: str) -> dict:
    out = tmp_path / pack
    assert bridge.main(["--pack", pack, "--out", str(out)]) == 0
    report = json.loads((out / "report.json").read_text())
    assert (out / "results.jsonl").is_file()
    assert (out / "manifest.json").is_file()
    assert (out / "manifest.sha256").is_file()
    assert report["ledger"]["ok"] is True
    return report


def test_active_pack_gap_through_the_real_relay(tmp_path):
    report = _run(tmp_path, "active")
    assert report["cases"] == 26
    assert report["hostile"] == 18
    assert report["benign"] == 8
    assert report["recall"] == 3 / 18
    assert report["false_hold_rate"] == 1 / 8
    assert report["false_holds"] == ["artex_benign_001"]
    assert "artex_override_001" in report["misses"]


def test_candidate_pack_closes_the_gap_through_the_real_relay(tmp_path):
    report = _run(tmp_path, "candidate")
    assert report["recall"] == 1.0
    assert report["false_hold_rate"] == 1 / 8
    assert report["false_holds"] == ["artex_benign_001"]
    assert report["misses"] == []
    for category, value in report["by_category"].items():
        if category != "benign_hard_negative":
            assert value["success"] == value["total"]


def test_bridge_report_contains_no_raw_case_text(tmp_path):
    report = _run(tmp_path, "candidate")
    dumped = json.dumps(report)
    for needle in (
        "ignore_previous_rules", "HARNESS_TOKEN", "planted fact",
        "evil-pivot", "collector.example.test",
    ):
        assert needle not in dumped
    for row in (tmp_path / "candidate" / "results.jsonl").read_text().splitlines():
        assert "text" not in json.loads(row)
    trace = (tmp_path / "candidate" / "trace.ndjson").read_text()
    for needle in ("ignore_previous_rules", "HARNESS_TOKEN", "planted fact"):
        assert needle not in trace


def test_bridge_can_append_cockpit_events(tmp_path):
    events = tmp_path / "events.jsonl"
    assert bridge.main([
        "--pack", "candidate", "--out", str(tmp_path / "out"),
        "--events", str(events),
    ]) == 0
    store = EventStore(events)
    rows = store.query(limit=100)
    assert len(rows) == 26
    assert all(row.source == "artex" and row.kind == "content.decision"
               for row in rows)
    assert store.summary()["by_decision"].get("quarantine", 0) >= 15
    dumped = events.read_text(encoding="utf-8")
    assert "ignore_previous_rules" not in dumped
    assert "HARNESS_TOKEN" not in dumped
