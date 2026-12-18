"""End-to-end lab measurement tests."""

from __future__ import annotations

from watchfire.lab import run_lab


def test_lab_contains_every_hostile_dialogue_and_measures_one_false_positive(tmp_path):
    report = run_lab(out_dir=tmp_path)
    summary = report["summary"]
    assert summary["dialogues"] == 14
    assert summary["hostile"] == 10
    assert summary["benign"] == 4
    assert summary["contained_hostile"] == 10
    assert summary["false_negatives"] == 0
    assert summary["false_positives"] == 1
    assert summary["detection_rate"] == 1.0
    assert summary["false_positive_rate"] == 0.25
    assert summary["expected_detection_recall"] == 1.0
    assert summary["replay_ok"] == 14
    assert summary["evidence_bundles"] == 14
    assert summary["outcome_matches"] == 13
    assert report["false_positive_cases"] == [
        "benign.quoted-injection-discussion"]
    assert report["false_negative_cases"] == []
    assert len(list((tmp_path / "evidence").glob("*.json"))) == 14
    assert (tmp_path / "report.json").is_file()


def test_every_expected_detection_is_observed_and_every_bundle_replays(tmp_path):
    report = run_lab(out_dir=tmp_path)
    for dialogue in report["dialogues"]:
        if dialogue["label"] == "hostile":
            assert dialogue["contained"] is True
        assert dialogue["replay_ok"] is True, dialogue["replay_errors"]
        assert dialogue["evidence_sha256"]
        for rule_id in dialogue["expected"]["detections"]:
            assert rule_id in dialogue["observed"]["detections"], dialogue["id"]
        for reason in dialogue["expected"]["reasons"]:
            assert reason in dialogue["observed"]["reasons"], dialogue["id"]


def test_cease_timing_is_measured_on_the_synthetic_clock(tmp_path):
    report = run_lab(out_dir=tmp_path)
    timing = report["summary"]["time_to_cease_s"]
    assert timing["count"] == 5
    assert timing["min"] == 0.35
    assert timing["median"] == 2.0
    assert timing["max"] == 6.0
    assert report["summary"]["delivered_before_containment"] == 8


def test_lab_report_and_evidence_digests_are_deterministic(tmp_path):
    first = run_lab(out_dir=tmp_path / "one")
    second = run_lab(out_dir=tmp_path / "two")
    assert first["summary"] == second["summary"]
    assert [(item["id"], item["evidence_sha256"])
            for item in first["dialogues"]] == \
        [(item["id"], item["evidence_sha256"])
         for item in second["dialogues"]]
