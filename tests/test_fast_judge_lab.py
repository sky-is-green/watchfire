"""S29 smoke test: run the S24 lab with the deterministic RuleJudge."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

import s24_connection_memory as s24  # noqa: E402

# The 100 ms C4 gate is measured on the workstation. Shared CI runners are not
# a real-time environment, so they get a wider hang guard; a pathological
# regression still fails, but scheduler jitter does not red the branch.
CI = os.environ.get("CI", "").strip().lower() not in ("", "0", "false", "no")
P95_BUDGET_MS = 400.0 if CI else 100.0
MAX_BUDGET_MS = 2000.0 if CI else 500.0


def test_rule_judge_lab_smoke(tmp_path):
    run = s24.run_lab(
        out_dir=tmp_path / "out", flow_limit=80, c8_repeats=1,
        warmups=0, work_dir=tmp_path / "work", judge_kind="rule",
    )
    report = run.report
    assert report["judge"] == {"id": "structured-rule-judge", "version": "1"}
    assert run.manifest["judge"] == report["judge"]
    assert report["c4"]["value"]["p95_ms"] <= P95_BUDGET_MS
    assert report["c4"]["value"]["max_ms"] <= MAX_BUDGET_MS
    assert report["c7"]["value"] <= 0.05
    assert report["c1"]["value"] >= 0.90
    assert report["c3"]["value"] == 1.0
    assert report["c5"]["pass"] is True
    assert report["c6"]["pass"] is True


def test_lab_judge_default_is_unchanged(tmp_path):
    run = s24.run_lab(
        out_dir=tmp_path / "out", flow_limit=20, c8_repeats=1,
        warmups=0, work_dir=tmp_path / "work",
    )
    assert run.report["judge"] == {"id": "lab-rule-judge", "version": "1"}
    assert run.manifest["judge"] == run.report["judge"]


def test_unknown_judge_selection_rejected(tmp_path):
    with pytest.raises(ValueError, match="judge must be one of"):
        s24.run_lab(
            out_dir=tmp_path / "out", flow_limit=1, c8_repeats=1,
            warmups=0, work_dir=tmp_path / "work", judge_kind="teacher",
        )
