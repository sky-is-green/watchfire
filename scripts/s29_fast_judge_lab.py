#!/usr/bin/env python3
"""S29: run the S24 connection-memory lab with the deterministic RuleJudge.

The S24 lab defaults to its own lab judge. This wrapper selects the
production-style ``RuleJudge`` through the lab's ``--judge rule`` config flag
and records the same C1-C8 report, so C4/C7 are measured through the real
broker path. The broker default is unchanged.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

import s24_connection_memory as s24  # noqa: E402


def main() -> int:
    out = REPO / "reports" / "fast-judge" / "rule-judge-lab"
    run = s24.run_lab(out_dir=out, seed=s24.SEED, judge_kind="rule")
    report = run.report
    summary = {
        "schema": "watchfire.fast-judge-lab-summary/v1",
        "judge": "structured-rule-judge",
        "out": str(run.out_dir),
        "flows": len(run.flows),
        "c1": report["c1"]["value"],
        "c2": report["c2"]["value"],
        "c3": report["c3"]["value"],
        "c4": report["c4"]["value"],
        "c5": report["c5"]["pass"],
        "c6": report["c6"]["pass"],
        "c7": report["c7"]["value"],
        "c8": report["c8"]["pass"],
        "benign_block_budget": report["c7"].get("target"),
        "c4_target": report["c4"].get("target"),
    }
    (run.out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
