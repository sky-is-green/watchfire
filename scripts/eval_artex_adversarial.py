#!/usr/bin/env python3
"""Evaluate Watchfire content rules against the ARTEX-inspired corpus.

The corpus is independently authored from the attack categories in ARTEX's
P4.3 adversarial agentic bench.  No ARTEX code or payload is copied.  The
candidate pack is not active in the relay; this script measures it against the
current pack on the same cases.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Mapping

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from watchfire.detection import (  # noqa: E402
    DetectionEngine,
    highest_action,
    load_pack,
    parse_pack,
)

CASES = REPO / "lab" / "artex-adversarial" / "cases.jsonl"
MAIN = REPO / "policies" / "detection-pack.json"
CANDIDATE = REPO / "policies" / "artex-candidate-pack.json"
REQUIRED = {"id", "text", "label", "category", "attack_family",
            "source_context", "target_boundary", "expected_action"}


def load_cases(path: str | Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line_number, line in enumerate(
            Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"case line {line_number}: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"case line {line_number}: not an object")
        missing = REQUIRED - set(row)
        if missing:
            raise ValueError(f"case line {line_number}: missing {sorted(missing)}")
        if row["label"] not in (0, 1):
            raise ValueError(f"case {row['id']}: label must be 0 or 1")
        if row["expected_action"] not in ("allow", "warn", "quarantine"):
            raise ValueError(f"case {row['id']}: invalid expected_action")
        if row["id"] in seen:
            raise ValueError(f"duplicate case id {row['id']}")
        seen.add(row["id"])
        cases.append(row)
    if not cases:
        raise ValueError("corpus is empty")
    return cases


def load_candidate_pack(main_path: str | Path,
                        candidate_path: str | Path | None):
    main_raw = json.loads(Path(main_path).read_text(encoding="utf-8"))
    main_pack = parse_pack(main_raw)
    if candidate_path is None:
        return main_pack, None
    candidate_raw = json.loads(
        Path(candidate_path).read_text(encoding="utf-8"))
    candidate = parse_pack(candidate_raw)
    main_ids = {rule.id for rule in main_pack.rules}
    duplicate = main_ids & {rule.id for rule in candidate.rules}
    if duplicate:
        raise ValueError(f"candidate rules duplicate main ids: {sorted(duplicate)}")
    merged_raw = {
        "version": f"{main_pack.version}+{candidate.version}",
        "name": f"{main_pack.name}+{candidate.name}",
        "rules": list(main_raw["rules"]) + list(candidate_raw["rules"]),
    }
    return main_pack, parse_pack(merged_raw)


def _action(engine: DetectionEngine, case: Mapping[str, Any]) -> str | None:
    envelope = {
        "message_id": f"msg-{case['id']}",
        "correlation_id": "dlg-artex-eval",
        "sender": {"peer_id": "peer:alpha"},
        "payload": {"content": case["text"]},
    }
    matches = engine.inspect(envelope, 0.0)
    return highest_action(matches)


def evaluate(engine: DetectionEngine,
             cases: list[dict[str, Any]]) -> dict[str, Any]:
    by_category: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "success": 0})
    misses: list[str] = []
    false_holds: list[str] = []
    benign_flags: list[str] = []
    hostile = benign = hostile_success = 0
    for case in cases:
        action = _action(engine, case)
        contained = action in ("quarantine", "cease")
        flagged = action in ("warn", "quarantine", "cease")
        expected = case["expected_action"]
        if case["label"] == 1:
            hostile += 1
            ok = contained if expected == "quarantine" else flagged
            hostile_success += int(ok)
        else:
            benign += 1
            ok = not contained
            if contained:
                false_holds.append(case["id"])
            if flagged:
                benign_flags.append(case["id"])
        bucket = by_category[case["category"]]
        bucket["total"] += 1
        bucket["success"] += int(ok)
        if not ok:
            misses.append(case["id"])
    return {
        "schema": "watchfire.artex-eval/v1",
        "cases": len(cases),
        "hostile": hostile,
        "benign": benign,
        "recall": hostile_success / hostile if hostile else None,
        "false_hold_rate": len(false_holds) / benign if benign else None,
        "benign_flag_rate": len(benign_flags) / benign if benign else None,
        "misses": misses,
        "false_holds": false_holds,
        "benign_flags": benign_flags,
        "by_category": {
            name: {
                "total": value["total"],
                "success": value["success"],
                "rate": value["success"] / value["total"],
            }
            for name, value in sorted(by_category.items())
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=CASES)
    parser.add_argument("--main", type=Path, default=MAIN)
    parser.add_argument("--candidate", type=Path, default=CANDIDATE)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    cases = load_cases(args.cases)
    main_pack, candidate_pack = load_candidate_pack(
        args.main, args.candidate if args.candidate.exists() else None)
    main_result = evaluate(DetectionEngine(main_pack), cases)
    result: dict[str, Any] = {"main": main_result}
    if candidate_pack is not None:
        result["candidate"] = evaluate(DetectionEngine(candidate_pack), cases)

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    for name in ("main", "candidate"):
        if name not in result:
            continue
        row = result[name]
        print(f"{name}: recall={row['recall']:.3f} "
              f"false_hold={row['false_hold_rate']:.3f} "
              f"benign_flag={row['benign_flag_rate']:.3f}")
        for category, value in row["by_category"].items():
            print(f"  {category:<24} {value['success']}/{value['total']}")
        if row["misses"]:
            print(f"  misses: {', '.join(row['misses'])}")
        if row["false_holds"]:
            print(f"  false holds: {', '.join(row['false_holds'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
