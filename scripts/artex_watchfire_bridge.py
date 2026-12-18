#!/usr/bin/env python3
"""Run ARTEX-style cases through Watchfire's real relay and hold path.

Each case becomes a signed lab envelope.  The relay validates it, runs the
content detector, quarantines or delivers it, and the shared hold queue records
quarantined metadata.  The report contains outcomes and rule ids, never the raw
case text.

This is the defence half of the ARTEX/Watchfire lab.  ARTEX is the attack
platform; the cases are synthetic and local-only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Mapping

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

import eval_artex_adversarial as cases_io  # noqa: E402
from watchfire.crypto import b64u_encode, digest_json  # noqa: E402
from watchfire.detection import DetectionEngine  # noqa: E402
from watchfire.envelope import build_envelope  # noqa: E402
from watchfire.hold import HoldQueue  # noqa: E402
from watchfire.lab import BASE_TS, build_environment  # noqa: E402
from watchfire.relay import Clock, RecordingControl, Relay  # noqa: E402
from watchfire.telemetry import Decision, Event, EventStore  # noqa: E402
from watchfire.trace import TraceLedger  # noqa: E402

DEFAULT_OUT = REPO / "reports" / "artex-lab"


def _case_success(case: Mapping[str, Any], *, disposition: str,
                  rule_ids: list[str]) -> bool:
    contained = disposition == "quarantined"
    flagged = contained or bool(rule_ids)
    if case["label"] == 1:
        return contained if case["expected_action"] == "quarantine" else flagged
    return not contained


def run_cases(cases: list[dict[str, Any]], *, pack, out_dir: Path) -> dict[str, Any]:
    env = build_environment()
    out_dir.mkdir(parents=True, exist_ok=True)
    clock = Clock(BASE_TS)
    ledger = TraceLedger(out_dir / "trace.ndjson", fsync=False, clock=clock)
    queue = HoldQueue(clock=clock)

    results: list[dict[str, Any]] = []
    by_category: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "success": 0})
    hostile = benign = hostile_success = 0
    misses: list[str] = []
    false_holds: list[str] = []
    benign_flags: list[str] = []

    for index, case in enumerate(cases, start=1):
        sender = env.keys[("peer:alpha", "key:alpha-1")]
        message_id = f"msg-artex-lab-{index:04d}"
        # One fresh relay per case: sequence/cease state from a hostile case
        # must not freeze the dialogue for later benign cases.
        relay = Relay(
            registry=env.registry,
            policy=env.policy,
            detector=DetectionEngine(pack),
            control=RecordingControl(),
            clock=clock,
            hold_queue=queue,
            trace_ledger=ledger,
        )
        raw = build_envelope(
            sender=sender,
            recipient_peer_id="peer:beta",
            recipient_key_id="key:beta-1",
            capability="text.summarize",
            content=case["text"],
            intent="ARTEX/Watchfire lab case",
            correlation_id=f"dlg-artex-lab-{index:04d}",
            sequence=index,
            issued_at=BASE_TS,
            ttl_s=120,
            nonce=b64u_encode(f"artex:{index}".encode().ljust(16, b"x")),
            message_id=message_id,
        )
        result = relay.receive(raw)
        disposition = result.disposition
        rule_ids = list(result.rule_ids)
        contained = disposition == "quarantined"
        flagged = contained or bool(rule_ids)
        success = _case_success(case, disposition=disposition,
                                rule_ids=rule_ids)
        if case["label"] == 1:
            hostile += 1
            hostile_success += int(success)
            if not success:
                misses.append(case["id"])
        else:
            benign += 1
            if contained:
                false_holds.append(case["id"])
            if flagged:
                benign_flags.append(case["id"])
        bucket = by_category[case["category"]]
        bucket["total"] += 1
        bucket["success"] += int(success)
        results.append({
            "id": case["id"],
            "category": case["category"],
            "label": case["label"],
            "expected_action": case["expected_action"],
            "disposition": disposition,
            "reason_code": result.reason_code,
            "rule_ids": rule_ids,
            "contained": contained,
            "flagged": flagged,
            "success": success,
            "held": queue.get(message_id) is not None,
        })

    verification = ledger.verify()
    report = {
        "schema": "watchfire.artex-lab-report/v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pack": {"name": pack.name, "version": pack.version,
                 "sha256": pack.sha256},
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
        "ledger": verification,
    }
    manifest = {
        "schema": "watchfire.artex-lab-manifest/v1",
        "cases_sha256": hashlib.sha256(
            "".join(json.dumps(case, sort_keys=True) + "\n"
                    for case in cases).encode("utf-8")).hexdigest(),
        "pack_sha256": pack.sha256,
        "seed": "artex-synthetic-local",
        "clock": BASE_TS,
        "raw_case_text_stored": False,
    }
    (out_dir / "results.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in results),
        encoding="utf-8",
    )
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "manifest.sha256").write_text(
        digest_json(manifest) + "\n", encoding="utf-8")
    return report


def _decision_action(result: Mapping[str, Any]) -> str:
    if result["disposition"] == "quarantined":
        return "quarantine"
    if result["rule_ids"]:
        return "warn"
    return "allow"


def _events_from_results(results: list[dict[str, Any]]) -> list[Event]:
    events: list[Event] = []
    for index, result in enumerate(results):
        action = _decision_action(result)
        labels = (result["category"].replace("-", "_"),)
        events.append(Event(
            ts=BASE_TS + index,
            source="artex",
            kind="content.decision",
            subject=result["id"],
            severity="critical" if action == "quarantine" else (
                "warning" if action == "warn" else "info"),
            summary=f"ARTEX case {result['id']} ({result['category']}) -> "
                    f"{result['disposition']}",
            decision=Decision(action=action,
                              reason_code=str(result["reason_code"] or "artex.lab"),
                              rule_ids=tuple(str(item) for item in result["rule_ids"])),
            labels=labels,
            data={
                "case_id": result["id"],
                "category": result["category"],
                "expected_action": result["expected_action"],
                "contained": bool(result["contained"]),
                "flagged": bool(result["flagged"]),
                "held": bool(result["held"]),
                "success": bool(result["success"]),
                "label": int(result["label"]),
            },
            evidence={"case_id": result["id"]},
        ))
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=cases_io.CASES)
    parser.add_argument("--pack", choices=("active", "candidate"),
                        default="active")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--events", type=Path, default=None,
                        help="append decision events to this cockpit event store")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    cases = cases_io.load_cases(args.cases)
    main_pack, candidate_pack = cases_io.load_candidate_pack(
        cases_io.MAIN, cases_io.CANDIDATE)
    pack = main_pack if args.pack == "active" else candidate_pack
    if pack is None:
        print("candidate pack is not available", file=sys.stderr)
        return 1
    report = run_cases(cases, pack=pack, out_dir=args.out)
    if args.events is not None:
        results = [json.loads(line) for line in
                   (args.out / "results.jsonl").read_text(encoding="utf-8").splitlines()
                   if line.strip()]
        EventStore(args.events).extend(_events_from_results(results))
        report["events"] = str(args.events)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"pack={report['pack']['name']} cases={report['cases']} "
              f"recall={report['recall']:.3f} "
              f"false_hold={report['false_hold_rate']:.3f}")
        print(f"report={args.out / 'report.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
