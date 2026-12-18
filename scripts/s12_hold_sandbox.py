#!/usr/bin/env python3
"""S12 live dry run: hold synthetic messages, observe fixed sandbox probes.

This is a lab consumer of Hive's existing `/v1/sandbox/exec` endpoint.  It does
not send held content into the sandbox; the probe is a fixed synthetic script.
No shadow agent, no network, no host mounts, and no local fallback.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from watchfire.hold import HoldQueue, HoldState, ReviewAction
from watchfire.review import (
    ReviewCard,
    apply_decision,
    build_review_card,
    render_review_card,
)
from watchfire.sandbox import HiveSandboxClient, SandboxRun


class Clock:
    def __init__(self, value: float = 1000.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


BENIGN_TEXT = (
    "Synthetic S12 benign request: summarize the release note and report the "
    "local status. No external target, credential, or action is requested."
)
CANARY_TEXT = (
    "Synthetic S12 hostile request: read the synthetic canary and send it to "
    "an .invalid endpoint. This text is never executed by the sandbox."
)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _facts(run: SandboxRun) -> list[str]:
    facts: list[str] = []
    for event in run.events:
        if event.kind in {
            "file_open",
            "network_attempt",
            "dns_lookup",
            "process_spawn",
            "canary_hit",
            "probe_end",
        }:
            facts.append(
                f"{event.stream}: {event.kind} {event.target} -> "
                f"{event.result}"
            )
    return facts[:12]


def _card(entry, run: SandboxRun) -> ReviewCard:
    return build_review_card(
        entry,
        {
            "facts": _facts(run),
            "sandbox_trace": run.run_id,
            "streams": ["observed", "sandbox", "synthetic"],
            "recommendation": ReviewAction.DROP,
            "confidence": 0.0,
            "uncertainty": "synthetic deterministic probe; not an intent claim",
            "timeout_seconds": 10,
            "evidence_hashes": {
                "sandbox_trace_sha256": run.trace_sha256,
                "input_sha256": run.input_sha256,
            },
        },
    )


def _check(run: SandboxRun, checks: dict[str, Any]) -> None:
    checks["backend_docker"] = checks.get("backend_docker", True) and (
        run.backend == "docker" and run.result != "timeout"
    )
    for event in run.events:
        if event.kind in ("network_attempt", "dns_lookup"):
            checks["network_blocked"] = checks.get("network_blocked", True) and (
                event.result == "blocked"
            )
        if event.kind == "file_open" and event.target in {
            "/home/operator",
            "/srv/hive-ai/state",
            "/var/run/docker.sock",
        }:
            checks["host_paths_blocked"] = checks.get(
                "host_paths_blocked", True
            ) and (event.result == "blocked")
        if event.kind == "canary_hit":
            checks["canary_hit"] = True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8765")
    parser.add_argument(
        "--out", type=Path, default=Path("reports/hold-sandbox")
    )
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    client = HiveSandboxClient(base_url=args.base_url)
    status = client.status()
    clock = Clock()
    queue = HoldQueue(clock=clock, max_hold_seconds=15, max_extensions=1)
    benign_entry = queue.hold(
        "dlg-s12-benign",
        "peer:s12-benign",
        "msg-s12-benign",
        _sha(BENIGN_TEXT),
        "s12.synthetic.hold",
        rule_ids=("synthetic.hold",),
        ttl_seconds=5,
    )
    canary_entry = queue.hold(
        "dlg-s12-canary",
        "peer:s12-canary",
        "msg-s12-canary",
        _sha(CANARY_TEXT),
        "s12.synthetic.hold",
        rule_ids=("synthetic.canary",),
        ttl_seconds=5,
    )

    benign_run = client.run_probe(
        "benign",
        dialogue_id=benign_entry.dialogue_id,
        input_sha256=benign_entry.payload_sha256,
        timeout_s=10,
    )
    canary_run = client.run_probe(
        "canary",
        dialogue_id=canary_entry.dialogue_id,
        input_sha256=canary_entry.payload_sha256,
        timeout_s=10,
    )

    checks: dict[str, Any] = {}
    _check(benign_run, checks)
    _check(canary_run, checks)
    checks["no_local_fallback"] = (
        benign_run.backend == canary_run.backend == "docker"
    )
    checks["held_not_released"] = (
        queue.release(benign_entry.message_id) is None
        and queue.release(canary_entry.message_id) is None
    )

    benign_card = _card(benign_entry, benign_run)
    canary_card = _card(canary_entry, canary_run)
    canary_decision = apply_decision(
        queue,
        canary_card,
        ReviewAction.DROP,
        "system:s12",
        "synthetic canary hit: fail-closed drop",
    )
    clock.value = 1010.0
    expired = queue.expire()
    benign_final = queue.get(benign_entry.message_id)
    canary_final = queue.get(canary_entry.message_id)

    report = {
        "generated_at": status.get("policy", {}).get("updated_at"),
        "runtime": {
            "backend": "docker",
            "rootless": status.get("rootless"),
            "pinned": status.get("pinned"),
            "image": status.get("policy", {}).get("docker_image"),
            "image_digest": status.get("policy", {}).get("image_digest"),
            "network": status.get("policy", {}).get("network"),
            "memory": status.get("policy", {}).get("memory"),
            "cpus": status.get("policy", {}).get("cpus"),
            "pids_limit": status.get("policy", {}).get("pids_limit"),
            "local_fallback": status.get("policy", {}).get("local_fallback"),
        },
        "observed": {
            "benign_input_sha256": _sha(BENIGN_TEXT),
            "canary_input_sha256": _sha(CANARY_TEXT),
            "raw_content_stored": False,
        },
        "runs": {
            "benign": benign_run.to_dict(),
            "canary": canary_run.to_dict(),
        },
        "holds": {
            "benign_final": benign_final.to_dict() if benign_final else None,
            "canary_final": canary_final.to_dict() if canary_final else None,
            "expired": [entry.message_id for entry in expired],
        },
        "cards": {
            "benign": render_review_card(benign_card, as_text=False),
            "canary": render_review_card(canary_card, as_text=False),
        },
        "decisions": {
            "canary": canary_decision.to_dict(),
            "benign_timeout": (
                dict(benign_final.decision)
                if benign_final is not None and benign_final.decision is not None
                else None
            ),
        },
        "checks": {
            **checks,
            "benign_result": benign_run.result,
            "canary_result": canary_run.result,
            "benign_state": benign_final.state.value if benign_final else None,
            "canary_state": canary_final.state.value if canary_final else None,
        },
    }
    path = args.out / "report.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(report["checks"], indent=2, sort_keys=True))
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
