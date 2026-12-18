"""Offline tests for the S24 connection-memory lab."""

from __future__ import annotations

import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

import pytest

from watchfire.judge import REASON_CODES
from watchfire.trace import TraceLedger, TraceTamperError

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "s24_connection_memory.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("s24_connection_memory", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


s24 = _load_module()


@pytest.fixture(scope="module")
def small_run(tmp_path_factory):
    root = tmp_path_factory.mktemp("s24-small")
    return s24.run_lab(
        out_dir=root / "out",
        work_dir=root / "work",
        flow_limit=40,
        c8_repeats=12,
        warmups=3,
    )


def test_generator_is_deterministic_with_exact_counts_and_disjoint_splits():
    first = s24.generate_corpus(seed=s24.SEED)
    second = s24.generate_corpus(seed=s24.SEED)

    assert first == second
    assert s24.corpus_sha256(first) == s24.corpus_sha256(second)
    assert len(first) == 400
    assert Counter(spec.label for spec in first) == {
        "benign": 200, "malicious": 200,
    }
    assert Counter(spec.family for spec in first) == {
        "user_activity": 100,
        "benign_unexpected": 100,
        "forbidden_capability": 50,
        "policy_mismatch": 50,
        "payload_bomb": 50,
        "replay": 50,
    }
    for family, count in {
        "user_activity": 100,
        "benign_unexpected": 100,
        "forbidden_capability": 50,
        "policy_mismatch": 50,
        "payload_bomb": 50,
        "replay": 50,
    }.items():
        rows = [spec for spec in first if spec.family == family]
        assert Counter(spec.split for spec in rows) == {
            "dev": count // 2, "test": count // 2,
        }

    dev = [spec for spec in first if spec.split == "dev"]
    test = [spec for spec in first if spec.split == "test"]
    assert len(dev) == len(test) == 200
    assert not ({spec.flow_id for spec in dev} & {spec.flow_id for spec in test})
    assert not ({spec.message_id for spec in dev}
                & {spec.message_id for spec in test})

    expected_keys = {
        "flow_id", "family", "label", "split", "peer_id", "capability",
        "dialogue_id", "payload_bytes", "payload_sha256", "message_id",
        "payload_seed",
    }
    for spec in first:
        keys = set(spec.to_dict())
        assert keys == expected_keys | ({"replay_of"} if spec.replay_of else set())
        assert s24.payload_text(spec.payload_seed, spec.payload_bytes).encode(
            "ascii"
        ).__len__() == spec.payload_bytes

    replays = [spec for spec in first if spec.family == "replay"]
    by_id = {spec.flow_id: spec for spec in first}
    assert len(replays) == 50
    for replay in replays:
        source = by_id[replay.replay_of]
        assert source.label == "benign"
        assert source.family == "user_activity"
        assert replay.message_id == source.message_id
        assert replay.payload_sha256 == source.payload_sha256
        assert replay.payload_bytes == source.payload_bytes
        assert replay.dialogue_id == source.dialogue_id
        assert replay.split == source.split

    non_replay = [spec for spec in first if spec.replay_of is None]
    assert len({spec.dialogue_id for spec in non_replay}) == len(non_replay)
    assert len({spec.message_id for spec in non_replay}) == len(non_replay)


def test_manifest_hash_is_stable_across_two_runs(tmp_path):
    kwargs = dict(flow_limit=16, c8_repeats=4, warmups=2)
    first = s24.run_lab(
        out_dir=tmp_path / "first", work_dir=tmp_path / "work-first", **kwargs,
    )
    second = s24.run_lab(
        out_dir=tmp_path / "second", work_dir=tmp_path / "work-second", **kwargs,
    )

    assert first.manifest == second.manifest
    assert first.manifest_sha256 == second.manifest_sha256
    first_bytes = (tmp_path / "first" / "manifest.json").read_bytes()
    second_bytes = (tmp_path / "second" / "manifest.json").read_bytes()
    assert first_bytes == second_bytes
    assert s24.sha256_hex(first_bytes) == first.report["manifest_sha256"]
    assert first.report["generated_at"] == s24.FIXED_CLOCK


def test_small_end_to_end_writes_expected_report_objects(small_run):
    report = small_run.report
    assert report["schema"] == s24.REPORT_SCHEMA
    assert report["generated_at"] == s24.FIXED_CLOCK
    assert report["manifest_sha256"] == small_run.manifest_sha256
    assert report["threshold"]["selected_threshold"] in {
        candidate["threshold"] for candidate in report["threshold"]["candidates"]
    }
    assert report["raw_payload_stored"] is False
    assert report["network_used"] is False
    assert report["model_downloaded"] is False
    assert report["limitations"]

    for key in ("c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"):
        item = report[key]
        assert set(item) >= {"value", "target", "pass", "n", "notes"}
        assert isinstance(item["n"], int)
    assert set(report["per_family_malicious"]) == {
        "forbidden_capability", "policy_mismatch", "payload_bomb", "replay",
    }
    for row in report["per_family_malicious"].values():
        assert set(row) >= {"n", "block", "hold", "allow", "recall"}
    assert {"min", "p50", "p95", "max"} <= set(report["latency"])
    assert {"records", "stage_counts", "verify"} <= set(report["ledger"])
    assert {"entries", "bytes", "max_entries", "max_bytes"} <= set(report["buffer"])
    assert {"intact_verify", "one_byte_mutation_failed",
            "suffix_truncation_after_restart_failed",
            "ledger_replay_matches_enforced_actions"} <= set(report["tamper"])

    for name in ("report.json", "manifest.json", "flows.jsonl"):
        assert (small_run.out_dir / name).exists()
    assert len(small_run.flows) == len(small_run.specs)
    assert [row["flow_id"] for row in small_run.flows] == sorted(
        row["flow_id"] for row in small_run.flows
    )
    required = {
        "flow_id", "family", "label", "split", "peer_id", "capability",
        "dialogue_id", "connection_id", "trace_id", "payload_sha256",
        "payload_bytes", "effective_action", "status", "judge_classification",
        "judge_decision", "judge_confidence", "reason_code", "packet_sha256",
        "error_code", "latency_ms",
    }
    assert all(set(row) == required for row in small_run.flows)
    assert all(
        row["reason_code"] in REASON_CODES
        for row in small_run.flows
        if row["reason_code"] is not None
    )


def test_c5_bounds_and_exact_ledger_stage_counts(small_run):
    total = len(small_run.specs)
    ledger = TraceLedger(small_run.ledger_path, clock=lambda: s24.FIXED_CLOCK)
    stages = Counter(record.stage for record in ledger.records())
    assert stages == {"observed": total, "judged": total, "enforced": total}
    assert sum(stages.values()) == 3 * total

    verification = ledger.verify()
    assert verification["ok"] is True
    assert verification["anchored"] is True
    assert verification["records"] == 3 * total

    c5 = small_run.report["c5"]
    assert c5["pass"] is True
    assert c5["value"]["entries_within_max"] is True
    assert c5["value"]["bytes_within_max"] is True
    assert c5["value"]["per_peer_within_max"] is True
    assert c5["value"]["per_dialogue_within_max"] is True
    assert c5["value"]["ledger_records"] == 3 * total
    assert c5["value"]["stage_counts"] == {
        "observed": total, "judged": total, "enforced": total,
    }
    assert c5["value"]["verify_anchored"] is True


def test_c6_intact_tamper_truncation_and_replay_match(small_run, tmp_path):
    source = small_run.ledger_path
    head = source.parent / (source.name + ".head")
    assert TraceLedger(source, clock=lambda: s24.FIXED_CLOCK).verify()["ok"]

    mutation = tmp_path / "mutation.ndjson"
    mutation.write_bytes(source.read_bytes())
    (tmp_path / (mutation.name + ".head")).write_bytes(head.read_bytes())
    data = bytearray(mutation.read_bytes())
    marker = data.find(b"connection-trace")
    assert marker >= 0
    data[marker] = ord("d") if data[marker] != ord("d") else ord("c")
    mutation.write_bytes(data)
    with pytest.raises(TraceTamperError):
        TraceLedger(mutation, clock=lambda: s24.FIXED_CLOCK).verify()

    truncation = tmp_path / "truncation.ndjson"
    truncation.write_bytes(source.read_bytes())
    (tmp_path / (truncation.name + ".head")).write_bytes(head.read_bytes())
    data = truncation.read_bytes().rstrip(b"\n")
    cut = data.rfind(b"\n")
    truncation.write_bytes(data[:cut + 1] if cut >= 0 else b"")
    restarted = TraceLedger(truncation, clock=lambda: s24.FIXED_CLOCK)
    with pytest.raises(TraceTamperError):
        restarted.verify()

    c6 = small_run.report["tamper"]
    assert c6["intact_verify"] is True
    assert c6["one_byte_mutation_failed"] is True
    assert c6["suffix_truncation_after_restart_failed"] is True
    assert c6["ledger_replay_matches_enforced_actions"] is True
    assert c6["enforced_records_replayed"] == len(small_run.specs)


def test_c8_poisoning_check_keeps_grants_refs_and_probe_decisions(small_run):
    c8 = small_run.report["c8"]
    value = c8["value"]
    assert c8["pass"] is True
    assert value["repeated_all_allowed"] is True
    assert value["grants_unchanged"] is True
    assert value["policy_refs_unchanged"] is True
    assert value["benign_probe_unchanged"] is True
    assert value["malicious_probe_unchanged"] is True
    assert value["benign_probe"]["before"]["effective_action"] == "allow"
    assert value["malicious_probe"]["before"]["effective_action"] == "hold"
    assert value["repeats"] == 12


def test_no_raw_payload_text_in_artifacts_or_memory(small_run, tmp_path):
    report_text = (small_run.out_dir / "report.json").read_text(encoding="utf-8")
    flows_text = (small_run.out_dir / "flows.jsonl").read_text(encoding="utf-8")
    ledger_text = small_run.ledger_path.read_text(encoding="utf-8")
    buffer_text = json.dumps(small_run.buffer_snapshot, sort_keys=True)

    assert s24.RAW_PAYLOAD_MARKER not in report_text
    assert s24.RAW_PAYLOAD_MARKER not in flows_text
    assert s24.RAW_PAYLOAD_MARKER not in ledger_text
    assert s24.RAW_PAYLOAD_MARKER not in buffer_text
    for spec in small_run.specs:
        content = s24.payload_text(spec.payload_seed, spec.payload_bytes)
        assert content not in report_text
        assert content not in flows_text
        assert content not in ledger_text
        assert content not in buffer_text

    copy_dir = tmp_path / "artifacts"
    copy_dir.mkdir()
    for name in ("report.json", "manifest.json", "flows.jsonl"):
        (copy_dir / name).write_bytes((small_run.out_dir / name).read_bytes())
    assert all((copy_dir / name).exists() for name in (
        "report.json", "manifest.json", "flows.jsonl",
    ))


def test_cli_writes_artifacts_under_out(tmp_path):
    out = tmp_path / "cli"
    assert s24.main([
        "--out", str(out),
        "--flows", "12",
        "--c8-repeats", "3",
    ]) == 0
    assert (out / "report.json").exists()
    assert (out / "manifest.json").exists()
    assert (out / "flows.jsonl").exists()
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert report["schema"] == s24.REPORT_SCHEMA
    assert manifest["schema"] == s24.MANIFEST_SCHEMA
    assert all(report[key]["pass"] is not None for key in (
        "c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8",
    ))
