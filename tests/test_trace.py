"""Tests for the append-only connection trace ledger."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from watchfire.crypto import canonical_json, digest_json
from watchfire.trace import (
    GENESIS_SHA256,
    TraceLedger,
    TraceTamperError,
    TraceValidationError,
)

NOW = "2026-10-28T00:00:00Z"
ACTOR = {"type": "watcher", "id": "watcher:test", "version": "1"}
DECISION = {"action": "allow", "reason_code": "policy.test", "policy_refs": []}


def add(ledger: TraceLedger, index: int, **kwargs):
    return ledger.append(
        stage=("observed", "encoded", "enforced")[index % 3],
        trace_id=f"trace-{index}",
        connection_id=f"connection-{index % 2}",
        dialogue_id=f"dialogue-{index % 3}",
        actor=ACTOR,
        facts={"peer_id": f"peer-{index}"},
        inference={"labels": ["unknown"], "confidence": 0.5,
                   "evidence_spans": []},
        decision=DECISION,
        ts=NOW,
        **kwargs,
    )


def _rewrite(path, records):
    path.write_bytes(b"".join(canonical_json(record) + b"\n" for record in records))


def test_appends_records_with_genesis_linkage_hashes_and_head(tmp_path):
    ledger = TraceLedger(tmp_path / "nested" / "trace.ndjson", clock=lambda: NOW)
    first, second, third = [add(ledger, index) for index in range(3)]

    assert first.prev_sha256 == GENESIS_SHA256
    assert second.prev_sha256 == first.record_sha256
    assert third.prev_sha256 == second.record_sha256
    for record in (first, second, third):
        body = record.to_dict()
        assert body["record_sha256"] == digest_json(
            {key: value for key, value in body.items() if key != "record_sha256"}
        )
    assert ledger.head() == third.record_sha256
    assert ledger.verify() == {
        "ok": True,
        "records": 3,
        "head": third.record_sha256,
        "traces": 3,
        "connections": 2,
        "anchored": True,
    }
    assert len(list(ledger.records())) == 3
    assert (tmp_path / "nested" / "trace.ndjson").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("damage", ["field", "delete", "reorder", "wrong-prev"])
def test_verify_detects_tampering_and_chain_breaks(tmp_path, damage):
    path = tmp_path / f"{damage}.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    original = [add(ledger, index).to_dict() for index in range(3)]
    changed = json.loads(json.dumps(original))

    if damage == "field":
        changed[1]["dialogue_id"] = "changed"
        _rewrite(path, changed)
    elif damage == "delete":
        _rewrite(path, [changed[0], changed[2]])
    elif damage == "reorder":
        _rewrite(path, [changed[1], changed[0], changed[2]])
    else:
        changed[1]["prev_sha256"] = "f" * 64
        changed[1]["record_sha256"] = digest_json(
            {key: value for key, value in changed[1].items()
             if key != "record_sha256"}
        )
        _rewrite(path, changed)

    with pytest.raises(TraceTamperError, match="line"):
        ledger.verify()


def test_rejects_non_watcher_writer(tmp_path):
    with pytest.raises(TraceValidationError, match="writer"):
        TraceLedger(tmp_path / "trace.ndjson", writer="judge")


@pytest.mark.parametrize(
    "updates,match",
    [
        ({"stage": "invented"}, "stage"),
        ({"actor": {"type": "model", "id": "m", "version": "1"}},
         "actor.type"),
        ({"decision": {"action": "execute", "reason_code": "x",
                        "policy_refs": []}}, "decision.action"),
        ({"inference": {"labels": [], "confidence": 0.5,
                         "evidence_spans": [], "classification": "hostile"}},
         "classification"),
    ],
)
def test_rejects_unknown_enum_values(tmp_path, updates, match):
    args = {
        "stage": "observed",
        "trace_id": "trace",
        "connection_id": "connection",
        "dialogue_id": "dialogue",
        "actor": ACTOR,
        "facts": {},
        "inference": {"labels": [], "confidence": 0.5,
                      "evidence_spans": []},
        "decision": DECISION,
        "ts": NOW,
    }
    args.update(updates)
    with pytest.raises(TraceValidationError, match=match):
        TraceLedger(tmp_path / "trace.ndjson").append(**args)


@pytest.mark.parametrize(
    "facts",
    [
        {"text": "raw content"},
        {"metadata": [{"nested": {"raw": "payload"}}]},
        {"CONTENT": "case insensitive"},
    ],
)
def test_rejects_raw_payload_keys_at_any_depth(tmp_path, facts):
    ledger = TraceLedger(tmp_path / "trace.ndjson", clock=lambda: NOW)
    with pytest.raises(TraceValidationError, match="raw payload key"):
        ledger.append(
            stage="observed", trace_id="t", connection_id="c", dialogue_id="d",
            actor=ACTOR, facts=facts, inference={"labels": [], "confidence": 0,
                                                  "evidence_spans": []},
            decision=DECISION,
        )


def test_redacts_before_hashing_and_never_writes_secret_literal(tmp_path):
    path = tmp_path / "trace.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    secret = "SYNTHETIC-SECRET-ABC123"
    record = ledger.append(
        stage="observed", trace_id="t", connection_id="c", dialogue_id="d",
        actor=ACTOR, facts={"note": f"password={secret}"},
        inference={"labels": [], "confidence": 0.25, "evidence_spans": []},
        decision=DECISION,
    )
    stored = path.read_text(encoding="utf-8")
    assert secret not in stored
    assert record.redactions
    assert "[REDACTED:secret:" in record.facts["note"]
    body = record.to_dict()
    assert record.record_sha256 == digest_json(
        {key: value for key, value in body.items() if key != "record_sha256"}
    )
    assert ledger.verify()["ok"] is True


def test_rejects_oversized_record_and_nonfinite_confidence(tmp_path):
    small = TraceLedger(tmp_path / "small.ndjson", max_record_bytes=512,
                        clock=lambda: NOW)
    with pytest.raises(TraceValidationError, match="max_record_bytes"):
        small.append(
            stage="observed", trace_id="t", connection_id="c", dialogue_id="d",
            actor=ACTOR, facts={"note": "x" * 1000}, inference=None,
            decision=DECISION,
        )
    with pytest.raises(TraceValidationError, match="confidence"):
        TraceLedger(tmp_path / "nan.ndjson", clock=lambda: NOW).append(
            stage="observed", trace_id="t", connection_id="c", dialogue_id="d",
            actor=ACTOR, inference={"labels": [], "confidence": float("nan"),
                                    "evidence_spans": []}, decision=DECISION,
        )


def test_concurrent_thread_appends_form_a_single_chain(tmp_path):
    path = tmp_path / "concurrent.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    second_writer = TraceLedger(path, clock=lambda: NOW)
    writers = (ledger, second_writer)
    with ThreadPoolExecutor(max_workers=20) as pool:
        records = list(pool.map(
            lambda index: add(writers[index % 2], index), range(20)))

    assert len({record.record_sha256 for record in records}) == 20
    verification = ledger.verify()
    assert verification["ok"] is True
    assert verification["records"] == 20
    ordered = list(ledger.records())
    assert ordered[0].prev_sha256 == GENESIS_SHA256
    assert all(current.prev_sha256 == previous.record_sha256
               for previous, current in zip(ordered, ordered[1:]))


def test_read_trace_and_connection_filter_without_reordering(tmp_path):
    ledger = TraceLedger(tmp_path / "trace.ndjson", clock=lambda: NOW)
    records = [
        ledger.append(stage="observed", trace_id="trace-a", connection_id="c1",
                      dialogue_id="d", actor=ACTOR, decision=DECISION),
        ledger.append(stage="encoded", trace_id="trace-b", connection_id="c2",
                      dialogue_id="d", actor=ACTOR, decision=DECISION),
        ledger.append(stage="judged", trace_id="trace-a", connection_id="c1",
                      dialogue_id="d", actor=ACTOR, decision=DECISION),
    ]
    assert ledger.read_trace("trace-a") == [records[0], records[2]]
    assert ledger.read_connection("c2") == [records[1]]


def test_empty_ledger_verifies_and_clock_is_deterministic(tmp_path):
    ledger = TraceLedger(tmp_path / "empty.ndjson", clock=lambda: NOW)
    assert ledger.head() == GENESIS_SHA256
    assert ledger.verify() == {
        "ok": True, "records": 0, "head": GENESIS_SHA256,
        "traces": 0, "connections": 0, "anchored": True,
    }
    record = ledger.append(
        stage="observed", trace_id="t", connection_id="c", dialogue_id="d",
        actor=ACTOR, decision=DECISION,
    )
    assert record.ts == NOW

    epoch = TraceLedger(tmp_path / "epoch.ndjson", clock=lambda: 0)
    epoch_record = epoch.append(
        stage="observed", trace_id="t", connection_id="c", dialogue_id="d",
        actor=ACTOR, decision=DECISION,
    )
    assert epoch_record.ts == "1970-01-01T00:00:00Z"


def test_blank_line_is_tampering(tmp_path):
    path = tmp_path / "blank.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    add(ledger, 0)
    with path.open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(TraceTamperError, match="line 2: blank line"):
        ledger.verify()


def test_cached_head_detects_suffix_truncation(tmp_path):
    path = tmp_path / "truncated.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    records = [add(ledger, index) for index in range(3)]
    _rewrite(path, [record.to_dict() for record in records[:2]])
    with pytest.raises(TraceTamperError, match="cached head"):
        ledger.verify()


def test_restart_detects_suffix_truncation_with_head_anchor(tmp_path):
    path = tmp_path / "anchored.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    records = [add(ledger, index) for index in range(3)]
    _rewrite(path, [record.to_dict() for record in records[:2]])
    fresh = TraceLedger(path, clock=lambda: NOW)
    with pytest.raises(TraceTamperError, match="head anchor"):
        fresh.verify()


def test_head_anchor_tamper_is_detected(tmp_path):
    path = tmp_path / "anchor-tamper.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    [add(ledger, index) for index in range(2)]
    anchor_path = path.with_name(path.name + ".head")
    data = json.loads(anchor_path.read_text(encoding="utf-8"))
    data["records"] = 1
    anchor_path.write_text(
        json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(TraceTamperError, match="head anchor"):
        ledger.verify()


def test_missing_head_anchor_fails_closed_and_can_be_repaired(tmp_path):
    path = tmp_path / "missing-anchor.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    add(ledger, 0)
    path.with_name(path.name + ".head").unlink()
    with pytest.raises(TraceTamperError, match="head anchor"):
        TraceLedger(path, clock=lambda: NOW)
    forensic = TraceLedger(path, clock=lambda: NOW, require_anchor=False)
    assert forensic.verify()["anchored"] is False
    assert forensic.repair_anchor()["records"] == 1
    assert forensic.verify()["anchored"] is True


def test_append_does_not_read_the_full_chain(tmp_path):
    path = tmp_path / "incremental.ndjson"
    ledger = TraceLedger(path, clock=lambda: NOW)
    add(ledger, 0)
    original = ledger._read_fd

    def fail(fd):
        raise AssertionError("append must not read the full chain")

    ledger._read_fd = fail
    try:
        add(ledger, 1)
    finally:
        ledger._read_fd = original
    assert ledger.verify()["records"] == 2


def test_head_anchor_is_owner_only(tmp_path):
    path = tmp_path / "mode.ndjson"
    TraceLedger(path, clock=lambda: NOW)
    anchor = path.with_name(path.name + ".head")
    assert anchor.stat().st_mode & 0o777 == 0o600


def test_facts_may_use_classification_without_judge_vocabulary(tmp_path):
    ledger = TraceLedger(tmp_path / "facts.ndjson", clock=lambda: NOW)
    record = ledger.append(
        stage="observed", trace_id="t", connection_id="c", dialogue_id="d",
        actor=ACTOR, facts={"classification": "benign_flow"},
        decision=DECISION,
    )
    assert record.facts["classification"] == "benign_flow"
