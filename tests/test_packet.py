"""Tests for the bounded, sanitized Focal review packet."""

from __future__ import annotations

import hashlib

import pytest

from watchfire.crypto import canonical_json, digest_json
from watchfire.observation import Observation
from watchfire.packet import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_CURRENT,
    DEFAULT_MAX_EVIDENCE,
    DEFAULT_MAX_POLICY_REFS,
    DEFAULT_MAX_PRIOR,
    DEFAULT_MAX_PROTOTYPES,
    DEFAULT_MAX_TEXT_CHARS,
    PACKET_SCHEMA,
    PacketLimitError,
    PacketLimits,
    PacketValidationError,
    build_review_packet,
)
from watchfire.trace import TraceLedger

NOW = "2026-10-28T00:00:00Z"
TRACE_ID = "trace-main"
CONNECTION_ID = "conn-main"
DIALOGUE_ID = "dialogue-main"
ACTOR = {"type": "watcher", "id": "watcher:test", "version": "1"}
DECISION = {"action": "allow", "reason_code": "policy.test", "policy_refs": []}


@pytest.fixture
def record_factory(tmp_path):
    ledger = TraceLedger(tmp_path / "trace.ndjson", clock=lambda: NOW)
    index = 0

    def make(*, trace_id=TRACE_ID, connection_id=CONNECTION_ID,
             dialogue_id=DIALOGUE_ID, stage="observed", ts=NOW, facts=None,
             labels=("benign",), decision=None, input_sha256=None):
        nonlocal index
        index += 1
        return ledger.append(
            stage=stage,
            trace_id=trace_id,
            connection_id=connection_id,
            dialogue_id=dialogue_id,
            actor=ACTOR,
            facts={"peer_id": "peer-a", "destination": "one.test",
                   "protocol": "tcp"} if facts is None else facts,
            inference={"labels": list(labels), "confidence": 0.7,
                       "evidence_spans": []},
            decision=DECISION if decision is None else decision,
            input_sha256=input_sha256,
            ts=ts,
        )

    return make


def make_observation(*, connection_id=CONNECTION_ID,
                     dialogue_id=DIALOGUE_ID, last_seen=10.0,
                     labels=("benign",), peer_id="peer-a",
                     destination="one.test"):
    return Observation(
        observation_id=f"obs-{last_seen}",
        connection_id=connection_id,
        dialogue_id=dialogue_id,
        peer_id=peer_id,
        direction="inbound",
        destination=destination,
        port=443,
        protocol="tcp",
        payload_sha256=hashlib.sha256(str(last_seen).encode()).hexdigest(),
        bytes=10,
        duration_ms=1.0,
        first_seen=last_seen,
        last_seen=last_seen,
        labels=labels,
        confidence=0.8,
        evidence_spans=("span",),
    )


def build(records=(), **kwargs):
    return build_review_packet(
        trace_id=TRACE_ID,
        connection_id=CONNECTION_ID,
        dialogue_id=DIALOGUE_ID,
        records=records,
        **kwargs,
    )


def test_constants_limits_and_positive_integer_validation():
    assert PACKET_SCHEMA == "watchfire.review-packet/v1"
    assert DEFAULT_MAX_BYTES == 64 * 1024
    assert DEFAULT_MAX_CURRENT == 32
    assert DEFAULT_MAX_PRIOR == 12
    assert DEFAULT_MAX_PROTOTYPES == 6
    assert DEFAULT_MAX_POLICY_REFS == 16
    assert DEFAULT_MAX_TEXT_CHARS == 512
    assert DEFAULT_MAX_EVIDENCE == 32
    assert PacketLimits() == PacketLimits(
        max_bytes=DEFAULT_MAX_BYTES, max_current=DEFAULT_MAX_CURRENT,
        max_prior=DEFAULT_MAX_PRIOR, max_prototypes=DEFAULT_MAX_PROTOTYPES,
        max_policy_refs=DEFAULT_MAX_POLICY_REFS,
        max_text_chars=DEFAULT_MAX_TEXT_CHARS,
        max_evidence=DEFAULT_MAX_EVIDENCE,
    )
    with pytest.raises(PacketValidationError, match="positive integer"):
        PacketLimits(max_current=True)
    with pytest.raises(PacketValidationError, match="positive integer"):
        PacketLimits(max_evidence=0)


def test_identical_inputs_have_identical_packets_and_hashes(record_factory):
    first = record_factory(facts={"peer_id": "peer-a", "note": "ok"})
    second = record_factory(facts={"peer_id": "peer-a", "note": "ok"})
    packet_a = build([first])
    packet_b = build([first])

    assert packet_a.to_dict() == packet_b.to_dict()
    assert packet_a.packet_sha256 == packet_b.packet_sha256
    assert packet_a.packet_sha256 == digest_json(
        {key: value for key, value in packet_a.to_dict().items()
         if key != "packet_sha256"}
    )
    assert second.record_sha256 != first.record_sha256


def test_current_records_keep_first_and_recent_tail_in_ledger_order(record_factory):
    records = [
        record_factory(stage=("observed", "encoded", "enforced")[index % 3],
                       facts={"peer_id": "peer-a", "ordinal": index})
        for index in range(10)
    ]
    packet = build(records, limits=PacketLimits(max_current=4))

    assert [row.facts["ordinal"] for row in packet.current_records] == [
        0, 7, 8, 9,
    ]
    assert len(packet.current_records) == 4


def test_current_records_keep_everything_below_cap(record_factory):
    records = [record_factory(facts={"ordinal": index}) for index in range(3)]
    packet = build(records, limits=PacketLimits(max_current=4))
    assert [row.facts["ordinal"] for row in packet.current_records] == [0, 1, 2]


def test_prior_records_rank_by_peer_destination_protocol_then_recency(record_factory):
    current = record_factory(facts={
        "peer_id": "peer-a", "destination": "one.test", "protocol": "tcp",
    })
    priors = [
        record_factory(connection_id="prior-4", facts={
            "peer_id": "unrelated", "destination": "elsewhere.test",
            "protocol": "udp", "ordinal": 4,
        }, ts="2026-10-28T00:00:09Z"),
        record_factory(connection_id="prior-2", facts={
            "peer_id": "peer-a", "destination": "elsewhere.test",
            "protocol": "udp", "ordinal": 2,
        }, ts="2026-10-28T00:00:08Z"),
        record_factory(connection_id="prior-3", facts={
            "peer_id": "other", "destination": "one.test",
            "protocol": "tcp", "ordinal": 3,
        }, ts="2026-10-28T00:00:10Z"),
        record_factory(connection_id="prior-1", facts={
            "peer_id": "peer-a", "destination": "one.test",
            "protocol": "tcp", "ordinal": 1,
        }, ts="2026-10-28T00:00:01Z"),
        record_factory(connection_id="prior-0", facts={
            "peer_id": "peer-a", "destination": "one.test",
            "protocol": "tcp", "ordinal": 0,
        }, ts="2026-10-28T00:00:02Z"),
    ]
    packet = build([current], prior_records=priors)

    assert [row.facts["ordinal"] for row in packet.prior_records] == [
        0, 1, 2, 3, 4,
    ]


def test_prior_records_are_capped_and_mark_truncation(record_factory):
    current = record_factory()
    priors = [
        record_factory(connection_id=f"prior-{index}", facts={"ordinal": index})
        for index in range(5)
    ]
    packet = build([current], prior_records=priors,
                   limits=PacketLimits(max_prior=2))
    assert len(packet.prior_records) == 2
    assert "prior_truncated" in packet.missing


def test_prior_newest_timestamp_keeps_precision_below_microseconds(record_factory):
    current = record_factory(facts={
        "peer_id": "peer-a", "destination": "one.test", "protocol": "tcp",
    })
    older = record_factory(
        connection_id="prior-old",
        facts={"peer_id": "peer-a", "destination": "one.test",
               "protocol": "tcp", "ordinal": "older"},
        ts="2026-10-28T00:00:00.0000001Z",
    )
    newer = record_factory(
        connection_id="prior-new",
        facts={"peer_id": "peer-a", "destination": "one.test",
               "protocol": "tcp", "ordinal": "newer"},
        ts="2026-10-28T00:00:00.0000002Z",
    )

    packet = build([current], prior_records=[older, newer],
                   limits=PacketLimits(max_prior=1))
    assert packet.prior_records[0].facts["ordinal"] == "newer"


def test_matching_uses_untruncated_identifiers(record_factory):
    prefix = "p" * DEFAULT_MAX_TEXT_CHARS
    current = record_factory(
        facts={"peer_id": prefix + "-current", "destination": "one.test",
               "protocol": "tcp"},
        labels=("l" * DEFAULT_MAX_TEXT_CHARS + "-current",),
    )
    exact_prior = record_factory(
        connection_id="prior-exact",
        facts={"peer_id": prefix + "-current", "destination": "one.test",
               "protocol": "tcp", "ordinal": "exact"},
        ts="2026-10-28T00:00:01Z",
    )
    false_prior = record_factory(
        connection_id="prior-prefix-only",
        facts={"peer_id": prefix + "-other", "destination": "one.test",
               "protocol": "tcp", "ordinal": "prefix-only"},
        ts="2026-10-28T00:00:02Z",
    )
    policies = [
        {"name": "prefix-only", "peer_id": prefix + "-other"},
        {"name": "exact", "peer_id": prefix + "-current"},
    ]
    examples = [
        {"name": "prefix-only", "label": "l" * DEFAULT_MAX_TEXT_CHARS + "-other"},
        {"name": "exact", "label": "l" * DEFAULT_MAX_TEXT_CHARS + "-current"},
    ]

    packet = build(
        [current], prior_records=[false_prior, exact_prior],
        policy_refs=policies, prototypes=examples,
        limits=PacketLimits(max_prior=1, max_policy_refs=1,
                            max_prototypes=1),
    )
    assert packet.prior_records[0].facts["ordinal"] == "exact"
    assert packet.policy_refs[0]["name"] == "exact"
    assert packet.prototypes[0]["name"] == "exact"


def test_policy_and_prototype_matches_are_preferred_and_bounded(record_factory):
    current = record_factory(facts={
        "peer_id": "peer-a", "destination": "one.test", "capability": "read",
    }, labels=("malicious",))
    policies = [
        {"name": "other-first", "peer_id": "other"},
        {"name": "other-second", "peer_id": "else"},
        {"name": "match-destination", "destination": "one.test"},
        {"name": "match-capability", "capability": "read"},
    ]
    examples = [
        {"name": "benign", "label": "benign"},
        {"name": "unknown", "family": "unknown"},
        {"name": "hostile", "family": "malicious"},
    ]
    packet = build(
        [current], policy_refs=policies, prototypes=examples,
        limits=PacketLimits(max_policy_refs=2, max_prototypes=2),
    )

    assert [item["name"] for item in packet.policy_refs] == [
        "match-destination", "match-capability",
    ]
    assert [item["name"] for item in packet.prototypes] == ["hostile", "benign"]
    assert "policy_truncated" in packet.missing
    assert "prototype_truncated" in packet.missing


def test_observations_supply_latest_facts_only_when_trace_has_no_facts(record_factory):
    current = record_factory(facts={})
    observations = [
        make_observation(last_seen=10.0, peer_id="older"),
        make_observation(last_seen=20.0, peer_id="newer"),
        make_observation(connection_id="other-connection", last_seen=99.0,
                         peer_id="unrelated"),
    ]
    packet = build([current], observations=observations)
    assert packet.facts["peer_id"] == "newer"
    assert "labels" not in packet.facts
    assert "confidence" not in packet.facts
    assert packet.observation == {
        "labels": ["benign"], "confidence": 0.8, "evidence_spans": ["span"],
    }

    current_with_facts = record_factory(facts={"peer_id": "trace-fact"})
    packet_with_facts = build([current_with_facts], observations=observations)
    assert packet_with_facts.facts == {"peer_id": "trace-fact"}
    assert packet_with_facts.observation["labels"] == ["benign"]


def test_missing_markers_are_present_only_for_real_gaps(record_factory):
    empty = build()
    assert empty.observation is None
    assert empty.missing == [
        "no_current_records", "no_facts", "no_policy_refs", "no_prototypes",
        "no_prior_records",
    ]

    current = record_factory()
    prior = record_factory(connection_id="prior", facts={"peer_id": "peer-a"})
    complete = build(
        [current], prior_records=[prior],
        policy_refs=[{"peer_id": "peer-a"}],
        prototypes=[{"label": "benign"}],
    )
    assert complete.missing == []


@pytest.mark.parametrize(
    "mapping",
    [
        {"text": "forbidden"},
        {"safe": [{"nested": {"PAYLOAD": "forbidden"}}]},
    ],
)
def test_raw_payload_keys_are_rejected_at_all_depths(mapping):
    with pytest.raises(PacketValidationError, match="forbidden raw payload key"):
        build(policy_refs=[mapping])


def test_raw_payload_key_in_prototype_is_rejected():
    with pytest.raises(PacketValidationError, match="forbidden raw payload key"):
        build(prototypes=[{"example": {"body": "not included"}}])


def test_secrets_are_redacted_before_hashing_and_never_rendered(record_factory):
    secret = "SYNTHETIC-SECRET-ABC123"
    record = record_factory(facts={"note": f"password={secret}"})
    packet = build(
        [record],
        policy_refs=[{"token": secret, "note": f"secret={secret}"}],
        prototypes=[{"name": f"api_key={secret}", "label": "benign"}],
    )
    serialized = repr(packet.to_dict()) + packet.render_text()
    assert secret not in serialized
    assert "[REDACTED:" in serialized
    assert packet.packet_sha256 == digest_json(
        {key: value for key, value in packet.to_dict().items()
         if key != "packet_sha256"}
    )


def test_render_text_strips_html_markdown_links_and_is_byte_bounded(record_factory):
    record = record_factory(facts={
        "note": "<script>alert(1)</script> [click](javascript:alert(2)) "
                "https://example.test/path [reference][unsafe-ref] "
                "[unsafe-ref]: javascript:alert(3)",
    })
    packet = build([record], limits=PacketLimits(max_bytes=4096))
    rendered = packet.render_text()

    assert "<script>" not in rendered
    assert "</script>" not in rendered
    assert "javascript:" not in rendered
    assert "https://" not in rendered
    assert "click" in rendered
    assert "reference" in rendered
    assert "unsafe-ref" not in rendered
    assert len(rendered.encode("utf-8")) <= packet.budget["max_bytes"]
    assert "  " not in rendered


def test_text_values_are_bounded_before_packet_construction(record_factory):
    record = record_factory(facts={"note": "x" * 800})
    packet = build([record], limits=PacketLimits(max_text_chars=12))
    assert packet.facts["note"] == "x" * 12


def test_budget_drops_priors_and_prototypes_with_truncation_marker(record_factory):
    current = record_factory()
    prior = record_factory(connection_id="prior", facts={"note": "p" * 400})
    mandatory = build([current], limits=PacketLimits(max_bytes=10_000))
    budget = mandatory.budget["used_bytes"] + 80
    limits = PacketLimits(max_bytes=budget)
    packet = build(
        [current], prior_records=[prior],
        prototypes=[{"label": "benign", "example": "x" * 400}],
        limits=limits,
    )

    assert packet.budget["truncated"] is True
    assert "packet_budget_truncated" in packet.missing
    assert packet.prior_records == []
    assert packet.prototypes == []
    assert packet.budget["used_bytes"] <= limits.max_bytes
    assert packet.budget["used_bytes"] == len(canonical_json(packet.to_dict()))


def test_mandatory_packet_over_budget_raises():
    with pytest.raises(PacketLimitError, match="mandatory"):
        build(limits=PacketLimits(max_bytes=1))


def test_evidence_hashes_include_deduplicated_input_record_hashes(record_factory):
    shared_input = hashlib.sha256(b"input").hexdigest()
    first = record_factory(input_sha256=shared_input)
    second = record_factory(input_sha256=shared_input)
    packet = build([first, second])

    assert first.record_sha256 in packet.evidence_hashes
    assert second.record_sha256 in packet.evidence_hashes
    assert packet.evidence_hashes.count(shared_input) == 1
    assert len(packet.evidence_hashes) <= DEFAULT_MAX_EVIDENCE


def test_packet_hash_changes_when_packet_content_changes(record_factory):
    record = record_factory(facts={"peer_id": "peer-a", "note": "one"})
    first = build([record])
    changed = record_factory(facts={"peer_id": "peer-a", "note": "two"})
    second = build([changed])
    assert first.packet_sha256 != second.packet_sha256


def test_malformed_trace_and_observation_inputs_are_rejected():
    with pytest.raises(PacketValidationError, match="malformed"):
        build([{"stage": "observed"}])
    with pytest.raises(PacketValidationError, match="malformed"):
        build(observations=[{"connection_id": CONNECTION_ID}])


def test_tampered_trace_record_hashes_are_rejected_for_current_and_prior(record_factory):
    current = record_factory()
    tampered_current = current.to_dict()
    tampered_current["record_sha256"] = "f" * 64
    with pytest.raises(PacketValidationError, match="record_sha256"):
        build([tampered_current])

    prior = record_factory(connection_id="prior")
    tampered_prior = prior.to_dict()
    tampered_prior["record_sha256"] = "e" * 64
    with pytest.raises(PacketValidationError, match="record_sha256"):
        build([current], prior_records=[tampered_prior])


@pytest.mark.parametrize("value", ["bad\x00text", float("nan"), float("inf")])
def test_nul_and_nonfinite_policy_values_are_rejected(value):
    with pytest.raises(PacketValidationError):
        build(policy_refs=[{"note": value}])


def test_packet_byte_count_and_hash_cover_hash_field(record_factory):
    packet = build([record_factory()])
    body = packet.to_dict()
    assert packet.budget["used_bytes"] == len(canonical_json(body))
    assert packet.budget["used_bytes"] <= packet.budget["max_bytes"]
    assert packet.packet_sha256 == digest_json(
        {key: value for key, value in body.items() if key != "packet_sha256"}
    )
