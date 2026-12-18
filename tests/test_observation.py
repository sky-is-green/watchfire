"""Tests for the bounded hot observation buffer and spill-before-eviction."""

from __future__ import annotations

import hashlib
import math
import threading

import pytest

from watchfire.crypto import canonical_json
from watchfire.observation import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_PER_DIALOGUE,
    DEFAULT_MAX_PER_PEER,
    DEFAULT_MAX_VALUE_BYTES,
    DEFAULT_TTL_SECONDS,
    DIRECTIONS,
    Observation,
    ObservationBuffer,
    ObservationError,
    ObservationLimitError,
    ObservationSpillError,
    ObservationValidationError,
)


def payload_for(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


def make_observation(
    observation_id: str = "obs-1",
    *,
    connection_id: str | None = None,
    dialogue_id: str = "dialogue-1",
    peer_id: str = "peer-1",
    direction: str = "inbound",
    destination: str = "example.test",
    port: int = 443,
    protocol: str = "tcp",
    payload_sha256: str | None = None,
    nbytes: int = 10,
    duration_ms: float = 1.0,
    first_seen: float = 100.0,
    last_seen: float | None = None,
    count: int = 1,
    labels: tuple[str, ...] | list[str] = ("benign",),
    confidence: float = 0.5,
    evidence_spans: tuple[str, ...] | list[str] = ("span:one",),
    spill_sha256: str | None = None,
) -> Observation:
    return Observation(
        observation_id=observation_id,
        connection_id=connection_id or f"conn-{observation_id}",
        dialogue_id=dialogue_id,
        peer_id=peer_id,
        direction=direction,
        destination=destination,
        port=port,
        protocol=protocol,
        payload_sha256=payload_sha256 or payload_for(observation_id),
        bytes=nbytes,
        duration_ms=duration_ms,
        first_seen=first_seen,
        last_seen=first_seen if last_seen is None else last_seen,
        count=count,
        labels=labels,
        confidence=confidence,
        evidence_spans=evidence_spans,
        spill_sha256=spill_sha256,
    )


class Clock:
    def __init__(self, value: float = 100.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class Ledger:
    """Synchronous, idempotent spill sink used by the tests."""

    def __init__(self, *, fail_on: str | None = None,
                 fail_call: int | None = None) -> None:
        self.fail_on = fail_on
        self.fail_call = fail_call
        self.calls: list[str] = []
        self.records: dict[str, str] = {}

    def __call__(self, observation: Observation) -> str:
        self.calls.append(observation.observation_id)
        if self.fail_on is not None \
                and observation.observation_id == self.fail_on:
            raise RuntimeError(f"ledger refused {observation.observation_id}")
        if self.fail_call is not None and len(self.calls) == self.fail_call:
            raise RuntimeError("ledger unavailable")
        reference = hashlib.sha256(
            observation.observation_id.encode("utf-8")
        ).hexdigest()
        self.records[observation.observation_id] = reference
        return reference


def size(observation: Observation) -> int:
    return len(canonical_json(observation.to_dict()))


def obs_key(observation: Observation) -> str:
    return observation.observation_id


def test_constants_and_defaults_are_the_contract_values():
    assert DIRECTIONS == ("inbound", "outbound")
    assert DEFAULT_MAX_ENTRIES == 1_000
    assert DEFAULT_MAX_BYTES == 8 * 1024 * 1024
    assert DEFAULT_MAX_PER_PEER == 200
    assert DEFAULT_MAX_PER_DIALOGUE == 500
    assert DEFAULT_TTL_SECONDS == 300.0
    assert DEFAULT_MAX_VALUE_BYTES == 64 * 1024

    buffer = ObservationBuffer(clock=Clock())
    usage = buffer.usage()
    assert usage["entries"] == 0
    assert usage["bytes"] == 0
    assert usage["per_peer"] == {}
    assert usage["per_dialogue"] == {}


def test_add_get_snapshot_and_usage_within_bounds():
    clock = Clock()
    ledger = Ledger()
    buffer = ObservationBuffer(clock=clock, spill=ledger)
    early = make_observation("obs-early", first_seen=100.0)
    late = make_observation(
        "obs-late", peer_id="peer-2", dialogue_id="dialogue-2",
        first_seen=110.0,
    )

    assert buffer.add(early) == early
    assert buffer.add(late) == late

    assert len(buffer) == 2
    assert buffer.get("obs-early") == early
    assert buffer.get("missing") is None
    assert buffer.snapshot() == [late, early]
    assert ledger.calls == []

    usage = buffer.usage()
    assert usage["entries"] == 2
    assert usage["bytes"] == size(early) + size(late)
    assert usage["per_peer"] == {"peer-1": 1, "peer-2": 1}
    assert usage["per_dialogue"] == {"dialogue-1": 1, "dialogue-2": 1}
    assert usage["duplicates"] == 0
    assert usage["spills"] == 0
    assert usage["evictions"] == 0
    assert usage["expired"] == 0


def test_total_entries_cap_evicts_lru_and_calls_spill():
    ledger = Ledger()
    buffer = ObservationBuffer(
        max_entries=2,
        max_per_peer=10,
        max_per_dialogue=10,
        spill=ledger,
        clock=Clock(200.0),
    )
    first = make_observation("obs-a", first_seen=100.0)
    second = make_observation(
        "obs-b", peer_id="peer-2", dialogue_id="dialogue-2", first_seen=110.0
    )
    third = make_observation(
        "obs-c", peer_id="peer-3", dialogue_id="dialogue-3", first_seen=120.0
    )

    buffer.add(first)
    buffer.add(second)
    buffer.add(third)

    assert len(buffer) == 2
    assert buffer.get("obs-a") is None
    assert buffer.get("obs-b") == second
    assert buffer.get("obs-c") == third
    assert ledger.calls == ["obs-a"]
    assert ledger.records["obs-a"]
    usage = buffer.usage()
    assert usage["evictions"] == 1
    assert usage["spills"] == 1


def test_total_bytes_cap_evicts_lru_until_the_value_fits():
    first = make_observation("obs-a", first_seen=100.0)
    second = make_observation(
        "obs-b", peer_id="peer-2", dialogue_id="dialogue-2", first_seen=110.0
    )
    third = make_observation(
        "obs-c", peer_id="peer-3", dialogue_id="dialogue-3", first_seen=120.0
    )
    assert size(first) == size(second) == size(third)

    ledger = Ledger()
    buffer = ObservationBuffer(
        max_entries=10,
        max_bytes=2 * size(first),
        max_per_peer=10,
        max_per_dialogue=10,
        spill=ledger,
        clock=Clock(200.0),
    )
    buffer.add(first)
    buffer.add(second)
    buffer.add(third)

    assert len(buffer) == 2
    assert buffer.get("obs-a") is None
    assert buffer.get("obs-b") is not None
    assert buffer.get("obs-c") is not None
    assert ledger.calls == ["obs-a"]
    assert buffer.usage()["bytes"] == size(second) + size(third)


def test_per_peer_cap_evicts_only_that_peer_lru():
    ledger = Ledger()
    buffer = ObservationBuffer(
        max_entries=10,
        max_per_peer=2,
        max_per_dialogue=10,
        spill=ledger,
        clock=Clock(200.0),
    )
    other = make_observation(
        "obs-other", peer_id="peer-other", dialogue_id="dialogue-other",
        first_seen=90.0,
    )
    first = make_observation(
        "obs-a", peer_id="peer-1", dialogue_id="dialogue-a", first_seen=100.0
    )
    second = make_observation(
        "obs-b", peer_id="peer-1", dialogue_id="dialogue-b", first_seen=110.0
    )
    third = make_observation(
        "obs-c", peer_id="peer-1", dialogue_id="dialogue-c", first_seen=120.0
    )

    for item in (other, first, second, third):
        buffer.add(item)

    assert len(buffer) == 3
    assert buffer.get("obs-other") == other
    assert buffer.get("obs-a") is None
    assert buffer.get("obs-b") == second
    assert buffer.get("obs-c") == third
    assert ledger.calls == ["obs-a"]
    assert buffer.usage()["per_peer"]["peer-1"] == 2


def test_per_dialogue_cap_evicts_only_that_dialogue_lru():
    ledger = Ledger()
    buffer = ObservationBuffer(
        max_entries=10,
        max_per_peer=10,
        max_per_dialogue=2,
        spill=ledger,
        clock=Clock(200.0),
    )
    other = make_observation(
        "obs-other", peer_id="peer-other", dialogue_id="dialogue-other",
        first_seen=90.0,
    )
    first = make_observation(
        "obs-a", peer_id="peer-a", dialogue_id="dialogue-1", first_seen=100.0
    )
    second = make_observation(
        "obs-b", peer_id="peer-b", dialogue_id="dialogue-1", first_seen=110.0
    )
    third = make_observation(
        "obs-c", peer_id="peer-c", dialogue_id="dialogue-1", first_seen=120.0
    )

    for item in (other, first, second, third):
        buffer.add(item)

    assert len(buffer) == 3
    assert buffer.get("obs-other") == other
    assert buffer.get("obs-a") is None
    assert buffer.get("obs-b") == second
    assert buffer.get("obs-c") == third
    assert ledger.calls == ["obs-a"]
    assert buffer.usage()["per_dialogue"]["dialogue-1"] == 2


def test_ttl_expiry_spills_then_removes():
    clock = Clock(100.0)
    ledger = Ledger()
    buffer = ObservationBuffer(clock=clock, ttl_seconds=10.0, spill=ledger)
    old = make_observation("obs-old", first_seen=100.0)
    fresh = make_observation(
        "obs-fresh", peer_id="peer-2", dialogue_id="dialogue-2",
        first_seen=105.0,
    )
    buffer.add(old)
    buffer.add(fresh)

    clock.value = 111.0
    expired = buffer.expire()

    assert [item.observation_id for item in expired] == ["obs-old"]
    assert expired[0].spill_sha256 == ledger.records["obs-old"]
    assert buffer.get("obs-old") is None
    assert buffer.get("obs-fresh") == fresh
    assert len(buffer) == 1
    assert ledger.calls == ["obs-old"]
    usage = buffer.usage()
    assert usage["expired"] == 1
    assert usage["spills"] == 1
    assert usage["evictions"] == 0


def test_add_enforces_ttl_before_adding_a_new_entry():
    clock = Clock(100.0)
    ledger = Ledger()
    buffer = ObservationBuffer(clock=clock, ttl_seconds=10.0, spill=ledger)
    old = make_observation("obs-old", first_seen=100.0)
    buffer.add(old)

    clock.value = 111.0
    new = make_observation(
        "obs-new", peer_id="peer-2", dialogue_id="dialogue-2",
        first_seen=111.0,
    )
    buffer.add(new)

    assert buffer.get("obs-old") is None
    assert buffer.get("obs-new") == new
    assert ledger.calls == ["obs-old"]
    assert buffer.usage()["expired"] == 1
    assert buffer.usage()["evictions"] == 0


def test_duplicate_fingerprint_updates_without_growing():
    ledger = Ledger()
    buffer = ObservationBuffer(clock=Clock(), spill=ledger)
    first = make_observation(
        "obs-original",
        first_seen=100.0,
        labels=("old",),
        confidence=0.1,
        evidence_spans=("old-span",),
    )
    buffer.add(first)

    duplicate = make_observation(
        "obs-duplicate",
        first_seen=120.0,
        payload_sha256=first.payload_sha256,
        labels=("new", "newer"),
        confidence=0.9,
        evidence_spans=("new-span",),
    )
    updated = buffer.add(duplicate)

    assert updated.observation_id == "obs-original"
    assert updated.count == 2
    assert updated.bytes == 20
    assert updated.duration_ms == 2.0
    assert updated.last_seen == 120.0
    assert updated.labels == ("new", "newer")
    assert updated.confidence == 0.9
    assert updated.evidence_spans == ("new-span",)
    assert len(buffer) == 1
    assert buffer.get("obs-duplicate") is None
    assert buffer.snapshot() == [updated]
    assert ledger.calls == []
    assert buffer.usage()["duplicates"] == 1


def test_duplicate_does_not_regress_last_seen():
    buffer = ObservationBuffer(clock=Clock())
    first = make_observation("obs-a", first_seen=100.0)
    buffer.add(first)
    updated = buffer.add(
        make_observation(
            "obs-a", first_seen=90.0, payload_sha256=first.payload_sha256
        )
    )
    assert updated.last_seen == 100.0


def test_duplicate_update_cannot_exceed_total_bytes():
    first = make_observation("obs-a", first_seen=100.0)
    second = make_observation(
        "obs-b", peer_id="peer-2", dialogue_id="dialogue-2", first_seen=110.0
    )
    max_bytes = size(first) + size(second)
    buffer = ObservationBuffer(
        max_entries=10,
        max_bytes=max_bytes,
        max_per_peer=10,
        max_per_dialogue=10,
        spill=Ledger(),
        clock=Clock(200.0),
    )
    buffer.add(first)
    buffer.add(second)

    duplicate = make_observation(
        "obs-a", first_seen=120.0, labels=("x" * 200,)
    )
    with pytest.raises(ObservationLimitError):
        buffer.add(duplicate)

    assert buffer.usage()["bytes"] == max_bytes
    assert buffer.get("obs-a") == first
    assert len(buffer) == 2


def test_spill_failure_rejects_new_observation_and_leaves_buffer_unchanged():
    ledger = Ledger(fail_on="obs-a")
    buffer = ObservationBuffer(max_entries=1, spill=ledger)
    first = make_observation("obs-a")
    buffer.add(first)

    with pytest.raises(ObservationSpillError):
        buffer.add(make_observation("obs-b", payload_sha256=payload_for("obs-b")))

    assert len(buffer) == 1
    assert buffer.get("obs-a") == first
    assert buffer.get("obs-b") is None
    usage = buffer.usage()
    assert usage["entries"] == 1
    assert usage["spills"] == 0
    assert usage["evictions"] == 0


def test_failed_spill_during_multi_eviction_is_atomic():
    first = make_observation("obs-a", first_seen=100.0)
    second = make_observation(
        "obs-b", peer_id="peer-2", dialogue_id="dialogue-2", first_seen=110.0
    )
    third = make_observation(
        "obs-c-large",
        peer_id="peer-3",
        dialogue_id="dialogue-3",
        first_seen=120.0,
        labels=("x" * 200,),
    )
    ledger = Ledger(fail_call=2)
    buffer = ObservationBuffer(
        max_entries=10,
        max_bytes=size(first) + size(second),
        max_per_peer=10,
        max_per_dialogue=10,
        spill=ledger,
        clock=Clock(200.0),
    )
    buffer.add(first)
    buffer.add(second)

    with pytest.raises(ObservationSpillError):
        buffer.add(third)

    assert len(buffer) == 2
    assert buffer.get("obs-a") == first
    assert buffer.get("obs-b") == second
    assert buffer.get("obs-c-large") is None
    assert buffer.usage()["spills"] == 0


def test_missing_spill_sink_fails_closed_on_eviction_and_expiry():
    buffer = ObservationBuffer(max_entries=1, spill=None, clock=Clock())
    buffer.add(make_observation("obs-a"))

    with pytest.raises(ObservationSpillError, match="spill sink"):
        buffer.add(make_observation("obs-b", payload_sha256=payload_for("obs-b")))
    assert len(buffer) == 1

    clock = Clock(100.0)
    expiring = ObservationBuffer(clock=clock, ttl_seconds=10.0, spill=None)
    expiring.add(make_observation("obs-old", first_seen=100.0))
    clock.value = 111.0
    with pytest.raises(ObservationSpillError):
        expiring.expire()
    assert len(expiring) == 1


def test_remove_spills_then_removes():
    ledger = Ledger()
    buffer = ObservationBuffer(clock=Clock(), spill=ledger)
    entry = make_observation("obs-a")
    buffer.add(entry)

    removed = buffer.remove("obs-a")

    assert removed.observation_id == "obs-a"
    assert removed.spill_sha256 == ledger.records["obs-a"]
    assert ledger.calls == ["obs-a"]
    assert len(buffer) == 0
    assert buffer.get("obs-a") is None
    assert buffer.usage()["spills"] == 1

    with pytest.raises(ObservationError, match="no observation"):
        buffer.remove("obs-a")


def test_remove_spill_failure_keeps_entry():
    ledger = Ledger(fail_on="obs-a")
    buffer = ObservationBuffer(clock=Clock(), spill=ledger)
    entry = make_observation("obs-a")
    buffer.add(entry)

    with pytest.raises(ObservationSpillError):
        buffer.remove("obs-a")

    assert buffer.get("obs-a") == entry
    assert len(buffer) == 1


def test_clear_spills_all_before_clearing():
    ledger = Ledger()
    buffer = ObservationBuffer(clock=Clock(), spill=ledger)
    first = make_observation("obs-a", first_seen=100.0)
    second = make_observation(
        "obs-b", peer_id="peer-2", dialogue_id="dialogue-2", first_seen=110.0
    )
    buffer.add(first)
    buffer.add(second)

    buffer.clear()

    assert len(buffer) == 0
    assert sorted(ledger.calls) == ["obs-a", "obs-b"]
    assert buffer.usage()["spills"] == 2


def test_clear_failure_keeps_the_buffer_intact():
    ledger = Ledger(fail_on="obs-b")
    buffer = ObservationBuffer(clock=Clock(), spill=ledger)
    first = make_observation("obs-a", first_seen=100.0)
    second = make_observation(
        "obs-b", peer_id="peer-2", dialogue_id="dialogue-2", first_seen=110.0
    )
    buffer.add(first)
    buffer.add(second)

    with pytest.raises(ObservationSpillError):
        buffer.clear()

    assert len(buffer) == 2
    assert buffer.get("obs-a") == first
    assert buffer.get("obs-b") == second
    assert buffer.usage()["spills"] == 0


def _bad_observation(**overrides):
    values = {
        "observation_id": "obs-1",
        "connection_id": "conn-1",
        "dialogue_id": "dialogue-1",
        "peer_id": "peer-1",
        "direction": "inbound",
        "destination": "example.test",
        "port": 443,
        "protocol": "tcp",
        "payload_sha256": "a" * 64,
        "bytes": 10,
        "duration_ms": 1.0,
        "first_seen": 100.0,
        "last_seen": 100.0,
        "count": 1,
        "labels": ("benign",),
        "confidence": 0.5,
        "evidence_spans": ("span:one",),
        "spill_sha256": None,
    }
    values.update(overrides)
    return Observation(**values)


@pytest.mark.parametrize(
    "overrides",
    [
        {"observation_id": ""},
        {"observation_id": "x" * 257},
        {"observation_id": "bad\x00id"},
        {"connection_id": ""},
        {"dialogue_id": " "},
        {"peer_id": "x" * 257},
        {"direction": "sideways"},
        {"direction": "INBOUND"},
        {"port": 0},
        {"port": 65536},
        {"port": True},
        {"port": "443"},
        {"payload_sha256": "A" * 64},
        {"payload_sha256": "a" * 63},
        {"payload_sha256": "g" * 64},
        {"bytes": -1},
        {"bytes": True},
        {"duration_ms": -0.1},
        {"duration_ms": math.nan},
        {"duration_ms": math.inf},
        {"confidence": -0.1},
        {"confidence": 1.1},
        {"confidence": math.nan},
        {"labels": ("ok", "bad\x00label")},
        {"labels": tuple(["x"] * 17)},
        {"labels": ("x" * 257,)},
        {"labels": "not-a-sequence"},
        {"labels": (1,)},
        {"evidence_spans": ("ok", "bad\x00span")},
        {"evidence_spans": tuple(["x"] * 17)},
        {"evidence_spans": ("x" * 257,)},
        {"evidence_spans": b"bytes"},
        {"first_seen": -1.0},
        {"last_seen": math.inf},
        {"count": 0},
        {"count": -1},
        {"spill_sha256": "bad\x00reference"},
    ],
)
def test_invalid_observations_are_rejected(overrides):
    with pytest.raises(ObservationValidationError):
        _bad_observation(**overrides)


def test_value_limit_is_rejected_before_storage():
    buffer = ObservationBuffer(max_value_bytes=64)
    with pytest.raises(ObservationLimitError, match="max_value_bytes"):
        buffer.add(make_observation("obs-large", labels=("x" * 200,)))
    assert len(buffer) == 0


def test_no_raw_payload_field_and_to_dict_is_metadata_only():
    entry = make_observation("obs-a")
    data = entry.to_dict()

    assert "payload" not in data
    assert data["payload_sha256"] == entry.payload_sha256
    assert set(data) == {
        "observation_id",
        "connection_id",
        "dialogue_id",
        "peer_id",
        "direction",
        "destination",
        "port",
        "protocol",
        "payload_sha256",
        "bytes",
        "duration_ms",
        "first_seen",
        "last_seen",
        "count",
        "labels",
        "confidence",
        "evidence_spans",
        "spill_sha256",
    }
    assert isinstance(data["labels"], list)
    assert isinstance(data["evidence_spans"], list)
    assert "raw" not in data

    rendered = repr(entry) + repr(data)
    assert "payload-" not in rendered


def test_fingerprint_is_the_contract_tuple():
    entry = make_observation(
        "obs-a",
        peer_id="peer-x",
        direction="outbound",
        destination="dest.test",
        port=8443,
        protocol="tls",
        payload_sha256="b" * 64,
    )
    assert entry.fingerprint() == (
        "peer-x",
        "outbound",
        "dest.test",
        8443,
        "tls",
        "b" * 64,
    )


def test_usage_counters_accumulate_across_operations():
    clock = Clock(100.0)
    ledger = Ledger()
    buffer = ObservationBuffer(
        max_entries=2,
        max_per_peer=10,
        max_per_dialogue=10,
        ttl_seconds=10.0,
        spill=ledger,
        clock=clock,
    )
    first = make_observation("obs-a", first_seen=100.0)
    second = make_observation(
        "obs-b", peer_id="peer-2", dialogue_id="dialogue-2", first_seen=100.0
    )
    buffer.add(first)
    buffer.add(second)
    buffer.add(make_observation("obs-a", first_seen=100.0))

    buffer.add(
        make_observation(
            "obs-c", peer_id="peer-3", dialogue_id="dialogue-3",
            first_seen=100.0,
        )
    )
    assert buffer.usage()["evictions"] == 1

    clock.value = 110.0
    buffer.expire()
    assert buffer.usage()["expired"] >= 1

    third = make_observation(
        "obs-d", peer_id="peer-4", dialogue_id="dialogue-4", first_seen=110.0
    )
    buffer.add(third)
    buffer.remove("obs-d")

    usage = buffer.usage()
    assert usage["duplicates"] == 1
    assert usage["spills"] == 4
    assert usage["evictions"] == 1
    assert usage["expired"] == 2


def test_concurrent_adds_do_not_lose_entries():
    ledger = Ledger()
    buffer = ObservationBuffer(
        max_entries=1_000,
        max_bytes=8 * 1024 * 1024,
        max_per_peer=1_000,
        max_per_dialogue=1_000,
        spill=ledger,
        clock=Clock(200.0),
    )
    worker_count = 10
    per_worker = 20
    barrier = threading.Barrier(worker_count)
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            barrier.wait()
            for offset in range(per_worker):
                name = f"w{index}-{offset}"
                buffer.add(
                    make_observation(
                        name,
                        peer_id=f"peer-{index}",
                        dialogue_id=f"dialogue-{index}",
                        first_seen=100.0 + offset,
                    )
                )
        except BaseException as exc:  # noqa: BLE001 - surfaced by the test
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(index,))
        for index in range(worker_count)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert len(buffer) == worker_count * per_worker
    usage = buffer.usage()
    assert usage["entries"] == worker_count * per_worker
    assert usage["duplicates"] == 0
    assert usage["spills"] == 0
    assert sum(usage["per_peer"].values()) == worker_count * per_worker
    assert sum(usage["per_dialogue"].values()) == worker_count * per_worker
    assert ledger.calls == []


def test_concurrent_duplicate_adds_keep_one_entry_and_exact_count():
    buffer = ObservationBuffer(clock=Clock())
    barrier = threading.Barrier(10)

    def worker() -> None:
        barrier.wait()
        buffer.add(make_observation("obs-shared", first_seen=100.0))

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(buffer) == 1
    entry = buffer.get("obs-shared")
    assert entry is not None
    assert entry.count == 10
    assert buffer.usage()["duplicates"] == 9
