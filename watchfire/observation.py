"""Bounded hot observation buffer with spill-before-eviction.

The buffer is the *hot* view of connection metadata.  It is deliberately not
an evidence store: entries are bounded, deduplicated for the operator's current
view, and expired by TTL.  Every removal goes through an injected spill sink
first, so the cold ledger remains the source of truth even when the hot view
decays.

Only metadata is kept.  ``payload_sha256`` is the sole representation of the
payload; there is no raw-payload field and no path that returns one.

The watcher must append the authoritative observation to the evidence ledger
before adding it here.  Deduplication is a hot-view optimization; it is not a
substitute for the ledger occurrence.
"""

from __future__ import annotations

import math
import re
import threading
import time
from dataclasses import dataclass, replace
from typing import Any, Callable, Sequence

from .crypto import canonical_json


DIRECTIONS = ("inbound", "outbound")
DEFAULT_MAX_ENTRIES = 1_000
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_PER_PEER = 200
DEFAULT_MAX_PER_DIALOGUE = 500
DEFAULT_TTL_SECONDS = 300.0
DEFAULT_MAX_VALUE_BYTES = 64 * 1024

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_ID_LENGTH = 256
_MAX_SEQUENCE_ITEMS = 16
_MAX_SEQUENCE_ITEM_LENGTH = 256


class ObservationError(ValueError):
    """An observation or buffer operation violates the contract."""


class ObservationValidationError(ObservationError):
    """An observation field or buffer setting is invalid."""


class ObservationLimitError(ObservationError):
    """A value or the configured buffer capacity cannot accommodate a value."""


class ObservationSpillError(ObservationError):
    """The spill sink is missing or failed; the buffer fails closed."""


def _text(value: object, name: str, *, max_length: int = _MAX_ID_LENGTH) -> str:
    if not isinstance(value, str):
        raise ObservationValidationError(f"{name} must be a string")
    if "\x00" in value:
        raise ObservationValidationError(f"{name} must not contain NUL")
    text = value.strip()
    if not text:
        raise ObservationValidationError(f"{name} must be a non-empty string")
    if len(text) > max_length:
        raise ObservationValidationError(
            f"{name} must be at most {max_length} characters"
        )
    return text


def _optional_text(value: object, name: str, *,
                   max_length: int = _MAX_ID_LENGTH) -> str | None:
    if value is None:
        return None
    return _text(value, name, max_length=max_length)


def _hash(value: object, name: str = "payload_sha256") -> str:
    text = _text(value, name, max_length=64)
    if not _HEX64_RE.fullmatch(text):
        raise ObservationValidationError(
            f"{name} must be a lowercase 64-character SHA-256"
        )
    return text


def _finite_number(value: object, name: str, *, minimum: float = 0.0,
                   maximum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ObservationValidationError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise ObservationValidationError(f"{name} must be finite")
    if number < minimum:
        raise ObservationValidationError(f"{name} must be >= {minimum}")
    if maximum is not None and number > maximum:
        raise ObservationValidationError(f"{name} must be <= {maximum}")
    return number


def _integer(value: object, name: str, *, minimum: int,
             maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ObservationValidationError(f"{name} must be an integer")
    if value < minimum:
        raise ObservationValidationError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ObservationValidationError(f"{name} must be <= {maximum}")
    return value


def _string_sequence(value: object, name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ObservationValidationError(
            f"{name} must be a sequence of strings, not a single string"
        )
    if len(value) > _MAX_SEQUENCE_ITEMS:
        raise ObservationValidationError(
            f"{name} must contain at most {_MAX_SEQUENCE_ITEMS} items"
        )
    items: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ObservationValidationError(f"{name}[{index}] must be a string")
        if "\x00" in item:
            raise ObservationValidationError(f"{name}[{index}] must not contain NUL")
        if len(item) > _MAX_SEQUENCE_ITEM_LENGTH:
            raise ObservationValidationError(
                f"{name}[{index}] must be at most "
                f"{_MAX_SEQUENCE_ITEM_LENGTH} characters"
            )
        items.append(item)
    return tuple(items)


def canonical_size(value: Any) -> int:
    """Size used for capacity accounting: canonical JSON, not a digest."""
    return len(canonical_json(value))


@dataclass(frozen=True)
class Observation:
    """Metadata for one observed connection flow.  No raw payload is stored."""

    observation_id: str
    connection_id: str
    dialogue_id: str
    peer_id: str
    direction: str
    destination: str
    port: int
    protocol: str
    payload_sha256: str
    bytes: int = 0
    duration_ms: float = 0.0
    first_seen: float = 0.0
    last_seen: float = 0.0
    count: int = 1
    labels: Sequence[str] = ()
    confidence: float = 0.0
    evidence_spans: Sequence[str] = ()
    spill_sha256: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "observation_id", _text(self.observation_id, "observation_id")
        )
        object.__setattr__(
            self, "connection_id", _text(self.connection_id, "connection_id")
        )
        object.__setattr__(
            self, "dialogue_id", _text(self.dialogue_id, "dialogue_id")
        )
        object.__setattr__(self, "peer_id", _text(self.peer_id, "peer_id"))
        direction = _text(self.direction, "direction", max_length=32)
        if direction not in DIRECTIONS:
            raise ObservationValidationError(
                f"direction must be one of {DIRECTIONS!r}"
            )
        object.__setattr__(self, "direction", direction)
        object.__setattr__(
            self, "destination", _text(self.destination, "destination")
        )
        object.__setattr__(
            self,
            "port",
            _integer(self.port, "port", minimum=1, maximum=65535),
        )
        object.__setattr__(self, "protocol", _text(self.protocol, "protocol"))
        object.__setattr__(
            self, "payload_sha256", _hash(self.payload_sha256, "payload_sha256")
        )
        object.__setattr__(
            self, "bytes", _integer(self.bytes, "bytes", minimum=0)
        )
        object.__setattr__(
            self,
            "duration_ms",
            _finite_number(self.duration_ms, "duration_ms", minimum=0.0),
        )
        object.__setattr__(
            self,
            "first_seen",
            _finite_number(self.first_seen, "first_seen", minimum=0.0),
        )
        object.__setattr__(
            self,
            "last_seen",
            _finite_number(self.last_seen, "last_seen", minimum=0.0),
        )
        object.__setattr__(
            self, "count", _integer(self.count, "count", minimum=1)
        )
        object.__setattr__(self, "labels", _string_sequence(self.labels, "labels"))
        object.__setattr__(
            self,
            "confidence",
            _finite_number(self.confidence, "confidence", minimum=0.0,
                           maximum=1.0),
        )
        object.__setattr__(
            self,
            "evidence_spans",
            _string_sequence(self.evidence_spans, "evidence_spans"),
        )
        object.__setattr__(
            self,
            "spill_sha256",
            _optional_text(self.spill_sha256, "spill_sha256"),
        )

    def fingerprint(self) -> tuple[str, str, str, int, str, str]:
        return (
            self.peer_id,
            self.direction,
            self.destination,
            self.port,
            self.protocol,
            self.payload_sha256,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "connection_id": self.connection_id,
            "dialogue_id": self.dialogue_id,
            "peer_id": self.peer_id,
            "direction": self.direction,
            "destination": self.destination,
            "port": self.port,
            "protocol": self.protocol,
            "payload_sha256": self.payload_sha256,
            "bytes": self.bytes,
            "duration_ms": self.duration_ms,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "count": self.count,
            "labels": list(self.labels),
            "confidence": self.confidence,
            "evidence_spans": list(self.evidence_spans),
            "spill_sha256": self.spill_sha256,
        }


class ObservationBuffer:
    """A process-local, bounded hot view of connection metadata."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_per_peer: int = DEFAULT_MAX_PER_PEER,
        max_per_dialogue: int = DEFAULT_MAX_PER_DIALOGUE,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES,
        spill: Callable[[Observation], str | None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.max_entries = _integer(max_entries, "max_entries", minimum=1)
        self.max_bytes = _integer(max_bytes, "max_bytes", minimum=0)
        self.max_per_peer = _integer(max_per_peer, "max_per_peer", minimum=1)
        self.max_per_dialogue = _integer(
            max_per_dialogue, "max_per_dialogue", minimum=1
        )
        self.ttl_seconds = _finite_number(
            ttl_seconds, "ttl_seconds", minimum=0.0
        )
        self.max_value_bytes = _integer(
            max_value_bytes, "max_value_bytes", minimum=0
        )
        if spill is not None and not callable(spill):
            raise ObservationValidationError("spill must be callable or None")
        if clock is not None and not callable(clock):
            raise ObservationValidationError("clock must be callable or None")
        self._spill = spill
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._entries: dict[str, Observation] = {}
        self._fingerprints: dict[tuple[str, str, str, int, str, str], str] = {}
        self._sizes: dict[str, int] = {}
        self._sequence: dict[str, int] = {}
        self._next_sequence = 0
        self._duplicates = 0
        self._spills = 0
        self._evictions = 0
        self._expired = 0

    # -- internals -----------------------------------------------------

    def _now(self) -> float:
        return _finite_number(self._clock(), "clock()", minimum=0.0)

    def _size(self, observation: Observation) -> int:
        return canonical_size(observation.to_dict())

    def _next_seq(self) -> int:
        value = self._next_sequence
        self._next_sequence += 1
        return value

    def _spill_one(self, observation: Observation) -> Observation:
        if self._spill is None:
            raise ObservationSpillError(
                "spill sink is required before eviction or expiry"
            )
        try:
            reference = self._spill(observation)
        except ObservationSpillError:
            raise
        except Exception as exc:  # noqa: BLE001 - spill failures fail closed
            raise ObservationSpillError(
                f"spill sink failed for {observation.observation_id!r}: {exc}"
            ) from exc
        if reference is None:
            return observation
        if not isinstance(reference, str):
            raise ObservationSpillError("spill sink must return str or None")
        if "\x00" in reference:
            raise ObservationSpillError("spill reference must not contain NUL")
        reference = reference.strip()
        if not reference or len(reference) > _MAX_ID_LENGTH:
            raise ObservationSpillError(
                "spill reference must be a non-empty string of at most "
                f"{_MAX_ID_LENGTH} characters"
            )
        if observation.spill_sha256 == reference:
            return observation
        return replace(observation, spill_sha256=reference)

    def _expired_ids(self, now: float) -> set[str]:
        return {
            observation_id
            for observation_id, observation in self._entries.items()
            if now - observation.last_seen >= self.ttl_seconds
        }

    def _lru_key(self, observation_id: str) -> tuple[float, int]:
        return (
            self._entries[observation_id].last_seen,
            self._sequence[observation_id],
        )

    def _eviction_candidates(
        self,
        observation: Observation,
        *,
        now: float,
        new_size: int,
    ) -> tuple[set[str], set[str]]:
        """Return (all candidates, expired candidates) for a new entry."""
        expired = self._expired_ids(now)
        candidates: set[str] = set(expired)

        # Per-peer cap: remove the least-recently-seen entries for this peer.
        same_peer = [
            observation_id
            for observation_id, entry in self._entries.items()
            if entry.peer_id == observation.peer_id
            and observation_id not in candidates
        ]
        while len(same_peer) + 1 > self.max_per_peer:
            victim = min(same_peer, key=self._lru_key)
            candidates.add(victim)
            same_peer.remove(victim)

        # Per-dialogue cap: same policy within the dialogue.
        same_dialogue = [
            observation_id
            for observation_id, entry in self._entries.items()
            if entry.dialogue_id == observation.dialogue_id
            and observation_id not in candidates
        ]
        while len(same_dialogue) + 1 > self.max_per_dialogue:
            victim = min(same_dialogue, key=self._lru_key)
            candidates.add(victim)
            same_dialogue.remove(victim)

        # Total entry cap: LRU overall.
        live_count = len(self._entries) - len(candidates) + 1
        while live_count > self.max_entries:
            pool = [
                observation_id
                for observation_id in self._entries
                if observation_id not in candidates
            ]
            if not pool:  # pragma: no cover - max_entries >= 1
                break
            victim = min(pool, key=self._lru_key)
            candidates.add(victim)
            live_count -= 1

        # Total byte cap: LRU overall until the new value fits.
        live_bytes = sum(
            self._sizes[observation_id]
            for observation_id in self._entries
            if observation_id not in candidates
        )
        while live_bytes + new_size > self.max_bytes:
            pool = [
                observation_id
                for observation_id in self._entries
                if observation_id not in candidates
            ]
            if not pool:
                raise ObservationLimitError(
                    f"observation value ({new_size} bytes) exceeds "
                    f"max_bytes ({self.max_bytes})"
                )
            victim = min(pool, key=self._lru_key)
            candidates.add(victim)
            live_bytes -= self._sizes[victim]

        return candidates, expired

    def _ordered_candidates(
        self, candidates: set[str], expired: set[str]
    ) -> list[str]:
        return sorted(
            candidates,
            key=lambda observation_id: (
                0 if observation_id in expired else 1,
                *self._lru_key(observation_id),
            ),
        )

    def _remove(self, observation_id: str) -> None:
        observation = self._entries.pop(observation_id)
        self._fingerprints.pop(observation.fingerprint(), None)
        self._sizes.pop(observation_id, None)
        self._sequence.pop(observation_id, None)

    # -- public API ----------------------------------------------------

    def add(self, observation: Observation) -> Observation:
        if not isinstance(observation, Observation):
            raise ObservationValidationError(
                "observation must be an Observation instance"
            )
        with self._lock:
            new_size = self._size(observation)
            if new_size > self.max_value_bytes:
                raise ObservationLimitError(
                    f"observation value ({new_size} bytes) exceeds "
                    f"max_value_bytes ({self.max_value_bytes})"
                )

            fingerprint = observation.fingerprint()
            existing_id = self._fingerprints.get(fingerprint)
            if existing_id is not None:
                existing = self._entries[existing_id]
                if observation.observation_id != existing_id \
                        and observation.observation_id in self._entries:
                    raise ObservationValidationError(
                        f"observation_id {observation.observation_id!r} "
                        "already exists with a different fingerprint"
                    )
                updated = replace(
                    existing,
                    last_seen=max(existing.last_seen, observation.last_seen),
                    count=existing.count + 1,
                    bytes=existing.bytes + observation.bytes,
                    duration_ms=existing.duration_ms + observation.duration_ms,
                    labels=(
                        observation.labels
                        if observation.last_seen >= existing.last_seen
                        else existing.labels
                    ),
                    confidence=(
                        observation.confidence
                        if observation.last_seen >= existing.last_seen
                        else existing.confidence
                    ),
                    evidence_spans=(
                        observation.evidence_spans
                        if observation.last_seen >= existing.last_seen
                        else existing.evidence_spans
                    ),
                )
                updated_size = self._size(updated)
                projected = sum(self._sizes.values()) \
                    - self._sizes[existing_id] + updated_size
                if updated_size > self.max_value_bytes \
                        or updated_size > self.max_bytes \
                        or projected > self.max_bytes:
                    raise ObservationLimitError(
                        "updated duplicate exceeds the configured value or "
                        "total buffer byte limit"
                    )
                self._entries[existing_id] = updated
                self._sizes[existing_id] = updated_size
                self._duplicates += 1
                return updated

            if observation.observation_id in self._entries:
                raise ObservationValidationError(
                    f"observation_id {observation.observation_id!r} "
                    "already exists with a different fingerprint"
                )
            if new_size > self.max_bytes:
                raise ObservationLimitError(
                    f"observation value ({new_size} bytes) exceeds "
                    f"max_bytes ({self.max_bytes})"
                )

            now = self._now()
            candidates, expired = self._eviction_candidates(
                observation, now=now, new_size=new_size
            )

            # Spill every candidate before changing the buffer.  If any call
            # fails the new observation is rejected and the hot view is
            # untouched.
            spilled: dict[str, Observation] = {}
            for observation_id in self._ordered_candidates(candidates, expired):
                spilled[observation_id] = self._spill_one(
                    self._entries[observation_id]
                )

            for observation_id in candidates:
                self._remove(observation_id)

            self._entries[observation.observation_id] = observation
            self._fingerprints[fingerprint] = observation.observation_id
            self._sizes[observation.observation_id] = new_size
            self._sequence[observation.observation_id] = self._next_seq()

            self._spills += len(spilled)
            self._evictions += len(candidates - expired)
            self._expired += len(expired)
            return observation

    def expire(self) -> list[Observation]:
        with self._lock:
            now = self._now()
            expired = self._expired_ids(now)
            removed: list[Observation] = []
            # Oldest first; each successful spill commits independently.  A
            # failure keeps that entry and propagates, while earlier entries
            # stay removed.
            for observation_id in sorted(expired, key=self._lru_key):
                entry = self._entries.get(observation_id)
                if entry is None:  # pragma: no cover - defensive
                    continue
                spilled = self._spill_one(entry)
                self._remove(observation_id)
                self._spills += 1
                self._expired += 1
                removed.append(spilled)
            return removed

    def remove(self, observation_id: str) -> Observation:
        with self._lock:
            observation_id = _text(observation_id, "observation_id")
            entry = self._entries.get(observation_id)
            if entry is None:
                raise ObservationError(
                    f"no observation {observation_id!r} in the buffer"
                )
            spilled = self._spill_one(entry)
            self._remove(observation_id)
            self._spills += 1
            return spilled

    def get(self, observation_id: str) -> Observation | None:
        with self._lock:
            observation_id = _text(observation_id, "observation_id")
            return self._entries.get(observation_id)

    def snapshot(self) -> list[Observation]:
        with self._lock:
            return sorted(
                self._entries.values(),
                key=lambda observation: (
                    -observation.last_seen,
                    -self._sequence[observation.observation_id],
                ),
            )

    def usage(self) -> dict[str, Any]:
        with self._lock:
            per_peer: dict[str, int] = {}
            per_dialogue: dict[str, int] = {}
            for observation in self._entries.values():
                per_peer[observation.peer_id] = (
                    per_peer.get(observation.peer_id, 0) + 1
                )
                per_dialogue[observation.dialogue_id] = (
                    per_dialogue.get(observation.dialogue_id, 0) + 1
                )
            return {
                "entries": len(self._entries),
                "bytes": sum(self._sizes.values()),
                "per_peer": per_peer,
                "per_dialogue": per_dialogue,
                "duplicates": self._duplicates,
                "spills": self._spills,
                "evictions": self._evictions,
                "expired": self._expired,
            }

    def clear(self) -> None:
        with self._lock:
            if not self._entries:
                return
            # Spill everything first; any failure leaves the buffer intact.
            spilled = [
                self._spill_one(entry) for entry in self._entries.values()
            ]
            for observation_id in list(self._entries):
                self._remove(observation_id)
            self._spills += len(spilled)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)
