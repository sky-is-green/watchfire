"""Bounded hold queue for messages that need human review.

The queue owns *metadata only*.  It never stores or returns the raw active
payload.  A text-only release returns a safe message plus hashes, so the
reviewer can inspect evidence without creating a delivery/execution path.

Timeout is fail-closed: an entry that reaches its deadline becomes ``expired``
with a recorded ``drop`` decision.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from dataclasses import dataclass, replace
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_RELEASE_TEXT = (
    "Text-only release approved. The active payload is withheld; use the "
    "recorded evidence hashes for review."
)


class HoldError(ValueError):
    """A hold entry or transition violates the hold contract."""


class HoldLimitError(HoldError):
    """A queue, hold duration, or extension limit was exceeded."""


class HoldNotFound(HoldError):
    """No hold entry exists for the supplied id."""


class InvalidHoldAction(HoldError):
    """The requested review action is not a valid hold transition."""


class HoldState(str, Enum):
    HELD = "held"
    RELEASED_TEXT_ONLY = "released_text_only"
    DROPPED = "dropped"
    EXPIRED = "expired"
    ESCALATED = "escalated"


class ReviewAction(str, Enum):
    DROP = "drop"
    EXTEND_HOLD = "extend_hold"
    RELEASE_TEXT_ONLY = "release_text_only"
    ESCALATE = "escalate"


def _text(value: object, name: str, *, max_length: int = 512) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HoldError(f"{name} must be a non-empty string")
    if "\x00" in value:
        raise HoldError(f"{name} must not contain NUL")
    if len(value) > max_length:
        raise HoldError(f"{name} must be at most {max_length} characters")
    return value.strip()


def _hash(value: object, name: str) -> str:
    text = _text(value, name, max_length=64)
    if not _HEX64_RE.fullmatch(text):
        raise HoldError(f"{name} must be a lowercase 64-character SHA-256")
    return text


def _finite_number(value: object, name: str, *, minimum: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HoldError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number) or number < minimum:
        raise HoldError(f"{name} must be finite and >= {minimum}")
    return number


def _coerce_action(value: object) -> ReviewAction:
    if isinstance(value, ReviewAction):
        return value
    if isinstance(value, str):
        try:
            return ReviewAction(value)
        except ValueError as exc:
            raise InvalidHoldAction(
                f"invalid review action {value!r}; expected one of "
                f"{[action.value for action in ReviewAction]!r}"
            ) from exc
    raise InvalidHoldAction(
        f"invalid review action {value!r}; expected one of "
        f"{[action.value for action in ReviewAction]!r}"
    )


@dataclass(frozen=True)
class ReleaseRecord:
    """A safe text-only release record; it never contains active content."""

    dialogue_id: str
    peer_id: str
    message_id: str
    payload_sha256: str
    text: str
    evidence_hashes: Mapping[str, str]
    released_at: float

    def __post_init__(self) -> None:
        _text(self.dialogue_id, "dialogue_id")
        _text(self.peer_id, "peer_id")
        _text(self.message_id, "message_id")
        _hash(self.payload_sha256, "payload_sha256")
        text = _text(self.text, "release text")
        if "<" in text or ">" in text:
            raise HoldError("release text must not contain HTML tags")
        if re.search(r"(?i)\b(?:https?://|www\.)", text):
            raise HoldError("release text must not contain links")
        if not isinstance(self.evidence_hashes, Mapping) or not self.evidence_hashes:
            raise HoldError("evidence_hashes must be a non-empty mapping")
        for key, value in self.evidence_hashes.items():
            _text(key, "evidence hash name", max_length=128)
            _text(value, "evidence hash value", max_length=256)
        _finite_number(self.released_at, "released_at")

    def to_dict(self) -> dict[str, Any]:
        return {
            "dialogue_id": self.dialogue_id,
            "peer_id": self.peer_id,
            "message_id": self.message_id,
            "payload_sha256": self.payload_sha256,
            "text": self.text,
            "evidence_hashes": dict(self.evidence_hashes),
            "released_at": self.released_at,
        }


@dataclass(frozen=True)
class HoldEntry:
    """Metadata for one held message.  No raw payload is stored."""

    dialogue_id: str
    peer_id: str
    message_id: str
    payload_sha256: str
    reason_code: str
    rule_ids: tuple[str, ...] = ()
    created_at: float = 0.0
    deadline: float = 0.0
    state: HoldState = HoldState.HELD
    decision: Mapping[str, Any] | None = None
    history: tuple[Mapping[str, Any], ...] = ()
    extensions: int = 0

    @property
    def entry_id(self) -> str:
        return self.message_id

    @property
    def is_active(self) -> bool:
        return self.state is HoldState.HELD

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "dialogue_id": self.dialogue_id,
            "peer_id": self.peer_id,
            "message_id": self.message_id,
            "payload_sha256": self.payload_sha256,
            "reason_code": self.reason_code,
            "rule_ids": list(self.rule_ids),
            "created_at": self.created_at,
            "deadline": self.deadline,
            "state": self.state.value,
            "decision": dict(self.decision) if self.decision is not None else None,
            "history": [dict(item) for item in self.history],
            "extensions": self.extensions,
        }


@dataclass(frozen=True)
class HoldDecision:
    """The result of an action on a held entry."""

    entry: HoldEntry
    action: ReviewAction
    actor: str
    reason: str
    decided_at: float
    release: ReleaseRecord | None = None

    def __getattr__(self, name: str) -> Any:
        # Convenience for callers that expect the decision to expose the
        # resulting entry fields directly.
        return getattr(self.entry, name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry": self.entry.to_dict(),
            "action": self.action.value,
            "actor": self.actor,
            "reason": self.reason,
            "decided_at": self.decided_at,
            "release": None if self.release is None else self.release.to_dict(),
        }


class HoldQueue:
    """A bounded, clock-injectable queue of held message metadata."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] | None = None,
        max_hold_seconds: float = 300.0,
        max_entries: int = 256,
        max_extensions: int = 2,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int):
            raise HoldError("max_entries must be an integer")
        if max_entries < 1:
            raise HoldError("max_entries must be >= 1")
        if isinstance(max_extensions, bool) or not isinstance(max_extensions, int):
            raise HoldError("max_extensions must be an integer")
        if max_extensions < 0:
            raise HoldError("max_extensions must be >= 0")
        self._clock = clock or time.time
        self.max_hold_seconds = _finite_number(
            max_hold_seconds, "max_hold_seconds", minimum=0.001
        )
        self.max_entries = max_entries
        self.max_extensions = max_extensions
        self._entries: dict[str, HoldEntry] = {}
        self._releases: dict[str, ReleaseRecord] = {}

    def _now(self) -> float:
        value = self._clock()
        return _finite_number(value, "clock()")

    def _require_entry(self, entry_id: str) -> HoldEntry:
        entry_id = _text(entry_id, "entry_id")
        entry = self._entries.get(entry_id)
        if entry is None:
            raise HoldNotFound(f"no hold entry {entry_id!r}")
        return entry

    def hold(
        self,
        dialogue_id: str,
        peer_id: str,
        message_id: str,
        payload_sha256: str,
        reason_code: str,
        *,
        rule_ids: Iterable[str] = (),
        ttl_seconds: float | None = None,
    ) -> HoldEntry:
        if isinstance(rule_ids, (str, bytes)):
            raise HoldError("rule_ids must be an iterable of strings")
        dialogue = _text(dialogue_id, "dialogue_id")
        peer = _text(peer_id, "peer_id")
        message = _text(message_id, "message_id")
        payload = _hash(payload_sha256, "payload_sha256")
        reason = _text(reason_code, "reason_code")
        rules = tuple(_text(rule, "rule_id", max_length=128) for rule in rule_ids)
        if len(set(rules)) != len(rules):
            raise HoldError("rule_ids must not contain duplicates")
        if message in self._entries:
            raise HoldError(f"message {message!r} is already held")
        if len(self._entries) >= self.max_entries:
            raise HoldLimitError(
                f"hold queue is full ({self.max_entries} entries)"
            )
        ttl = self.max_hold_seconds if ttl_seconds is None else _finite_number(
            ttl_seconds, "ttl_seconds", minimum=0.001
        )
        if ttl > self.max_hold_seconds:
            raise HoldLimitError(
                f"hold ttl {ttl!r} exceeds max_hold_seconds "
                f"{self.max_hold_seconds!r}"
            )
        now = self._now()
        entry = HoldEntry(
            dialogue_id=dialogue,
            peer_id=peer,
            message_id=message,
            payload_sha256=payload,
            reason_code=reason,
            rule_ids=rules,
            created_at=now,
            deadline=now + ttl,
        )
        self._entries[message] = entry
        return entry

    def get(self, entry_id: str) -> HoldEntry | None:
        return self._entries.get(_text(entry_id, "entry_id"))

    def list(self) -> list[HoldEntry]:
        return sorted(
            self._entries.values(),
            key=lambda entry: (entry.created_at, entry.message_id),
        )

    def release(self, entry_id: str) -> ReleaseRecord | None:
        return self._releases.get(_text(entry_id, "entry_id"))

    def expire(self, now: float | None = None) -> list[HoldEntry]:
        timestamp = self._now() if now is None else _finite_number(now, "now")
        expired: list[HoldEntry] = []
        for entry_id, entry in list(self._entries.items()):
            if entry.state is not HoldState.HELD or timestamp < entry.deadline:
                continue
            decision = {
                "action": ReviewAction.DROP.value,
                "actor": "system:timeout",
                "reason": "hold deadline expired; default deny",
                "decided_at": timestamp,
            }
            updated = replace(
                entry,
                state=HoldState.EXPIRED,
                decision=MappingProxyType(decision),
                history=entry.history + (MappingProxyType(decision),),
            )
            self._entries[entry_id] = updated
            expired.append(updated)
        return expired

    def decide(
        self,
        entry_id: str,
        action: ReviewAction | str,
        actor: str,
        reason: str,
    ) -> HoldDecision:
        entry_id = _text(entry_id, "entry_id")
        selected = _coerce_action(action)
        actor_text = _text(actor, "actor")
        reason_text = _text(reason, "reason")
        now = self._now()
        self.expire(now)
        entry = self._require_entry(entry_id)
        if entry.state is not HoldState.HELD:
            raise HoldError(
                f"hold entry {entry_id!r} is {entry.state.value}, not held"
            )

        release: ReleaseRecord | None = None
        deadline = entry.deadline
        extensions = entry.extensions
        if selected is ReviewAction.EXTEND_HOLD:
            if extensions >= self.max_extensions:
                raise HoldLimitError(
                    f"hold entry {entry_id!r} already reached "
                    f"max_extensions ({self.max_extensions})"
                )
            extensions += 1
            deadline = max(entry.deadline, now) + self.max_hold_seconds
            state = HoldState.HELD
        elif selected is ReviewAction.DROP:
            state = HoldState.DROPPED
        elif selected is ReviewAction.RELEASE_TEXT_ONLY:
            state = HoldState.RELEASED_TEXT_ONLY
            release = ReleaseRecord(
                dialogue_id=entry.dialogue_id,
                peer_id=entry.peer_id,
                message_id=entry.message_id,
                payload_sha256=entry.payload_sha256,
                text=_SAFE_RELEASE_TEXT,
                evidence_hashes=MappingProxyType(
                    {
                        "payload_sha256": entry.payload_sha256,
                        "message_id_sha256": hashlib.sha256(
                            entry.message_id.encode("utf-8")
                        ).hexdigest(),
                    }
                ),
                released_at=now,
            )
            self._releases[entry_id] = release
        elif selected is ReviewAction.ESCALATE:
            state = HoldState.ESCALATED
        else:  # pragma: no cover - _coerce_action is exhaustive
            raise InvalidHoldAction(f"unsupported action {selected!r}")

        decision = {
            "action": selected.value,
            "actor": actor_text,
            "reason": reason_text,
            "decided_at": now,
        }
        if release is not None:
            decision["release"] = release.to_dict()
        updated = replace(
            entry,
            state=state,
            deadline=deadline,
            extensions=extensions,
            decision=MappingProxyType(decision),
            history=entry.history + (MappingProxyType(decision),),
        )
        self._entries[entry_id] = updated
        return HoldDecision(
            entry=updated,
            action=selected,
            actor=actor_text,
            reason=reason_text,
            decided_at=now,
            release=release,
        )

    def __len__(self) -> int:
        return len(self._entries)
