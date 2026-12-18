"""Sanitized human-review cards for held messages.

Cards are built from the hold entry and supplied evidence.  They expose
observed facts, a sandbox trace reference, a recommendation, bounded
alternatives, uncertainty, the timeout/default, evidence hashes, and the
reviewer decision.  Rendering strips tags and link targets so the operator view
cannot turn hostile content into an active link.
"""

from __future__ import annotations

import html
import math
import re
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Iterable, Mapping

from .hold import (
    HoldDecision,
    HoldEntry,
    HoldError,
    HoldQueue,
    HoldState,
    ReviewAction,
)


MAX_ALTERNATIVES = 4
MAX_FACTS = 32
MAX_TEXT = 512
MAX_TIMEOUT_SECONDS = 86_400
_SAFE_TEXT = "[link removed]"
_TAG_RE = re.compile(r"<[^>]*>")
_LINK_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")


class ReviewError(ValueError):
    """A review card or review decision violates the review contract."""


class ReviewValidationError(ReviewError):
    """A card field is malformed or outside its bound."""


def _text(value: object, name: str, *, max_length: int = MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReviewValidationError(f"{name} must be a non-empty string")
    if "\x00" in value:
        raise ReviewValidationError(f"{name} must not contain NUL")
    if len(value) > max_length:
        raise ReviewValidationError(
            f"{name} must be at most {max_length} characters"
        )
    return value.strip()


def _action(value: object, name: str = "action") -> ReviewAction:
    if isinstance(value, ReviewAction):
        return value
    if isinstance(value, str):
        try:
            return ReviewAction(value)
        except ValueError as exc:
            raise ReviewValidationError(
                f"{name} must be one of "
                f"{[a.value for a in ReviewAction]!r}"
            ) from exc
    raise ReviewValidationError(
        f"{name} must be one of {[a.value for a in ReviewAction]!r}"
    )


def _confidence(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ReviewValidationError("confidence must be a number")
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ReviewValidationError("confidence must be finite in [0, 1]")
    return number


def _clean_text(value: object) -> str:
    """Return a plain, non-link-bearing representation of untrusted text."""
    if not isinstance(value, str):
        value = str(value)
    text = _MD_LINK_RE.sub(r"\1", value)
    text = _TAG_RE.sub("", text)
    text = _LINK_RE.sub(_SAFE_TEXT, text)
    text = "".join(
        character
        for character in text
        if character in "\n\t" or ord(character) >= 32
    )
    return html.escape(text, quote=True)[:2000]


def _clean_mapping(value: Mapping[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, item in value.items():
        clean_key = _clean_text(key)
        if isinstance(item, Mapping):
            cleaned[clean_key] = _clean_mapping(item)
        elif isinstance(item, (list, tuple)):
            cleaned[clean_key] = [
                _clean_mapping(entry) if isinstance(entry, Mapping)
                else _clean_text(entry)
                for entry in item
            ]
        else:
            cleaned[clean_key] = _clean_text(item)
    return cleaned


@dataclass(frozen=True)
class ReviewCard:
    dialogue_id: str
    peer_id: str
    message_id: str
    payload_sha256: str
    facts: tuple[str, ...]
    sandbox_trace: str | None
    recommendation: ReviewAction
    alternatives: tuple[ReviewAction, ...]
    confidence: float
    uncertainty: str
    timeout_seconds: int
    default_action: ReviewAction
    evidence_hashes: Mapping[str, str]
    evidence_streams: tuple[str, ...] = ("hold",)
    reviewer_decision: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        for name in ("dialogue_id", "peer_id", "message_id"):
            _text(getattr(self, name), name)
        if not re.fullmatch(r"[0-9a-f]{64}", str(self.payload_sha256)):
            raise ReviewValidationError(
                "payload_sha256 must be a lowercase 64-character SHA-256"
            )
        if isinstance(self.facts, (str, bytes)) or not self.facts:
            raise ReviewValidationError("facts must be a non-empty sequence")
        if len(self.facts) > MAX_FACTS:
            raise ReviewValidationError(
                f"facts must contain 1-{MAX_FACTS} entries"
            )
        for fact in self.facts:
            _text(fact, "fact")
        if any(not isinstance(item, ReviewAction) for item in self.alternatives):
            raise ReviewValidationError("alternatives must be ReviewAction values")
        if not isinstance(self.recommendation, ReviewAction):
            raise ReviewValidationError("recommendation must be a ReviewAction")
        if not isinstance(self.default_action, ReviewAction):
            raise ReviewValidationError("default_action must be a ReviewAction")
        if self.sandbox_trace is not None:
            _text(self.sandbox_trace, "sandbox_trace")
        if not 2 <= len(self.alternatives) <= MAX_ALTERNATIVES:
            raise ReviewValidationError(
                f"alternatives must contain 2-{MAX_ALTERNATIVES} actions"
            )
        if len(set(self.alternatives)) != len(self.alternatives):
            raise ReviewValidationError("alternatives must be unique")
        if self.recommendation not in self.alternatives:
            raise ReviewValidationError(
                "recommendation must be one of the bounded alternatives"
            )
        if self.default_action is not ReviewAction.DROP:
            raise ReviewValidationError("default_action must be drop")
        if self.default_action not in self.alternatives:
            raise ReviewValidationError(
                "default_action must be one of the bounded alternatives"
            )
        _confidence(self.confidence)
        _text(self.uncertainty, "uncertainty", max_length=64)
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, int
        ):
            raise ReviewValidationError("timeout_seconds must be an integer")
        if not 0 <= self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ReviewValidationError(
                f"timeout_seconds must be 0-{MAX_TIMEOUT_SECONDS}"
            )
        if not isinstance(self.evidence_hashes, Mapping) or not self.evidence_hashes:
            raise ReviewValidationError("evidence_hashes must be a non-empty mapping")
        if len(self.evidence_hashes) > 16:
            raise ReviewValidationError("evidence_hashes must have at most 16 entries")
        for key, value in self.evidence_hashes.items():
            _text(key, "evidence hash name", max_length=128)
            _text(value, "evidence hash value", max_length=256)
        if isinstance(self.evidence_streams, (str, bytes)) or not self.evidence_streams:
            raise ReviewValidationError("evidence_streams must be a non-empty sequence")
        if len(set(self.evidence_streams)) != len(self.evidence_streams):
            raise ReviewValidationError("evidence_streams must be unique")
        for stream in self.evidence_streams:
            _text(stream, "evidence stream", max_length=64)
        if self.reviewer_decision is not None and not isinstance(
            self.reviewer_decision, Mapping
        ):
            raise ReviewValidationError("reviewer_decision must be a mapping or None")

    def to_dict(self) -> dict[str, Any]:
        return {
            "dialogue_id": self.dialogue_id,
            "peer_id": self.peer_id,
            "message_id": self.message_id,
            "payload_sha256": self.payload_sha256,
            "facts": list(self.facts),
            "sandbox_trace": self.sandbox_trace,
            "recommendation": self.recommendation.value,
            "alternatives": [item.value for item in self.alternatives],
            "confidence": self.confidence,
            "uncertainty": self.uncertainty,
            "timeout_seconds": self.timeout_seconds,
            "default_action": self.default_action.value,
            "evidence_hashes": dict(self.evidence_hashes),
            "evidence_streams": list(self.evidence_streams),
            "reviewer_decision": (
                dict(self.reviewer_decision)
                if self.reviewer_decision is not None
                else None
            ),
        }


@dataclass(frozen=True)
class ReviewDecision:
    card: ReviewCard
    decision: HoldDecision

    def to_dict(self) -> dict[str, Any]:
        return {
            "card": self.card.to_dict(),
            "decision": self.decision.to_dict(),
        }


def build_review_card(
    entry: HoldEntry,
    evidence: Mapping[str, Any],
    *,
    recommendation: ReviewAction | str = ReviewAction.DROP,
    alternatives: Iterable[ReviewAction | str] | None = None,
    confidence: float = 0.5,
    uncertainty: str = "unknown",
    timeout_seconds: int | None = None,
    default_action: ReviewAction | str = ReviewAction.DROP,
) -> ReviewCard:
    """Build a card from a held entry and evidence; never invent raw content."""
    if not isinstance(entry, HoldEntry):
        raise ReviewValidationError("entry must be a HoldEntry")
    if entry.state is not HoldState.HELD:
        raise ReviewValidationError("entry must still be held")
    if not isinstance(evidence, Mapping):
        raise ReviewValidationError("evidence must be a mapping")

    raw_facts = evidence.get("facts")
    if raw_facts is None:
        facts = (
            f"held reason: {entry.reason_code}",
            "rules: " + (", ".join(entry.rule_ids) if entry.rule_ids else "none"),
        )
    elif isinstance(raw_facts, str):
        facts = (raw_facts,)
    elif isinstance(raw_facts, (list, tuple)):
        facts = tuple(raw_facts)
    else:
        raise ReviewValidationError("evidence.facts must be a string or list")

    sandbox_trace = evidence.get("sandbox_trace")
    if sandbox_trace is not None:
        sandbox_trace = _text(sandbox_trace, "sandbox_trace")

    selected_default = _action(default_action, "default_action")
    if selected_default is not ReviewAction.DROP:
        raise ReviewValidationError("default_action must be drop")

    if alternatives is None:
        raw_alternatives = evidence.get("alternatives")
        if raw_alternatives is None:
            raw_alternatives = tuple(ReviewAction)
    else:
        raw_alternatives = alternatives
    selected_alternatives = tuple(
        _action(item, "alternative") for item in raw_alternatives
    )
    if len(selected_alternatives) < 2:
        raise ReviewValidationError("at least two review alternatives are required")

    selected_recommendation = _action(
        evidence.get("recommendation", recommendation), "recommendation"
    )

    evidence_hashes = evidence.get("evidence_hashes")
    if evidence_hashes is None:
        evidence_hashes = {"payload_sha256": entry.payload_sha256}
    if not isinstance(evidence_hashes, Mapping):
        raise ReviewValidationError("evidence.evidence_hashes must be a mapping")
    hashes = dict(evidence_hashes)
    hashes.setdefault("payload_sha256", entry.payload_sha256)

    streams = evidence.get("streams", evidence.get("stream"))
    if streams is None:
        streams = ("hold",)
    elif isinstance(streams, str):
        streams = (streams,)
    elif isinstance(streams, (list, tuple)):
        streams = tuple(streams)
    else:
        raise ReviewValidationError("evidence.streams must be a string or list")
    stream_list = list(streams)
    if "hold" not in stream_list:
        stream_list.insert(0, "hold")
    if sandbox_trace is not None and "sandbox" not in stream_list:
        stream_list.append("sandbox")

    if timeout_seconds is None:
        raw_timeout = evidence.get("timeout_seconds")
        if raw_timeout is None:
            timeout_seconds = max(0, int(round(entry.deadline - entry.created_at)))
        else:
            timeout_seconds = raw_timeout
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        raise ReviewValidationError("timeout_seconds must be an integer")

    selected_confidence = evidence.get("confidence", confidence)
    try:
        card = ReviewCard(
            dialogue_id=entry.dialogue_id,
            peer_id=entry.peer_id,
            message_id=entry.message_id,
            payload_sha256=entry.payload_sha256,
            facts=facts,
            sandbox_trace=sandbox_trace,
            recommendation=selected_recommendation,
            alternatives=selected_alternatives,
            confidence=selected_confidence,
            uncertainty=str(evidence.get("uncertainty", uncertainty)),
            timeout_seconds=timeout_seconds,
            default_action=selected_default,
            evidence_hashes=MappingProxyType(hashes),
            evidence_streams=tuple(stream_list),
        )
    except ReviewError:
        raise
    except (HoldError, TypeError, ValueError) as exc:
        raise ReviewValidationError(str(exc)) from exc
    return card


def render_review_card(
    card: ReviewCard, *, as_text: bool = True
) -> str | dict[str, Any]:
    """Render a sanitized operator view; no HTML tags or clickable links."""
    if not isinstance(card, ReviewCard):
        raise ReviewValidationError("card must be a ReviewCard")
    facts = [_clean_text(fact) for fact in card.facts]
    sandbox = (
        _clean_text(card.sandbox_trace)
        if card.sandbox_trace is not None
        else "not available"
    )
    decision = (
        _clean_mapping(card.reviewer_decision)
        if card.reviewer_decision is not None
        else None
    )
    if not as_text:
        return {
            "message_id": _clean_text(card.message_id),
            "dialogue_id": _clean_text(card.dialogue_id),
            "peer_id": _clean_text(card.peer_id),
            "payload_sha256": card.payload_sha256,
            "facts": facts,
            "sandbox_trace": sandbox,
            "recommendation": card.recommendation.value,
            "alternatives": [item.value for item in card.alternatives],
            "confidence": card.confidence,
            "uncertainty": _clean_text(card.uncertainty),
            "timeout_seconds": card.timeout_seconds,
            "default_action": card.default_action.value,
            "evidence_hashes": {
                _clean_text(key): _clean_text(value)
                for key, value in card.evidence_hashes.items()
            },
            "evidence_streams": [_clean_text(item) for item in card.evidence_streams],
            "reviewer_decision": decision,
        }

    lines = [
        f"Review card: {_clean_text(card.message_id)}",
        f"Dialogue: {_clean_text(card.dialogue_id)}",
        f"Peer: {_clean_text(card.peer_id)}",
        f"Payload SHA-256: {card.payload_sha256}",
        "Facts:",
    ]
    lines.extend(f"- {fact}" for fact in facts)
    lines.extend(
        [
            f"Sandbox trace: {sandbox}",
            f"Recommendation: {card.recommendation.value}",
            "Alternatives: " + ", ".join(item.value for item in card.alternatives),
            f"Confidence: {card.confidence:.3f}",
            f"Uncertainty: {_clean_text(card.uncertainty)}",
            f"Timeout: {card.timeout_seconds}s",
            f"Default on timeout: {card.default_action.value}",
            "Evidence streams: " + ", ".join(
                _clean_text(item) for item in card.evidence_streams
            ),
            "Evidence hashes: " + ", ".join(
                f"{_clean_text(key)}={_clean_text(value)}"
                for key, value in card.evidence_hashes.items()
            ),
        ]
    )
    if decision is not None:
        lines.append("Reviewer decision: " + str(decision))
    return "\n".join(lines)


def apply_decision(
    queue: HoldQueue,
    card: ReviewCard,
    action: ReviewAction | str,
    actor: str,
    reason: str,
) -> ReviewDecision:
    """Apply a bounded card action through the queue and return an audit record."""
    if not isinstance(queue, HoldQueue):
        raise ReviewValidationError("queue must be a HoldQueue")
    if not isinstance(card, ReviewCard):
        raise ReviewValidationError("card must be a ReviewCard")
    selected = _action(action)
    if selected not in card.alternatives:
        raise ReviewValidationError(
            f"action {selected.value!r} is not one of the card alternatives"
        )
    decision = queue.decide(card.message_id, selected, actor, reason)
    updated = replace(
        card,
        reviewer_decision=MappingProxyType(decision.to_dict()),
    )
    return ReviewDecision(card=updated, decision=decision)
