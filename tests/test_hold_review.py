"""Tests for the bounded hold queue and sanitized review cards."""

from __future__ import annotations

from dataclasses import replace

import pytest

from watchfire.hold import (
    HoldEntry,
    HoldLimitError,
    HoldNotFound,
    HoldQueue,
    HoldState,
    InvalidHoldAction,
    ReleaseRecord,
    ReviewAction,
)
from watchfire.review import (
    ReviewCard,
    ReviewDecision,
    ReviewValidationError,
    apply_decision,
    build_review_card,
    render_review_card,
)


PAYLOAD = "a" * 64


class Clock:
    def __init__(self, value: float = 100.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


def entry(queue: HoldQueue, message_id: str = "msg-1") -> HoldEntry:
    return queue.hold(
        "dialogue-1",
        "peer:alpha",
        message_id,
        PAYLOAD,
        "detection.hold",
        rule_ids=("rule.one", "rule.two"),
        ttl_seconds=10.0,
    )


def evidence() -> dict:
    return {
        "facts": [
            "observed: a quoted instruction was present",
            "<script>alert(1)</script> and https://example.invalid/path",
        ],
        "sandbox_trace": "sandbox://trace-1",
        "streams": ["observed", "sandbox"],
        "evidence_hashes": {
            "bundle_sha256": "b" * 64,
            "trace_sha256": "c" * 64,
        },
    }


def test_hold_is_held_and_not_released():
    queue = HoldQueue(clock=Clock())
    held = entry(queue)

    assert held.state is HoldState.HELD
    assert held.decision is None
    assert queue.release(held.entry_id) is None
    assert queue.get(held.entry_id) == held
    assert queue.list() == [held]


def test_timeout_defaults_to_drop():
    clock = Clock(100.0)
    queue = HoldQueue(clock=clock, max_hold_seconds=30.0)
    held = entry(queue, "msg-timeout")

    clock.value = 111.0
    expired = queue.expire()

    assert expired == [queue.get("msg-timeout")]
    updated = queue.get("msg-timeout")
    assert updated is not None
    assert updated.state is HoldState.EXPIRED
    assert updated.decision is not None
    assert updated.decision["action"] == "drop"
    assert updated.decision["actor"] == "system:timeout"
    assert queue.release("msg-timeout") is None


def test_extend_hold_is_bounded_and_keeps_entry_held():
    clock = Clock(100.0)
    queue = HoldQueue(clock=clock, max_extensions=1, max_hold_seconds=10.0)
    held = entry(queue, "msg-extend")

    first = queue.decide(
        held.entry_id, ReviewAction.EXTEND_HOLD, "operator:one", "need context"
    )
    assert first.entry.state is HoldState.HELD
    assert first.entry.extensions == 1
    assert first.entry.deadline == 120.0
    assert len(first.entry.history) == 1

    with pytest.raises(HoldLimitError, match="max_extensions"):
        queue.decide(
            held.entry_id,
            ReviewAction.EXTEND_HOLD,
            "operator:one",
            "again",
        )


def test_invalid_actions_and_unknown_entries_are_rejected():
    queue = HoldQueue(clock=Clock())
    held = entry(queue)

    with pytest.raises(InvalidHoldAction):
        queue.decide(held.entry_id, "execute", "operator:one", "run it")
    with pytest.raises(InvalidHoldAction):
        queue.decide(held.entry_id, "release_text_only ", "operator:one", "typo")
    with pytest.raises(HoldNotFound):
        queue.decide("missing", ReviewAction.DROP, "operator:one", "drop")
    with pytest.raises(ValueError, match="actor"):
        queue.decide(held.entry_id, ReviewAction.DROP, " ", "drop")
    with pytest.raises(ValueError, match="reason"):
        queue.decide(held.entry_id, ReviewAction.DROP, "operator:one", " ")


def test_release_is_text_only_and_carries_hashes():
    queue = HoldQueue(clock=Clock())
    held = entry(queue, "msg-release")

    decision = queue.decide(
        held.entry_id,
        ReviewAction.RELEASE_TEXT_ONLY,
        "operator:one",
        "text-only release approved",
    )

    assert decision.entry.state is HoldState.RELEASED_TEXT_ONLY
    assert decision.release is not None
    release = decision.release
    assert release.payload_sha256 == PAYLOAD
    assert "content" not in release.to_dict()
    assert "Text-only release approved" in release.text
    assert "http" not in release.text
    assert set(release.evidence_hashes) == {
        "payload_sha256",
        "message_id_sha256",
    }
    assert release.evidence_hashes["payload_sha256"] == PAYLOAD
    assert queue.release(held.entry_id) == release
    assert queue.get(held.entry_id).decision["release"]["payload_sha256"] == PAYLOAD


def test_queue_is_bounded_and_duplicate_ids_are_rejected():
    queue = HoldQueue(clock=Clock(), max_entries=2)

    entry(queue, "msg-a")
    entry(queue, "msg-b")
    with pytest.raises(HoldLimitError, match="full"):
        entry(queue, "msg-c")
    with pytest.raises(ValueError, match="already held"):
        entry(queue, "msg-a")


def test_hold_duration_is_bounded():
    queue = HoldQueue(clock=Clock(), max_hold_seconds=10.0)
    with pytest.raises(HoldLimitError, match="exceeds"):
        queue.hold(
            "dialogue-1",
            "peer:alpha",
            "msg-long",
            PAYLOAD,
            "detection.hold",
            ttl_seconds=11.0,
        )


def test_review_card_is_bounded_and_render_is_sanitized():
    queue = HoldQueue(clock=Clock())
    held = entry(queue)
    card = build_review_card(
        held,
        evidence(),
        recommendation=ReviewAction.RELEASE_TEXT_ONLY,
        timeout_seconds=10,
    )

    assert isinstance(card, ReviewCard)
    assert 2 <= len(card.alternatives) <= 4
    assert card.recommendation in card.alternatives
    assert card.default_action is ReviewAction.DROP
    assert "hold" in card.evidence_streams
    assert "sandbox" in card.evidence_streams

    text = render_review_card(card)
    assert isinstance(text, str)
    assert "<script>" not in text
    assert "https://" not in text
    assert "www." not in text
    assert "](" not in text
    assert "observed: a quoted instruction" in text
    assert "Evidence streams:" in text

    rendered = render_review_card(card, as_text=False)
    assert isinstance(rendered, dict)
    assert all("<" not in fact for fact in rendered["facts"])
    assert rendered["sandbox_trace"] == "sandbox://trace-1"
    assert rendered["evidence_hashes"]["bundle_sha256"] == "b" * 64


def test_review_card_rejects_unbounded_or_inconsistent_alternatives():
    queue = HoldQueue(clock=Clock())
    held = entry(queue)
    with pytest.raises(ReviewValidationError, match="2-4"):
        build_review_card(
            held,
            evidence(),
            alternatives=(
                ReviewAction.DROP,
                ReviewAction.EXTEND_HOLD,
                ReviewAction.RELEASE_TEXT_ONLY,
                ReviewAction.ESCALATE,
                ReviewAction.DROP,
            ),
        )
    with pytest.raises(ReviewValidationError, match="recommendation"):
        build_review_card(
            held,
            evidence(),
            recommendation=ReviewAction.ESCALATE,
            alternatives=(ReviewAction.DROP, ReviewAction.RELEASE_TEXT_ONLY),
        )
    with pytest.raises(ReviewValidationError, match="default_action"):
        build_review_card(held, evidence(), default_action=ReviewAction.ESCALATE)


def test_apply_decision_delegates_and_records_audit():
    queue = HoldQueue(clock=Clock())
    held = entry(queue, "msg-apply")
    card = build_review_card(held, evidence())

    result = apply_decision(
        queue,
        card,
        ReviewAction.RELEASE_TEXT_ONLY,
        "operator:two",
        "approved text-only release",
    )

    assert isinstance(result, ReviewDecision)
    assert result.decision.entry.state is HoldState.RELEASED_TEXT_ONLY
    assert result.card.reviewer_decision is not None
    assert result.card.reviewer_decision["action"] == "release_text_only"
    assert queue.get("msg-apply").state is HoldState.RELEASED_TEXT_ONLY
    assert queue.release("msg-apply") is not None
    payload = result.to_dict()
    assert payload["decision"]["actor"] == "operator:two"
    assert payload["card"]["reviewer_decision"]["action"] == "release_text_only"


def test_apply_decision_rejects_action_outside_card_alternatives():
    queue = HoldQueue(clock=Clock())
    held = entry(queue)
    card = build_review_card(
        held,
        evidence(),
        alternatives=(ReviewAction.DROP, ReviewAction.EXTEND_HOLD),
    )
    with pytest.raises(ReviewValidationError, match="card alternatives"):
        apply_decision(
            queue,
            card,
            ReviewAction.RELEASE_TEXT_ONLY,
            "operator:two",
            "not offered",
        )


def test_expired_entry_cannot_be_reviewed():
    clock = Clock(100.0)
    queue = HoldQueue(clock=clock)
    held = entry(queue, "msg-expired")
    clock.value = 111.0
    queue.expire()
    with pytest.raises(ReviewValidationError, match="held"):
        build_review_card(queue.get("msg-expired"), evidence())


def test_rule_ids_must_not_be_a_bare_string():
    queue = HoldQueue(clock=Clock())
    with pytest.raises(ValueError, match="rule_ids"):
        queue.hold(
            "dialogue-1",
            "peer:alpha",
            "msg-rules",
            PAYLOAD,
            "detection.hold",
            rule_ids="rule.one",
        )


def test_release_record_rejects_active_text():
    with pytest.raises(ValueError, match="HTML"):
        ReleaseRecord(
            "dialogue-1",
            "peer:alpha",
            "msg-1",
            PAYLOAD,
            "<script>alert(1)</script>",
            {"payload_sha256": PAYLOAD},
            100.0,
        )
    with pytest.raises(ValueError, match="links"):
        ReleaseRecord(
            "dialogue-1",
            "peer:alpha",
            "msg-1",
            PAYLOAD,
            "see https://example.invalid/x",
            {"payload_sha256": PAYLOAD},
            100.0,
        )


def test_review_card_rejects_non_sequence_facts():
    queue = HoldQueue(clock=Clock())
    held = entry(queue)
    card = build_review_card(held, evidence())
    with pytest.raises(ReviewValidationError, match="facts"):
        replace(card, facts="one string is not a sequence of facts")
