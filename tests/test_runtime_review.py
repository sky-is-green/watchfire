"""Tests for the runtime hold and review path."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from watchfire.hold import HoldError, HoldState
from watchfire.review import ReviewValidationError
from watchfire.runtime import WatchfireRuntime
from watchfire.runtime_config import load_runtime_config

PAYLOAD = hashlib.sha256(b"runtime review payload").hexdigest()


class Clock:
    def __init__(self) -> None:
        self.value = time.time()

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def _config(tmp_path: Path, *, hold: dict | None = None):
    secret = tmp_path / "alpha.key"
    secret.write_bytes(base64.b64encode(b"runtime-review-secret-0123456789"))
    if os.name != "nt":
        secret.chmod(0o600)
    data = {
        "schema": "watchfire.runtime/v1",
        "local_peer_id": "peer:beta",
        "state_dir": "state",
        "socket_dir": "sockets",
        "keys": [{
            "peer_id": "peer:alpha", "key_id": "key:alpha-1",
            "secret_file": "alpha.key",
        }],
        "grants": [{
            "sender": "peer:alpha", "recipient": "peer:beta",
            "capabilities": ["text.summarize"],
        }],
        "limits": {"hold": hold or {}},
    }
    path = tmp_path / "runtime.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_runtime_config(path)


def _hold(runtime: WatchfireRuntime, message_id: str, *, ttl: float = 60.0):
    return runtime.hold_queue.hold(
        dialogue_id="dlg-review",
        peer_id="peer:alpha",
        message_id=message_id,
        payload_sha256=PAYLOAD,
        reason_code="judge.hold",
        rule_ids=("judge.hold",),
        ttl_seconds=ttl,
    )


def test_review_card_is_bounded_and_sanitized(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    _hold(runtime, "msg-review-0001")
    card = runtime.review_card("msg-review-0001")
    assert card.message_id == "msg-review-0001"
    assert card.default_action.value == "drop"
    assert card.recommendation.value == "drop"
    assert "payload_sha256" in card.evidence_hashes
    assert card.evidence_streams == ("hold", "trace")
    assert any("payload_sha256:" in fact for fact in card.facts)
    assert "runtime review payload" not in " ".join(card.facts)


def test_drop_and_release_append_audit(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    _hold(runtime, "msg-review-0002")
    dropped = runtime.apply_review(
        "msg-review-0002", "drop", "alice", "confirmed hostile intent")
    assert dropped.decision.entry.state is HoldState.DROPPED
    records = runtime.ledger.read_connection("conn-msg-review-0002")
    assert [record.stage for record in records] == ["audited"]
    assert records[0].decision["action"] == "drop"
    assert records[0].decision["reason_code"] == "human_review"
    assert records[0].actor["id"] == "alice"

    _hold(runtime, "msg-review-0003")
    released = runtime.apply_review(
        "msg-review-0003", "release_text_only", "alice", "safe quoted text")
    assert released.decision.entry.state is HoldState.RELEASED_TEXT_ONLY
    assert released.decision.release is not None
    released_record = runtime.hold_queue.release("msg-review-0003")
    assert released_record is not None


def test_timeout_expires_to_drop(tmp_path):
    clock = Clock()
    runtime = WatchfireRuntime(_config(tmp_path), clock=clock, fsync=False)
    _hold(runtime, "msg-review-0004", ttl=5.0)
    clock.advance(10.0)
    expired = runtime.expire_holds()
    assert len(expired) == 1
    assert expired[0].state is HoldState.EXPIRED
    records = runtime.ledger.read_connection("conn-msg-review-0004")
    assert [record.stage for record in records] == ["audited"]
    assert records[0].decision["action"] == "drop"
    assert records[0].decision["reason_code"] == "review.timeout"
    with pytest.raises(ReviewValidationError, match="still be held"):
        runtime.review_card("msg-review-0004")


def test_unknown_hold_rejected(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    with pytest.raises(HoldError, match="no hold entry"):
        runtime.review_card("msg-review-missing")
