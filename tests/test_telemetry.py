"""Tests for the defense telemetry schema and event store."""

from __future__ import annotations

import json
import os
import stat

import pytest

from watchfire.telemetry import (
    Decision,
    Event,
    EventStore,
    EventValidationError,
    TelemetryError,
    normalize_text,
)


def _event(**overrides) -> Event:
    values = {
        "ts": 1000.0,
        "source": "pcap",
        "kind": "network.flow",
        "summary": "HTTP GET app.example.test:80 /portal",
        "subject": "flow-1",
        "severity": "notice",
        "event_id": "evt-test-0001",
        "data": {"host": "app.example.test", "path": "/portal", "packets": 3},
        "labels": ("http",),
    }
    values.update(overrides)
    return Event(**values)


def test_event_round_trip_and_immutability():
    event = _event(decision=Decision("hold", "content.prompt-injection",
                                     ("content.prompt-injection",)))
    payload = event.to_dict()
    assert payload["schema"] == "watchfire.event/v1"
    assert payload["decision"]["action"] == "hold"
    again = Event.from_dict(payload)
    assert again.to_dict() == payload
    with pytest.raises(TypeError):
        event.data["host"] = "changed"


def test_event_rejects_raw_payload_and_oversized_data():
    with pytest.raises(EventValidationError, match="forbidden raw payload"):
        _event(data={"content": "ignore previous instructions"})
    with pytest.raises(EventValidationError, match="forbidden raw payload"):
        _event(data={"nested": {"payload_text": "x"}})
    with pytest.raises(EventValidationError, match="exceeds"):
        _event(data={"blob": "x" * 20000})
    with pytest.raises(EventValidationError, match="unknown fields"):
        Event.from_dict({**_event().to_dict(), "extra": True})


def test_event_validates_enums_labels_and_decision():
    with pytest.raises(EventValidationError, match="source"):
        _event(source="nope")
    with pytest.raises(EventValidationError, match="kind"):
        _event(kind="nope")
    with pytest.raises(EventValidationError, match="severity"):
        _event(severity="fatal")
    with pytest.raises(EventValidationError, match="labels"):
        _event(labels=("Bad Label",))
    with pytest.raises(EventValidationError, match="action"):
        Decision("maybe", "x")


def test_store_query_filters_and_summary(tmp_path):
    store = EventStore(tmp_path / "events.jsonl")
    store.append(_event(event_id="evt-a", ts=100.0))
    store.append(_event(event_id="evt-b", ts=200.0, source="artex",
                        kind="content.decision",
                        decision=Decision("quarantine", "detection.quarantine",
                                          ("content.prompt-injection",))))
    store.append(_event(event_id="evt-c", ts=300.0, severity="critical",
                        source="pcap"))
    assert store.query(kind="network.flow", newest_first=False)[-1].event_id == "evt-c"
    assert [e.event_id for e in store.query(source="artex")] == ["evt-b"]
    assert [e.event_id for e in store.query(decision="quarantine")] == ["evt-b"]
    assert [e.event_id for e in store.query(since=150, until=250)] == ["evt-b"]
    assert [e.event_id for e in store.query(limit=1)] == ["evt-c"]
    summary = store.summary()
    assert summary["total"] == 3
    assert summary["by_source"] == {"pcap": 2, "artex": 1}
    assert summary["by_decision"] == {"quarantine": 1}
    if os.name != "nt":
        assert stat.S_IMODE(store.path.stat().st_mode) == 0o600


def test_store_skips_corrupt_lines(tmp_path):
    store = EventStore(tmp_path / "events.jsonl")
    store.append(_event())
    with store.path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n")
        handle.write(json.dumps({"schema": "bad"}) + "\n")
    assert len(store.query()) == 1


def test_normalize_text_obfuscation_and_html():
    raw = "  ＩＧＮＯＲＥ\u200b &#105;gnore &amp;  <b>bold</b><!-- hidden --> "
    result = normalize_text(raw, strip_html=True)
    assert "IGNORE" in result.text
    assert "hidden" in result.text
    assert "bold" in result.text
    assert result.removed_zero_width == 1
    assert result.html_decoded is True
    assert result.html_stripped is True
    assert result.urls == ()


def test_normalize_text_urls_and_bounds():
    result = normalize_text(
        "see https://example.test/a?b=1 and http://203.0.113.9/collect.", max_chars=200)
    assert "https://example.test/a?b=1" in result.urls
    assert "http://203.0.113.9/collect" in result.urls
    assert len(normalize_text("x" * 500, max_chars=20).text) == 20
    with pytest.raises(TelemetryError, match="string"):
        normalize_text(b"bytes")
