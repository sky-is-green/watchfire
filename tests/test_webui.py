"""Tests for the read-only Watchfire console."""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

import pytest

from watchfire.telemetry import Decision, Event, EventStore
from watchfire.webui.server import make_server

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "examples/rules.example.json"


def fetch(url: str) -> tuple[int, bytes]:
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.status, response.read()


@pytest.fixture()
def console():
    server, url = make_server("127.0.0.1", 0, rules=str(RULES),
                              ledger=None, hive_url=None)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_status_and_health(console):
    status, body = fetch(console + "api/health")
    assert status == 200
    assert json.loads(body)["ok"] is True
    status, body = fetch(console + "api/status")
    payload = json.loads(body)
    assert payload["rules"]["ok"] is True
    assert payload["rules"]["rules"] == 5
    assert payload["judge"]["selected"] == "structured-rule-judge"


def test_rules_and_empty_ledger(console):
    _, body = fetch(console + "api/rules")
    payload = json.loads(body)
    assert payload["ok"] is True
    assert len(payload["rules"]) == 5
    _, body = fetch(console + "api/ledger")
    payload = json.loads(body)
    assert payload["rows"] == []


def test_static_shell(console):
    status, body = fetch(console)
    assert status == 200
    assert b"WATCHFIRE" in body
    assert b'data-page="cockpit"' in body


def test_cockpit_apis(tmp_path):
    store = EventStore(tmp_path / "events.jsonl")
    store.append(Event(
        ts=100.0, source="pcap", kind="network.flow",
        summary="HTTP GET app.example.test:80 /portal",
        subject="10.0.0.1:41000->10.0.0.2:80",
        labels=("http",), data={"hosts": ["app.example.test"], "packets": 2}))
    store.append(Event(
        ts=101.0, source="pcap", kind="content.decision",
        summary="HTTP GET app.example.test /portal matched content.prompt-injection",
        decision=Decision("quarantine", "detection.quarantine",
                          ("content.prompt-injection",)),
        labels=("prompt_injection",), severity="critical",
        data={"http": {"method": "GET", "host": "app.example.test"}}))
    server, url = make_server("127.0.0.1", 0, rules=str(RULES), ledger=None,
                              hive_url=None, events=str(store.path))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _, body = fetch(url + "api/cockpit/events")
        payload = json.loads(body)
        assert len(payload["events"]) == 2
        _, body = fetch(url + "api/cockpit/events?kind=content.decision&decision=quarantine")
        filtered = json.loads(body)["events"]
        assert len(filtered) == 1
        assert filtered[0]["decision"]["action"] == "quarantine"
        _, body = fetch(url + "api/cockpit/summary")
        summary = json.loads(body)
        assert summary["total"] == 2
        assert summary["by_kind"]["network.flow"] == 1
        assert summary["by_decision"] == {"quarantine": 1}
        _, body = fetch(url + "api/config")
        assert json.loads(body)["events"] == str(store.path)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_cockpit_without_event_store(console):
    _, body = fetch(console + "api/cockpit/events")
    payload = json.loads(body)
    assert payload["configured"] is None
    assert payload["events"] == []
    _, body = fetch(console + "api/cockpit/summary")
    assert json.loads(body)["total"] == 0


def test_non_loopback_refused():
    with pytest.raises(ValueError):
        make_server("0.0.0.0", 0, rules=str(RULES), ledger=None,
                    hive_url=None)
