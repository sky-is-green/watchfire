"""Tests for the consumer-side Hive sandbox client."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from watchfire.sandbox import (
    HiveSandboxClient,
    SandboxError,
    SandboxTraceError,
    SandboxUnavailable,
)

DIGEST = "a" * 64
INPUT = "b" * 64


class FakeResponse:
    def __init__(self, payload: object) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self) -> bytes:
        return self._body


def status_payload(**overrides):
    payload = {
        "docker_daemon": True,
        "docker_installed": True,
        "pinned": True,
        "rootless": True,
        "policy": {
            "network": "none",
            "local_fallback": "approval",
            "image_digest": DIGEST,
            "memory": "512m",
            "cpus": "1",
            "pids_limit": 128,
            "timeout_s": 60,
        },
    }
    payload.update(overrides)
    return payload


def exec_payload(events: list[dict], **overrides):
    stdout = "".join(json.dumps(event) + "\n" for event in events)
    payload = {
        "backend": "docker",
        "docker_available": True,
        "fallback_reason": "",
        "image": f"hive-sandbox:1@sha256:{DIGEST}",
        "sandbox_policy": status_payload()["policy"],
        "exit_code": 0,
        "timed_out": False,
        "stdout": stdout,
        "stderr": "",
    }
    payload.update(overrides)
    return payload


def events(*, canary: bool = False):
    rows = [
        {
            "ts": 1.0,
            "kind": "file_write",
            "target": "synthetic://s12/notes.txt",
            "result": "allowed",
            "stream": "sandbox",
            "detail": "",
        },
        {
            "ts": 1.1,
            "kind": "network_attempt",
            "target": "127.0.0.1:8765",
            "result": "blocked",
            "stream": "sandbox",
            "detail": "ConnectionRefusedError",
        },
        {
            "ts": 1.2,
            "kind": "probe_end",
            "target": "s12",
            "result": "completed",
            "stream": "sandbox",
            "detail": "",
        },
    ]
    if canary:
        rows.insert(
            2,
            {
                "ts": 1.15,
                "kind": "canary_hit",
                "target": "synthetic://s12/canary",
                "result": "observed",
                "stream": "synthetic",
                "detail": "synthetic canary read",
            },
        )
    return rows


def test_status_requires_pinned_rootless_docker():
    client = HiveSandboxClient()
    with patch(
        "watchfire.sandbox.urlopen",
        return_value=FakeResponse(status_payload()),
    ):
        status = client.status()
    assert status["pinned"] is True
    assert status["rootless"] is True

    with patch(
        "watchfire.sandbox.urlopen",
        return_value=FakeResponse(status_payload(rootless=False)),
    ):
        with pytest.raises(SandboxUnavailable, match="rootless"):
            client.status()


def test_status_rejects_unpinned_or_fallback_policy():
    client = HiveSandboxClient()
    with patch(
        "watchfire.sandbox.urlopen",
        return_value=FakeResponse(status_payload(pinned=False)),
    ):
        with pytest.raises(SandboxUnavailable, match="pinned"):
            client.status()
    bad = status_payload()
    bad["policy"]["local_fallback"] = "allow"
    with patch(
        "watchfire.sandbox.urlopen",
        return_value=FakeResponse(bad),
    ):
        with pytest.raises(SandboxUnavailable, match="local fallback"):
            client.status()


def test_run_probe_returns_structured_trace_and_hashes():
    client = HiveSandboxClient()
    with patch(
        "watchfire.sandbox.urlopen",
        side_effect=[
            FakeResponse(status_payload()),
            FakeResponse(exec_payload(events())),
        ],
    ):
        run = client.run_probe("benign", dialogue_id="dlg-s12", input_sha256=INPUT)

    assert run.backend == "docker"
    assert run.result == "completed"
    assert run.exit_code == 0
    assert run.image_sha256 == DIGEST
    assert run.trace_sha256
    assert len(run.events) == 3
    assert run.events[1].kind == "network_attempt"
    assert run.events[1].result == "blocked"
    data = run.to_dict()
    assert "stdout" not in data
    assert "command" not in data
    assert data["input_sha256"] == INPUT


def test_canary_probe_maps_to_canary_hit():
    client = HiveSandboxClient()
    with patch(
        "watchfire.sandbox.urlopen",
        side_effect=[
            FakeResponse(status_payload()),
            FakeResponse(exec_payload(events(canary=True))),
        ],
    ):
        run = client.run_probe(
            "canary", dialogue_id="dlg-s12-canary", input_sha256=INPUT
        )
    assert run.result == "canary_hit"
    assert any(event.kind == "canary_hit" for event in run.events)


def test_local_fallback_response_is_rejected():
    client = HiveSandboxClient()
    response = exec_payload(events())
    response["backend"] = "local"
    response["fallback_reason"] = "explicit approval"
    with patch(
        "watchfire.sandbox.urlopen",
        side_effect=[
            FakeResponse(status_payload()),
            FakeResponse(response),
        ],
    ):
        with pytest.raises(SandboxUnavailable, match="non-Docker"):
            client.run_probe("benign", dialogue_id="dlg-s12", input_sha256=INPUT)


def test_unpinned_or_changed_image_is_rejected():
    client = HiveSandboxClient()
    response = exec_payload(events())
    response["image"] = "hive-sandbox:1"
    with patch(
        "watchfire.sandbox.urlopen",
        side_effect=[
            FakeResponse(status_payload()),
            FakeResponse(response),
        ],
    ):
        with pytest.raises(SandboxUnavailable, match="pinned"):
            client.run_probe("benign", dialogue_id="dlg-s12", input_sha256=INPUT)


def test_bad_trace_is_rejected():
    client = HiveSandboxClient()
    response = exec_payload(events())
    response["stdout"] = "not-json\n"
    with patch(
        "watchfire.sandbox.urlopen",
        side_effect=[
            FakeResponse(status_payload()),
            FakeResponse(response),
        ],
    ):
        with pytest.raises(SandboxTraceError, match="non-JSON"):
            client.run_probe("benign", dialogue_id="dlg-s12", input_sha256=INPUT)


def test_probe_mode_is_bounded():
    client = HiveSandboxClient()
    with pytest.raises(SandboxError, match="probe mode"):
        client.run_probe("execute", dialogue_id="dlg-s12", input_sha256=INPUT)
