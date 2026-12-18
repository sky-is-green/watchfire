"""Tests for the shared Watchfire runtime assembly."""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

from watchfire.runtime import WatchfireRuntime
from watchfire.runtime_config import load_runtime_config

SECRET = b"runtime-test-secret-0123456789"


def _config(tmp_path: Path):
    secret = tmp_path / "alpha.key"
    secret.write_bytes(base64.b64encode(SECRET))
    if os.name != "nt":
        secret.chmod(0o600)
    data = {
        "schema": "watchfire.runtime/v1",
        "local_peer_id": "peer:beta",
        "state_dir": "state",
        "socket_dir": "sockets",
        "judge": "rule",
        "handler": "noop",
        "keys": [{
            "peer_id": "peer:alpha", "key_id": "key:alpha-1",
            "secret_file": "alpha.key",
        }],
        "grants": [{
            "sender": "peer:alpha", "recipient": "peer:beta",
            "capabilities": ["text.summarize"],
        }],
        "egress": [{
            "agent_id": "peer:beta", "destination": "example.internal",
            "port": 443, "protocol": "tcp", "capability": "net.fetch",
        }],
    }
    path = tmp_path / "runtime.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_runtime_config(path)


def test_runtime_assembles_shared_state(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    assert runtime.inbound.ledger is runtime.ledger
    assert runtime.egress.ledger is runtime.ledger
    assert runtime.inbound.hold_queue is runtime.hold_queue
    assert runtime.egress.hold_queue is runtime.hold_queue
    assert runtime.inbound.judge is runtime.judge
    assert runtime.egress.judge is runtime.judge
    assert runtime.judge_name == "structured-rule-judge"
    status = runtime.status()
    assert status["started"] is False
    assert status["serving"] is False
    assert status["judge"]["selected"] == "rule"
    assert status["holds"] == 0
    assert runtime.verify_ledger()["ok"] is True


def test_start_stop_and_status(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    runtime.start()
    try:
        for name in ("inbound.sock", "egress.sock"):
            path = tmp_path / "sockets" / name
            assert path.exists()
            assert stat.S_ISSOCK(path.stat().st_mode)
        status = runtime.status()
        assert status["started"] is True
        assert status["serving"] is False
    finally:
        runtime.stop()
    assert not (tmp_path / "sockets" / "inbound.sock").exists()
    assert not (tmp_path / "sockets" / "egress.sock").exists()
    assert runtime.status()["started"] is False


def test_start_serving_is_idempotent_and_stops(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    runtime.start_serving()
    runtime.start_serving()
    assert runtime.status()["serving"] is True
    assert all(thread.is_alive() for thread in runtime._threads)
    runtime.stop()
    assert runtime.status()["serving"] is False
    assert not any(thread.is_alive() for thread in runtime._threads)


def test_stop_before_start_is_safe(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    runtime.stop()
    runtime.close()
    assert runtime.status()["started"] is False
