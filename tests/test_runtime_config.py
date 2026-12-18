"""Tests for the strict runtime configuration loader."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from watchfire.runtime_config import (
    RuntimeConfigError,
    load_runtime_config,
)

SECRET = b"runtime-test-secret-0123456789"  # 30 bytes


def _write_config(tmp_path: Path, **overrides) -> Path:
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
            "peer_id": "peer:alpha",
            "key_id": "key:alpha-1",
            "secret_file": "alpha.key",
            "trust": "authenticated",
        }],
        "grants": [{
            "sender": "peer:alpha",
            "recipient": "peer:beta",
            "capabilities": ["text.summarize", "text.echo"],
        }],
        "egress": [{
            "agent_id": "peer:beta",
            "destination": "example.internal",
            "port": 443,
            "protocol": "tcp",
            "capability": "net.fetch",
        }],
        "policy": {"rate_capacity": 4, "rate_refill_per_s": 1.5},
        "limits": {
            "broker": {"max_connections": 2},
            "buffer": {"max_entries": 10, "ttl_seconds": 30},
            "hold": {"max_entries": 5, "max_extensions": 1},
        },
    }
    data.update(overrides)
    path = tmp_path / "runtime.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_minimal_config_and_builders(tmp_path):
    config = load_runtime_config(_write_config(tmp_path))
    assert config.local_peer_id == "peer:beta"
    assert config.state_dir == (tmp_path / "state").resolve()
    assert config.socket_dir == (tmp_path / "sockets").resolve()
    assert config.trace_path == (tmp_path / "state" / "trace.ndjson").resolve()
    assert config.evidence_dir == (tmp_path / "state" / "evidence").resolve()
    assert config.judge == "rule"
    assert config.handler == "noop"
    assert config.inbound_socket().name == "inbound.sock"
    assert config.egress_socket().name == "egress.sock"
    assert config.broker_limits.max_connections == 2
    assert config.buffer_settings["max_entries"] == 10
    assert config.hold_settings["max_extensions"] == 1

    registry = config.build_registry()
    key = registry.get_key("peer:alpha", "key:alpha-1")
    assert key is not None
    assert key.secret == SECRET

    policy = config.build_relay_policy()
    assert policy.allows("peer:alpha", "peer:beta", "text.summarize")
    assert not policy.allows("peer:alpha", "peer:beta", "text.classify")
    assert policy.rate_capacity == 4

    egress = config.build_egress_policy()
    assert egress.allows(
        agent_id="peer:beta", destination="example.internal", port=443,
        protocol="tcp", capability="net.fetch")
    assert not egress.allows(
        agent_id="peer:beta", destination="example.internal", port=443,
        protocol="tcp", capability="net.other")

    public = config.public_dict()
    assert "alpha.key" in json.dumps(public)
    assert base64.b64encode(SECRET).decode() not in json.dumps(public)


def test_unknown_top_level_field_rejected(tmp_path):
    with pytest.raises(RuntimeConfigError, match="unknown fields"):
        load_runtime_config(_write_config(tmp_path, extra=True))


def test_schema_and_judge_validation(tmp_path):
    with pytest.raises(RuntimeConfigError, match="schema"):
        load_runtime_config(_write_config(tmp_path, schema="v2"))
    with pytest.raises(RuntimeConfigError, match="judge"):
        load_runtime_config(_write_config(tmp_path, judge="linear"))
    with pytest.raises(RuntimeConfigError, match="sensor"):
        load_runtime_config(_write_config(tmp_path, sensor={"mode": "l6"}))


def test_grant_recipient_must_be_local(tmp_path):
    with pytest.raises(RuntimeConfigError, match="recipient must be"):
        load_runtime_config(_write_config(tmp_path, grants=[{
            "sender": "peer:alpha", "recipient": "peer:gamma",
            "capabilities": ["text.summarize"],
        }]))


def test_forbidden_capability_rejected(tmp_path):
    with pytest.raises(RuntimeConfigError, match="forbidden"):
        load_runtime_config(_write_config(tmp_path, grants=[{
            "sender": "peer:alpha", "recipient": "peer:beta",
            "capabilities": ["shell.exec"],
        }]))


def test_duplicate_key_and_egress_rejected(tmp_path):
    duplicate_key = {
        "peer_id": "peer:alpha", "key_id": "key:alpha-1",
        "secret_file": "alpha.key",
    }
    with pytest.raises(RuntimeConfigError, match="duplicates key"):
        load_runtime_config(_write_config(
            tmp_path, keys=[duplicate_key, dict(duplicate_key)]))
    rule = {
        "agent_id": "peer:beta", "destination": "example.internal",
        "port": 443, "protocol": "tcp", "capability": "net.fetch",
    }
    with pytest.raises(RuntimeConfigError, match="duplicates an egress rule"):
        load_runtime_config(_write_config(tmp_path, egress=[rule, dict(rule)]))


def test_unknown_limit_field_rejected_and_values_checked(tmp_path):
    with pytest.raises(RuntimeConfigError, match="unknown fields"):
        load_runtime_config(_write_config(
            tmp_path, limits={"broker": {"nope": 1}}))
    with pytest.raises(RuntimeConfigError, match="max_connections"):
        load_runtime_config(_write_config(
            tmp_path, limits={"broker": {"max_connections": 0}}))


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_secret_permissions_are_enforced(tmp_path):
    path = _write_config(tmp_path)
    (tmp_path / "alpha.key").chmod(0o644)
    with pytest.raises(RuntimeConfigError, match="0600"):
        load_runtime_config(path)


def test_short_secret_rejected(tmp_path):
    path = _write_config(tmp_path)
    (tmp_path / "alpha.key").write_text("c2hvcnQ=")  # "short"
    (tmp_path / "alpha.key").chmod(0o600)
    with pytest.raises(RuntimeConfigError, match="at least 16 bytes"):
        load_runtime_config(path)


def test_missing_secret_rejected(tmp_path):
    path = _write_config(tmp_path)
    (tmp_path / "alpha.key").unlink()
    with pytest.raises(RuntimeConfigError, match="cannot read secret"):
        load_runtime_config(path)


def test_sensor_block_is_optional_and_strict(tmp_path):
    model_dir = tmp_path / "model"
    model_dir.mkdir()
    config = load_runtime_config(_write_config(
        tmp_path, sensor={"adapter": "l6", "model_dir": "model",
                          "max_chars": 1024}))
    assert config.sensor_adapter == "l6"
    assert config.sensor_model_dir == model_dir.resolve()
    assert config.sensor_max_chars == 1024
    assert config.public_dict()["sensor"]["adapter"] == "l6"

    with pytest.raises(RuntimeConfigError, match="adapter"):
        load_runtime_config(_write_config(
            tmp_path, sensor={"adapter": "l5", "model_dir": "model"}))
    with pytest.raises(RuntimeConfigError, match="does not exist"):
        load_runtime_config(_write_config(
            tmp_path, sensor={"adapter": "l6", "model_dir": "missing"}))
