"""Tests for detached console records and the ``ui`` lifecycle."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from watchfire import cli, serve_state
from watchfire.webui.server import health_ok

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "examples/rules.example.json"


def _isolate(tmp_path, monkeypatch):
    monkeypatch.setenv(serve_state.STATE_ENV, str(tmp_path / "state"))


def test_console_name_validation(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    assert serve_state.validate_name("console-1") == "console-1"
    for bad in ("", "../x", "a b", "-leading", "x" * 65):
        try:
            serve_state.validate_name(bad)
        except ValueError:
            pass
        else:  # pragma: no cover - the assert is the failure path
            raise AssertionError(f"{bad!r} should be rejected")


def test_record_roundtrip_and_ownership(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    record = {
        "name": "console",
        "pid": os.getpid(),
        "cmdline": serve_state.pid_cmdline(os.getpid()),
        "started_at": time.time(),
        "url": "http://127.0.0.1:1/",
    }
    path = serve_state.write_record(record)
    assert path.is_file()
    loaded = serve_state.read_record("console")
    assert loaded is not None
    assert loaded["pid"] == os.getpid()
    assert loaded["url"] == record["url"]
    assert serve_state.pid_matches(loaded)
    assert serve_state.list_records()[0]["name"] == "console"
    assert serve_state.remove_owned("console", os.getpid() + 1) is False
    assert serve_state.remove_owned("console", os.getpid()) is True
    assert serve_state.read_record("console") is None


def test_status_prunes_stale_record(tmp_path, monkeypatch, capsys):
    _isolate(tmp_path, monkeypatch)
    serve_state.write_record({
        "name": "stale", "pid": 999_999_999, "cmdline": "gone",
        "started_at": time.time(),
    })
    assert cli.main(["ui", "status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["consoles"] == []
    assert not serve_state.record_path("stale").exists()


def test_detached_console_lifecycle(tmp_path, monkeypatch, capsys):
    _isolate(tmp_path, monkeypatch)
    name = f"test-{os.getpid()}"
    assert cli.main([
        "ui", "--detach", "--name", name, "--port", "0", "--no-open",
        "--rules", str(RULES),
    ]) == 0
    assert "detached" in capsys.readouterr().out

    assert cli.main(["ui", "status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    record = next(item for item in payload["consoles"] if item["name"] == name)
    assert health_ok(record["url"])
    assert serve_state.pid_alive(record["pid"])
    pid = int(record["pid"])

    assert cli.main(["ui", "logs", "--name", name, "--lines", "10"]) == 0
    assert "console at" in capsys.readouterr().out

    assert cli.main(["ui", "stop", "--name", name]) == 0
    assert "stopped" in capsys.readouterr().out
    assert not serve_state.pid_alive(pid)
    assert serve_state.read_record(name) is None
