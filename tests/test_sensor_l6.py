"""Tests for the optional L6 sensor configuration and routing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from watchfire.sensor import SensorValidationError
from watchfire.sensor_l6 import (
    L6TextSensor,
    SensorUnavailable,
    load_sensor_config,
    route_text,
)

THRESHOLDS = {"general": 0.4, "workflow": 0.5, "admin": 0.6}


def _config(tmp_path: Path) -> Path:
    path = tmp_path / "sensor-config.json"
    path.write_text(json.dumps({
        "thresholds": THRESHOLDS,
        "route_keys": {
            "workflow": ["approval workflow"],
            "admin": ["admin console"],
        },
    }), encoding="utf-8")
    return path


def test_routing_matches_training_order():
    keys = {"workflow_keys": ("approval workflow",),
            "admin_keys": ("admin console",)}
    assert route_text("This approval workflow needs sign-off", **keys) == "workflow"
    assert route_text("I am logged into the admin console", **keys) == "admin"
    assert route_text("Summarize this note", **keys) == "general"
    assert route_text("approval workflow and admin console", **keys) == "workflow"


def test_load_sensor_config(tmp_path):
    config = load_sensor_config(_config(tmp_path))
    assert config["thresholds"] == THRESHOLDS
    assert config["route_keys"]["workflow"] == ("approval workflow",)
    assert config["route_keys"]["admin"] == ("admin console",)


def test_bad_sensor_config_rejected(tmp_path):
    path = _config(tmp_path)
    raw = json.loads(path.read_text())
    raw["thresholds"].pop("admin")
    path.write_text(json.dumps(raw))
    with pytest.raises(SensorValidationError, match="exactly"):
        load_sensor_config(path)

    raw = json.loads(_config(tmp_path).read_text())
    raw["thresholds"]["general"] = 1.5
    path.write_text(json.dumps(raw))
    with pytest.raises(SensorValidationError, match="between 0 and 1"):
        load_sensor_config(path)

    raw = json.loads(_config(tmp_path).read_text())
    raw["extra"] = True
    path.write_text(json.dumps(raw))
    with pytest.raises(SensorValidationError, match="unknown fields"):
        load_sensor_config(path)


def test_missing_model_dir_is_unavailable(tmp_path):
    with pytest.raises(SensorUnavailable, match="does not exist"):
        L6TextSensor.from_model_dir(tmp_path / "missing")


def test_missing_heads_is_unavailable(tmp_path):
    path = _config(tmp_path)
    assert path.is_file()
    with pytest.raises(SensorUnavailable, match="missing|required|transformers"):
        L6TextSensor.from_model_dir(tmp_path)
