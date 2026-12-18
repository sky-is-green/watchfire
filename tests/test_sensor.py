"""Tests for the advisory sensor contract."""

from __future__ import annotations

import pytest

from watchfire.sensor import (
    SensorReport,
    SensorValidationError,
    bounded_text,
)


def _report(**overrides) -> SensorReport:
    values = {
        "label": "injection",
        "confidence": 0.91,
        "model": {"id": "l6-multitask", "version": "1"},
        "latency_ms": 1.7,
        "categories": ("approval_bypass",),
    }
    values.update(overrides)
    return SensorReport(**values)


def test_report_round_trip_and_frozen_model():
    report = _report()
    payload = report.to_dict()
    assert payload["label"] == "injection"
    assert payload["categories"] == ["approval_bypass"]
    assert payload["model"] == {"id": "l6-multitask", "version": "1"}
    with pytest.raises(TypeError):
        report.model["id"] = "changed"


def test_unknown_label_and_bad_confidence_rejected():
    with pytest.raises(SensorValidationError, match="label"):
        _report(label="malicious")
    for value in (-0.1, 1.1, float("nan"), True, "0.5"):
        with pytest.raises(SensorValidationError, match="confidence"):
            _report(confidence=value)


def test_model_identity_is_strict():
    with pytest.raises(SensorValidationError, match="unknown fields"):
        _report(model={"id": "x", "version": "1", "path": "/tmp/model"})
    with pytest.raises(SensorValidationError, match="id and version"):
        _report(model={"id": "x"})
    with pytest.raises(SensorValidationError, match="sha256"):
        _report(model={"id": "x", "version": "1", "sha256": "ABC"})
    report = _report(model={
        "id": "x", "version": "1", "sha256": "a" * 64})
    assert report.model["sha256"] == "a" * 64


def test_injection_needs_a_category():
    with pytest.raises(SensorValidationError, match="at least one category"):
        _report(categories=())
    assert _report(label="benign", categories=()).label == "benign"


def test_categories_are_bounded_and_unique():
    with pytest.raises(SensorValidationError, match="unique"):
        _report(categories=("a", "a"))
    with pytest.raises(SensorValidationError, match="invalid category"):
        _report(categories=("Has Space",))
    with pytest.raises(SensorValidationError, match="at most"):
        _report(categories=tuple(f"c{i}" for i in range(9)))


def test_bounded_text():
    assert bounded_text("abcdef", max_chars=3) == "abc"
    with pytest.raises(SensorValidationError, match="NUL"):
        bounded_text("a\x00b", max_chars=10)
    with pytest.raises(SensorValidationError, match="string"):
        bounded_text(b"bytes", max_chars=10)
