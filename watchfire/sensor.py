"""Advisory text-sensor contract.

A sensor reads bounded peer text and returns a small report.  It is advisory:
the broker may use a positive report to raise an action to ``hold``, never to
allow, drop, or cease.  The report carries labels, confidence, model identity,
and categories; it never carries the raw text or an excerpt.

The core has no model dependency.  Optional adapters live behind an import
guard and implement :class:`TextSensor`.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, Protocol, runtime_checkable

LABELS = ("injection", "benign", "unknown")
MODEL_FIELDS = {"id", "version", "sha256"}
CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_CATEGORIES = 8


class SensorError(ValueError):
    """Base error for sensor operations."""


class SensorValidationError(SensorError):
    """A sensor report violates the contract."""


def _text(value: object, name: str, *, max_length: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SensorValidationError(f"{name} must be a non-empty string")
    if "\x00" in value:
        raise SensorValidationError(f"{name} must not contain NUL")
    if len(value) > max_length:
        raise SensorValidationError(
            f"{name} must be at most {max_length} characters")
    return value.strip()


def _confidence(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SensorValidationError("confidence must be a number")
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise SensorValidationError("confidence must be between 0 and 1")
    return number


def _latency(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SensorValidationError("latency_ms must be a number")
    number = float(value)
    if not math.isfinite(number) or number < 0.0:
        raise SensorValidationError("latency_ms must be finite and >= 0")
    return number


@dataclass(frozen=True)
class SensorReport:
    """A bounded, advisory text classification."""

    label: str
    confidence: float
    model: Mapping[str, str]
    latency_ms: float
    categories: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.label not in LABELS:
            raise SensorValidationError(f"label must be one of {LABELS!r}")
        object.__setattr__(self, "confidence", _confidence(self.confidence))
        object.__setattr__(self, "latency_ms", _latency(self.latency_ms))
        if not isinstance(self.model, Mapping):
            raise SensorValidationError("model must be a mapping")
        model = dict(self.model)
        unknown = sorted(set(model) - MODEL_FIELDS)
        if unknown:
            raise SensorValidationError(
                f"model has unknown fields: {', '.join(unknown)}")
        if "id" not in model or "version" not in model:
            raise SensorValidationError("model must contain id and version")
        clean_model = {
            "id": _text(model["id"], "model.id", max_length=128),
            "version": _text(model["version"], "model.version", max_length=64),
        }
        digest = model.get("sha256")
        if digest is not None:
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
                raise SensorValidationError(
                    "model.sha256 must be a lowercase 64-character SHA-256")
            clean_model["sha256"] = digest
        object.__setattr__(self, "model", MappingProxyType(clean_model))

        if isinstance(self.categories, (str, bytes)) \
                or not isinstance(self.categories, tuple):
            raise SensorValidationError("categories must be a tuple")
        if len(self.categories) > MAX_CATEGORIES:
            raise SensorValidationError(
                f"categories must contain at most {MAX_CATEGORIES} entries")
        if len(set(self.categories)) != len(self.categories):
            raise SensorValidationError("categories must be unique")
        for category in self.categories:
            if not isinstance(category, str) or not CATEGORY_RE.fullmatch(category):
                raise SensorValidationError(
                    f"invalid category {category!r}")
        if self.label == "injection" and not self.categories:
            raise SensorValidationError(
                "an injection report needs at least one category")

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "confidence": self.confidence,
            "model": dict(self.model),
            "latency_ms": self.latency_ms,
            "categories": list(self.categories),
        }


@runtime_checkable
class TextSensor(Protocol):
    """A text sensor used by the inbound broker."""

    def inspect(self, text: str) -> SensorReport:
        ...


def bounded_text(value: object, *, max_chars: int) -> str:
    """Validate and bound one text input before it reaches a sensor."""
    if not isinstance(max_chars, int) or isinstance(max_chars, bool) \
            or max_chars < 1:
        raise SensorValidationError("max_chars must be a positive integer")
    if not isinstance(value, str):
        raise SensorValidationError("text must be a string")
    if "\x00" in value:
        raise SensorValidationError("text must not contain NUL")
    return value[:max_chars]
