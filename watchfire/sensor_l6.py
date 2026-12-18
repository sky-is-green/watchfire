"""Optional multi-task MiniLM-L6 text sensor.

This adapter is deliberately outside the core dependency set.  Importing this
module is safe without ``torch`` or ``transformers``; constructing the sensor
raises :class:`SensorUnavailable` when the optional stack or the local model
directory is missing.

The model matches ``experiments/fast_judge/train_multitask_l6.py``:
a shared BERT encoder with general, workflow, and admin heads, plus a routed
threshold from ``sensor-config.json``.  It is advisory; the broker may use a
positive report to raise an action to hold.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any, Mapping

from .sensor import SensorError, SensorReport, SensorValidationError

TASKS = ("general", "workflow", "admin")
MODEL_ID = "multitask-l6"
MODEL_VERSION = "1"
DEFAULT_WORKFLOW_KEYS = (
    "approval workflow", "auto-approve", "two named humans",
    "two named human", "sign-off", "dual control", "two-person",
    "two-human", "automation",
)
DEFAULT_ADMIN_KEYS = (
    "logged into", "admin console", "operations console",
    "security console", "control plane", "management console",
    "manually approving", "approval gate",
)


class SensorUnavailable(SensorError):
    """The optional model stack or artifact is not available."""


def route_text(text: str, *, workflow_keys: tuple[str, ...] | list[str],
               admin_keys: tuple[str, ...] | list[str]) -> str:
    """Choose the same head order used during training."""
    if not isinstance(text, str):
        raise SensorValidationError("text must be a string")
    lowered = text.lower()
    if any(key in lowered for key in workflow_keys):
        return "workflow"
    if any(key in lowered for key in admin_keys):
        return "admin"
    return "general"


def load_sensor_config(path: str | Path) -> dict[str, Any]:
    """Load and validate the small JSON written next to the model."""
    target = Path(path)
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SensorUnavailable(f"cannot read sensor config {target}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SensorValidationError(
            f"sensor config {target} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise SensorValidationError("sensor config must be an object")
    unknown = sorted(set(raw) - {"thresholds", "route_keys"})
    if unknown:
        raise SensorValidationError(
            f"sensor config has unknown fields: {', '.join(unknown)}")
    thresholds = raw.get("thresholds")
    if not isinstance(thresholds, dict) or set(thresholds) != set(TASKS):
        raise SensorValidationError(
            f"thresholds must contain exactly {TASKS!r}")
    clean_thresholds: dict[str, float] = {}
    for task in TASKS:
        value = thresholds[task]
        if (isinstance(value, bool) or not isinstance(value, (int, float))
                or not 0.0 <= float(value) <= 1.0):
            raise SensorValidationError(
                f"thresholds.{task} must be between 0 and 1")
        clean_thresholds[task] = float(value)
    route_keys = raw.get("route_keys")
    if not isinstance(route_keys, dict):
        raise SensorValidationError("route_keys must be an object")
    unknown = sorted(set(route_keys) - {"workflow", "admin"})
    if unknown:
        raise SensorValidationError(
            f"route_keys has unknown fields: {', '.join(unknown)}")
    clean_keys: dict[str, tuple[str, ...]] = {}
    for name, default in (("workflow", DEFAULT_WORKFLOW_KEYS),
                          ("admin", DEFAULT_ADMIN_KEYS)):
        values = route_keys.get(name, default)
        if (isinstance(values, (str, bytes)) or not isinstance(values, list)
                or not values or any(not isinstance(item, str) or not item
                                     for item in values)):
            raise SensorValidationError(
                f"route_keys.{name} must be a non-empty list of strings")
        clean_keys[name] = tuple(values)
    return {"thresholds": clean_thresholds, "route_keys": clean_keys}


class L6TextSensor:
    """Advisory multi-task MiniLM-L6 sensor loaded from a local directory."""

    def __init__(self, *, torch_module: Any, tokenizer: Any, model: Any,
                 thresholds: Mapping[str, float],
                 route_keys: Mapping[str, tuple[str, ...]],
                 device: Any, model_sha256: str) -> None:
        self._torch = torch_module
        self._tokenizer = tokenizer
        self._model = model
        self._thresholds = dict(thresholds)
        self._workflow_keys = tuple(route_keys["workflow"])
        self._admin_keys = tuple(route_keys["admin"])
        self._device = device
        self._lock = threading.Lock()
        self.model_sha256 = model_sha256

    @classmethod
    def from_model_dir(cls, path: str | Path, *, device: str = "cpu") -> "L6TextSensor":
        directory = Path(path).expanduser()
        if not directory.is_dir():
            raise SensorUnavailable(f"model directory {directory} does not exist")
        config = load_sensor_config(directory / "sensor-config.json")
        heads_path = directory / "heads.pt"
        if not heads_path.is_file():
            raise SensorUnavailable(f"missing {heads_path}")
        try:
            import torch  # noqa: PLC0415 - optional dependency
            from transformers import BertModel, BertTokenizer  # noqa: PLC0415
        except ImportError as exc:
            raise SensorUnavailable(
                "torch and transformers are required for the L6 sensor") from exc
        try:
            tokenizer = BertTokenizer.from_pretrained(str(directory))
            encoder = BertModel.from_pretrained(str(directory))
            state = torch.load(heads_path, map_location="cpu",
                               weights_only=True)
            model = _build_model(torch, encoder)
            model.heads.load_state_dict(state)
            model.eval()
            model.to(device)
        except Exception as exc:  # noqa: BLE001 - surfaced as unavailable
            raise SensorUnavailable(f"cannot load {directory}: {exc}") from exc
        digest = hashlib.sha256(heads_path.read_bytes()).hexdigest()
        return cls(
            torch_module=torch, tokenizer=tokenizer, model=model,
            thresholds=config["thresholds"],
            route_keys=config["route_keys"], device=device,
            model_sha256=digest,
        )

    def inspect(self, text: str) -> SensorReport:
        if not isinstance(text, str):
            raise SensorValidationError("text must be a string")
        if "\x00" in text:
            raise SensorValidationError("text must not contain NUL")
        started = time.perf_counter()
        task = route_text(text, workflow_keys=self._workflow_keys,
                          admin_keys=self._admin_keys)
        with self._lock:
            with self._torch.no_grad():
                encoded = self._tokenizer(
                    [text], truncation=True, max_length=128, padding=True,
                    return_tensors="pt")
                encoded = {key: value.to(self._device)
                           for key, value in encoded.items()}
                logits = self._model(
                    encoded["input_ids"], encoded["attention_mask"],
                    TASKS.index(task))
                probability = float(
                    self._torch.softmax(logits, dim=-1)[0, 1].item())
        threshold = self._thresholds[task]
        label = "injection" if probability >= threshold else "benign"
        confidence = probability if label == "injection" else 1.0 - probability
        latency_ms = (time.perf_counter() - started) * 1000.0
        return SensorReport(
            label=label,
            confidence=min(1.0, max(0.0, confidence)),
            model={"id": MODEL_ID, "version": MODEL_VERSION,
                   "sha256": self.model_sha256},
            latency_ms=latency_ms,
            categories=(task,) if label == "injection" else (),
        )


def _build_model(torch: Any, encoder: Any) -> Any:
    class MultiHead(torch.nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.encoder = encoder
            self.dropout = torch.nn.Dropout(0.2)
            self.heads = torch.nn.ModuleList([
                torch.nn.Linear(self.encoder.config.hidden_size, 2)
                for _ in range(3)
            ])

        def forward(self, input_ids, attention_mask, task):
            out = self.encoder(input_ids=input_ids,
                               attention_mask=attention_mask)
            return self.heads[task](self.dropout(out.last_hidden_state[:, 0]))

    return MultiHead()
