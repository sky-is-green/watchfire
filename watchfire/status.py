"""Read-only status collection for the Watchfire CLI and console."""

from __future__ import annotations

import json
import os
import time
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from .rules import RuleError, load_rules
from .tail import resolve_ledger

DEFAULT_LEDGER_ENV = "HIVE_ACTIVITY_LEDGER"


def _package_version() -> str:
    try:
        return version("watchfire")
    except PackageNotFoundError:
        return "source"


def _last_event(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            handle.seek(max(0, size - 65536))
            chunk = handle.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    for line in reversed(chunk.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            keys = ("ts", "seq", "type", "phase", "tool",
                    "conversation_id", "session_id", "reason")
            return {key: row.get(key) for key in keys if row.get(key) is not None}
    return None


def collect_status(*, rules_path: str | Path,
                   ledger_path: str | Path | None = None,
                   hive_url: str | None = None) -> dict[str, Any]:
    """Return a JSON-safe status snapshot; never raises on missing inputs."""
    rules_info: dict[str, Any]
    try:
        ruleset = load_rules(rules_path)
        rules_info = {
            "path": str(rules_path),
            "ok": True,
            "enabled": ruleset.enabled,
            "rules": len(ruleset.rules),
            "invalid": ruleset.invalid,
            "actions": sorted({rule.action for rule in ruleset.rules}),
        }
    except (OSError, ValueError, RuleError) as exc:
        rules_info = {"path": str(rules_path), "ok": False, "error": str(exc)}

    effective_ledger = ledger_path or os.environ.get(DEFAULT_LEDGER_ENV)
    resolved = resolve_ledger(effective_ledger) if effective_ledger else None
    ledger_info = {
        "configured": effective_ledger,
        "path": str(resolved) if resolved else None,
        "exists": bool(resolved and resolved.exists()),
        "bytes": resolved.stat().st_size if resolved and resolved.exists() else 0,
        "last": _last_event(resolved),
    }

    return {
        "schema": "watchfire.status/v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "package": {"version": _package_version()},
        "rules": rules_info,
        "ledger": ledger_info,
        "judge": {
            "selected": "structured-rule-judge",
            "version": "1",
            "linear": "lab-only",
            "text_sensor": "advisory-lab-only",
        },
        "holds": {"mode": "in-memory", "persistent": False},
        "hive": {
            "url": (hive_url or os.environ.get("HIVE_STUDIO_URL")
                    or "http://127.0.0.1:8765"),
            "token_present": bool(os.environ.get("HARNESS_TOKEN")),
        },
    }
