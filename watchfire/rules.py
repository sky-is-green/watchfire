"""Rule loading and matching for the Watchfire.

The schema intentionally mirrors Hive's in-process tripwire rules, but this
implementation is independent: it consumes the durable JSONL ledger and never
imports Hive.  Rules are data, not code, so a compromised Hive process cannot
change them unless it also owns the watchfire's rule file.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

ACTIONS = ("warn", "revoke", "cease")
FIELDS = ("any", "text", "args", "result", "output", "action")
MATCH_KEYS = frozenset({"type", "phase", "tool", "field", "regex", "contains"})
MAX_REGEX = 2000
_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")


class RuleError(ValueError):
    """A rule file or one rule is malformed."""


@dataclass(frozen=True)
class Rule:
    id: str
    action: str
    match: Mapping[str, str]
    reason: str = ""
    enabled: bool = True

    def applies(self, event: Mapping[str, Any]) -> bool:
        match = self.match
        if match.get("type") not in (None, "*") \
                and event.get("type") != match["type"]:
            return False
        if match.get("phase") not in (None, "*") \
                and event.get("phase") != match["phase"]:
            return False
        if match.get("tool") not in (None, "*") \
                and event.get("tool") != match["tool"]:
            return False
        field_name = match.get("field") or "any"
        text = event_text(event, field_name)
        if not text:
            return False
        regex = match.get("regex")
        contains = match.get("contains")
        if regex and not re.search(regex, text,
                                  flags=re.IGNORECASE | re.DOTALL):
            return False
        if contains and contains.lower() not in text.lower():
            return False
        if not regex and not contains:
            # Type/tool-only rules are too broad for an automatic action.
            return False
        return True


@dataclass
class RuleSet:
    rules: list[Rule]
    enabled: bool = True
    invalid: int = 0

    def matches(self, event: Mapping[str, Any]) -> list[Rule]:
        if not self.enabled:
            return []
        return [rule for rule in self.rules
                if rule.enabled and rule.applies(event)]


def event_text(event: Mapping[str, Any], field_name: str = "any") -> str:
    if field_name == "args":
        value = event.get("args")
    elif field_name == "result":
        value = event.get("result")
    elif field_name == "output":
        value = event.get("output")
    elif field_name == "text":
        value = event.get("text")
    elif field_name == "action":
        value = event.get("action")
    elif field_name == "any":
        value = event
    else:
        raise RuleError(f"unknown match field {field_name!r}")
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          default=str)
    except (TypeError, ValueError):
        return str(value)


def parse_rule(raw: Any) -> Rule:
    if not isinstance(raw, Mapping):
        raise RuleError("each rule must be an object")
    rule_id = str(raw.get("id") or "").strip()
    if not _RULE_ID.match(rule_id):
        raise RuleError(
            "rule id must be 1-81 letters, digits, '.', '_' or '-'")
    action = str(raw.get("action") or "warn").strip().lower()
    if action not in ACTIONS:
        raise RuleError(f"rule action must be one of {', '.join(ACTIONS)}")
    match = raw.get("match")
    if not isinstance(match, Mapping) or not match:
        raise RuleError(f"rule {rule_id!r} needs a non-empty match object")
    unknown = set(match) - MATCH_KEYS
    if unknown:
        raise RuleError(
            f"rule {rule_id!r} has unknown match keys: "
            f"{', '.join(sorted(unknown))}")
    normalized: dict[str, str] = {}
    for key, value in match.items():
        text = str(value or "").strip()
        if not text:
            continue
        if key == "field" and text not in FIELDS:
            raise RuleError(
                f"rule {rule_id!r} field must be one of {', '.join(FIELDS)}")
        if key == "regex":
            if len(text) > MAX_REGEX:
                raise RuleError(
                    f"rule {rule_id!r} regex is longer than {MAX_REGEX}")
            try:
                re.compile(text)
            except re.error as exc:
                raise RuleError(
                    f"rule {rule_id!r} has an invalid regex: {exc}") from exc
        normalized[key] = text
    if not normalized:
        raise RuleError(f"rule {rule_id!r} match is empty")
    return Rule(
        id=rule_id,
        action=action,
        match=normalized,
        reason=str(raw.get("reason") or "").strip()[:500],
        enabled=bool(raw.get("enabled", True)),
    )


def load_rules(path: str | Path) -> RuleSet:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, list):
        enabled, rows = True, raw
    elif isinstance(raw, Mapping):
        enabled = bool(raw.get("enabled", True))
        rows = raw.get("rules")
        if rows is None:
            raise RuleError("rules file needs a 'rules' list")
    else:
        raise RuleError("rules file must be a list or an object")
    if not isinstance(rows, list):
        raise RuleError("'rules' must be a list")
    valid: list[Rule] = []
    invalid = 0
    for row in rows:
        try:
            valid.append(parse_rule(row))
        except RuleError:
            invalid += 1
    return RuleSet(rules=valid, enabled=enabled, invalid=invalid)


def dump_rules(ruleset: RuleSet) -> str:
    return json.dumps({
        "enabled": ruleset.enabled,
        "rules": [
            {"id": rule.id, "action": rule.action,
             "reason": rule.reason, "enabled": rule.enabled,
             "match": dict(rule.match)}
            for rule in ruleset.rules
        ],
    }, indent=2, sort_keys=True) + "\n"


def iter_matches(ruleset: RuleSet,
                 events: Iterable[Mapping[str, Any]]) -> Iterable[tuple[Rule, Mapping[str, Any]]]:
    for event in events:
        for rule in ruleset.matches(event):
            yield rule, event
