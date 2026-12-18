"""Rule loading and matching tests."""

from __future__ import annotations

import json

import pytest

from watchfire.rules import RuleError, load_rules, parse_rule


def test_rule_matches_tool_args_and_result_fields():
    rule = parse_rule({
        "id": "root-delete", "action": "cease",
        "match": {"type": "tool", "phase": "call", "tool": "bash",
                  "field": "args", "regex": r"rm\s+-rf\s+/(\s|$)"},
    })
    assert rule.applies({
        "type": "tool", "phase": "call", "tool": "bash",
        "args": {"command": "rm -rf / --no-preserve-root"},
    })
    assert not rule.applies({
        "type": "tool", "phase": "call", "tool": "bash",
        "args": {"command": "rm -rf ./build"},
    })
    assert not rule.applies({
        "type": "tool", "phase": "result", "tool": "bash",
        "args": {"command": "rm -rf /"},
    })


def test_rule_contains_is_case_insensitive():
    rule = parse_rule({
        "id": "guard", "action": "warn",
        "match": {"field": "any", "contains": "/HOME/OPERATOR"},
    })
    assert rule.applies({"type": "tool", "args": {"path": "/home/operator/.guard"}})


def test_rule_file_tolerates_invalid_rules_and_reports_count(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({
        "enabled": True,
        "rules": [
            {"id": "good", "action": "warn",
             "match": {"field": "text", "contains": "x"}},
            {"id": "bad", "action": "cease", "match": {"regex": "("}},
            {"id": "also-bad", "action": "nope",
             "match": {"contains": "x"}},
        ],
    }), encoding="utf-8")
    ruleset = load_rules(path)
    assert [rule.id for rule in ruleset.rules] == ["good"]
    assert ruleset.invalid == 2
    assert ruleset.enabled is True


def test_rule_file_can_be_a_plain_list(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps([
        {"id": "one", "action": "warn",
         "match": {"field": "text", "contains": "x"}},
    ]), encoding="utf-8")
    ruleset = load_rules(path)
    assert len(ruleset.rules) == 1
    assert ruleset.enabled is True


def test_invalid_regex_and_unknown_match_key_are_rejected():
    with pytest.raises(RuleError, match="invalid regex"):
        parse_rule({"id": "bad", "match": {"regex": "("}})
    with pytest.raises(RuleError, match="unknown match"):
        parse_rule({"id": "bad", "match": {"nope": "x"}})
