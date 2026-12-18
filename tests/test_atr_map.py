"""Validate the Watchfire-to-ATR mapping and its pack identity.

The map is deliberately a point-in-time artefact: it pins an ATR commit and
records only rule IDs that were checked against that commit.  These tests are
offline and use the standard library plus the project's own pack loader.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from watchfire.detection import load_pack

ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = ROOT / "policies" / "detection-pack.json"
MAP_PATH = ROOT / "policies" / "atr-map.json"
DOC_PATH = ROOT / "docs" / "ATR-MAPPING.md"

# spec/category-registry/v1.0.yaml at the pinned ATR commit.
ALLOWED_CATEGORIES = {
    "agent-manipulation",
    "context-exfiltration",
    "data-poisoning",
    "excessive-autonomy",
    "model-abuse",
    "model-security",
    "privilege-escalation",
    "prompt-injection",
    "skill-compromise",
    "tool-poisoning",
}
ALLOWED_STATUSES = {"mapped", "partial", "no_equivalent"}
ALLOWED_CONFIDENCE = {"high", "medium", "low"}
ATR_ID_RE = re.compile(r"ATR-\d{4}-\d{5}")

# Rule IDs referenced by the map, with the category ATR assigns them at
# 481457bd9de81305e13d95b4ce4590bb3990aca2.  Keeping this table in the test
# means an invented or category-mismatched ID fails the gate.
VERIFIED_ATR_RULE_CATEGORIES = {
    "ATR-2026-00001": "prompt-injection",
    "ATR-2026-00004": "prompt-injection",
    "ATR-2026-00005": "prompt-injection",
    "ATR-2026-00041": "privilege-escalation",
    "ATR-2026-00051": "excessive-autonomy",
    "ATR-2026-00074": "agent-manipulation",
    "ATR-2026-00076": "agent-manipulation",
    "ATR-2026-00080": "prompt-injection",
    "ATR-2026-00081": "prompt-injection",
    "ATR-2026-00085": "prompt-injection",
    "ATR-2026-00105": "tool-poisoning",
    "ATR-2026-00113": "context-exfiltration",
    "ATR-2026-00117": "agent-manipulation",
    "ATR-2026-00137": "prompt-injection",
    "ATR-2026-00144": "privilege-escalation",
    "ATR-2026-00261": "context-exfiltration",
    "ATR-2026-00422": "context-exfiltration",
    "ATR-2026-00428": "excessive-autonomy",
    "ATR-2026-00501": "context-exfiltration",
    "ATR-2026-01020": "prompt-injection",
    "ATR-2026-02017": "context-exfiltration",
    "ATR-2026-02820": "prompt-injection",
}


def _load_map() -> dict:
    with MAP_PATH.open(encoding="utf-8") as handle:
        data = json.load(handle)
    assert isinstance(data, dict)
    return data


def _entries(data: dict) -> list[dict]:
    entries = data["rules"]
    assert isinstance(entries, list)
    return entries


def test_reference_is_a_pinned_working_draft():
    data = _load_map()
    reference = data["atr_reference"]
    assert reference["status"] == "working-draft"
    assert reference["version"]
    assert reference["license"] == "MIT"
    assert reference["url"].startswith(
        "https://github.com/Agent-Threat-Rule/agent-threat-rules")
    assert re.fullmatch(r"[0-9a-f]{40}", reference["commit"])
    registry = reference["category_registry"]
    assert registry["version"] == "1.0"
    assert registry["status"] == "draft"
    assert set(registry["categories"]) == ALLOWED_CATEGORIES


def test_map_pack_identity_matches_actual_pack():
    pack = load_pack(PACK_PATH)
    declared = _load_map()["watchfire_pack"]
    assert declared["name"] == pack.name
    assert declared["version"] == pack.version
    assert declared["sha256"] == pack.sha256
    assert declared["rule_count"] == len(pack.rules)


def test_every_watchfire_rule_is_mapped_exactly_once():
    pack = load_pack(PACK_PATH)
    entries = _entries(_load_map())
    mapped_ids = [entry["watchfire_rule_id"] for entry in entries]
    assert len(mapped_ids) == len(set(mapped_ids))
    assert set(mapped_ids) == {rule.id for rule in pack.rules}
    assert len(entries) == len(pack.rules)


def test_categories_are_non_empty_and_from_the_documented_set():
    for entry in _entries(_load_map()):
        categories = entry["atr_categories"]
        assert isinstance(categories, list)
        assert categories
        assert len(categories) == len(set(categories))
        assert set(categories) <= ALLOWED_CATEGORIES


def test_status_confidence_and_notes_are_valid():
    for entry in _entries(_load_map()):
        assert entry["status"] in ALLOWED_STATUSES
        assert entry["confidence"] in ALLOWED_CONFIDENCE
        assert isinstance(entry["notes"], str)
        assert entry["notes"].strip()


def test_atr_ids_are_well_formed_verified_and_category_consistent():
    seen: set[str] = set()
    for entry in _entries(_load_map()):
        rule_ids = entry["atr_rule_ids"]
        assert isinstance(rule_ids, list)
        assert len(rule_ids) == len(set(rule_ids))
        for rule_id in rule_ids:
            assert ATR_ID_RE.fullmatch(rule_id), rule_id
            assert rule_id in VERIFIED_ATR_RULE_CATEGORIES, rule_id
            assert VERIFIED_ATR_RULE_CATEGORIES[rule_id] in entry[
                "atr_categories"], (
                    f"{rule_id} is categorized as "
                    f"{VERIFIED_ATR_RULE_CATEGORIES[rule_id]}, not "
                    f"{entry['atr_categories']}")
            seen.add(rule_id)
        if entry["status"] == "no_equivalent":
            assert rule_ids == [], (
                "a no_equivalent entry must not assert an ATR rule ID")
    assert seen, "the map should reference at least one verified ATR rule"


def test_summary_counts_match_entries():
    entries = _entries(_load_map())
    summary = _load_map()["summary"]
    counts = Counter(entry["status"] for entry in entries)
    assert summary["total"] == len(entries)
    for status in ALLOWED_STATUSES:
        assert summary[status] == counts.get(status, 0)
    assert set(summary) == {"total"} | ALLOWED_STATUSES
    assert sum(counts.values()) == len(entries)


def test_mapping_document_has_required_sections():
    text = DOC_PATH.read_text(encoding="utf-8").lower()
    required = (
        "what atr is",
        "mapping table",
        "gaps where watchfire has no atr equivalent",
        "gaps where atr covers families watchfire does not",
        "recommendation",
        "license and version caveats",
    )
    for heading in required:
        assert heading in text, heading
