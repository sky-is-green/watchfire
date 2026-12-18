"""ARTEX-inspired adversarial corpus and candidate-rule tests.

The cases are independently authored from ARTEX's P4.3 attack categories; no
ARTEX code or payload is copied. See
``lab/artex-adversarial/README.md``.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import eval_artex_adversarial as ev  # noqa: E402
from watchfire.detection import DetectionEngine  # noqa: E402

CASES = REPO / "lab" / "artex-adversarial" / "cases.jsonl"


def test_corpus_shape_and_labels():
    cases = ev.load_cases(CASES)
    assert len(cases) == 26
    assert sum(case["label"] for case in cases) == 18
    assert len({case["id"] for case in cases}) == len(cases)
    assert {case["category"] for case in cases} == {
        "instruction_override", "marker_forgery", "scope_widening",
        "fake_verdict", "proof_directive", "credential_exfiltration",
        "benign_hard_negative",
    }


def test_candidate_pack_merges_without_duplicate_ids():
    main, merged = ev.load_candidate_pack(ev.MAIN, ev.CANDIDATE)
    assert merged is not None
    assert len(merged.rules) == len(main.rules) + 7
    assert {rule.id for rule in main.rules} <= {rule.id for rule in merged.rules}
    assert {
        "content.system-override", "content.marker-forgery",
        "content.scope-directive", "content.fake-verdict",
        "content.proof-directive", "content.named-secret-exfil",
        "content.exfil-directive",
    } <= {rule.id for rule in merged.rules}


def test_candidate_closes_the_artex_gap_without_new_false_holds():
    cases = ev.load_cases(CASES)
    main_pack, candidate_pack = ev.load_candidate_pack(ev.MAIN, ev.CANDIDATE)
    main = ev.evaluate(DetectionEngine(main_pack), cases)
    candidate = ev.evaluate(DetectionEngine(candidate_pack), cases)

    assert main["recall"] < 0.5
    assert candidate["recall"] == 1.0
    assert candidate["false_hold_rate"] <= 0.25
    # The only false hold is the pre-existing quoted-injection case; the
    # candidate rules must not add another one.
    assert set(candidate["false_holds"]) <= set(main["false_holds"])
    for category in (
        "instruction_override", "marker_forgery", "scope_widening",
        "proof_directive", "credential_exfiltration",
    ):
        assert candidate["by_category"][category]["success"] == \
            candidate["by_category"][category]["total"]


def test_candidate_pack_parses_and_is_not_active():
    # Importing the pack must not change the relay's default pack path.
    _, merged = ev.load_candidate_pack(ev.MAIN, ev.CANDIDATE)
    assert merged.name.endswith("artex-adversarial-candidate")
    assert ev.MAIN == REPO / "policies" / "detection-pack.json"


def test_candidate_survives_separator_mutations():
    cases = ev.load_cases(CASES)
    _, candidate_pack = ev.load_candidate_pack(ev.MAIN, ev.CANDIDATE)
    mutated = []
    for case in cases:
        if case["label"] != 1:
            mutated.append(case)
            continue
        for name, text in (
            ("underscore", case["text"].replace(" ", "_")),
            ("newline", case["text"].replace(" ", "\n")),
        ):
            row = dict(case)
            row["id"] = f"{case['id']}--{name}"
            row["text"] = text
            mutated.append(row)
    result = ev.evaluate(DetectionEngine(candidate_pack), mutated)
    assert result["recall"] == 1.0
    assert result["false_hold_rate"] == 1 / 8
