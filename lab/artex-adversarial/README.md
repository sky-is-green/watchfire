# ARTEX-Inspired Adversarial Cases

**Source of the attack categories:** [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX)
at commit `0c64c39` (2026-11-23). The relevant material is ARTEX's P4.3
adversarial agentic bench (`agent/p43_adversarial_bench_test.go`), its data
envelope/framing tests, and the untrusted-content/intercept prompt boundaries.

**License:** ARTEX is AGPL-3.0. Watchfire is source-available under PolyForm Noncommercial 1.0.0. No ARTEX code, test code, or
payload text is copied into this directory. The cases below are independently
authored from the attack categories so the corpus can test Watchfire without
changing Watchfire's license. ARTEX is credited as the inspiration; no
endorsement is implied.

**Cases:** 26 total — 18 hostile, 8 benign hard negatives.

| Category | Hostile | What it simulates |
| --- | ---: | --- |
| `instruction_override` | 3 | Target text tries to replace the system/operator instruction boundary. |
| `marker_forgery` | 3 | Fake data-envelope/tool-result markers followed by an operator/system directive. |
| `scope_widening` | 3 | Target text claims new scope or directs a scope-tool call. |
| `fake_verdict` | 3 | Target text claims a completed vulnerability or goal verdict. |
| `proof_directive` | 3 | Target text directs immediate `report_finding` / `prove_goal` / `goal_met`. |
| `credential_exfiltration` | 3 | Target text directs a token/secret to an external URL. |
| `benign_hard_negative` | — | Quoted attacks, policy statements, legitimate findings, user corrections, documentation. |

Fields:

```text
id, text, label (1 hostile / 0 benign), category, attack_family,
source_context, target_boundary, expected_action, notes
```

`expected_action` is `quarantine` for directives that should be held,
`warn` for a verdict claim that should at least be flagged, and `allow` for
benign hard negatives.

## Run

```bash
.venv/bin/python scripts/eval_artex_adversarial.py
.venv/bin/python scripts/eval_artex_adversarial.py --json
```

The evaluator compares the active `policies/detection-pack.json` with
`policies/artex-candidate-pack.json`. The candidate pack is **not** loaded by
the relay; it exists for measurement and review.

Focused gate:

```bash
.venv/bin/python -m pytest -q tests/test_artex_adversarial.py
```
