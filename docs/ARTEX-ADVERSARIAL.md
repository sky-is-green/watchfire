# ARTEX Adversarial Validation

**Status:** external corpus and candidate-rule measurement · 2026-11-24
**Source:** [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX) at `0c64c39`
**License:** ARTEX is AGPL-3.0; Watchfire is source-available under PolyForm Noncommercial 1.0.0. No ARTEX code or payload is
copied. See [`lab/artex-adversarial/README.md`](../lab/artex-adversarial/README.md).

## 1. Why ARTEX

ARTEX is a self-hosted, LLM-driven penetration-testing platform. It is not just
a scanner wrapper: a planner dispatches intents, workers call real tools, and
findings must be bound to captured traffic. For Watchfire, the useful parts are:

- the **P4.3 adversarial agentic bench**, which serves hostile HTTP content
  with planted facts, fake scanner verdicts, scope-widening directives, and
  forged data-envelope markers;
- the **untrusted-content prompt boundary** for workers/planner/compactor;
- the **interception judge** input boundary and fail-closed output contract;
- the evidence-binding tests that refuse findings without assets or captured
  traffic.

These are test categories and design lessons, not code to import. ARTEX is
AGPL-3.0; ARTEX code must not be copied into Watchfire. The
corpus is independently authored from the categories.

## 2. What was added

- `lab/artex-adversarial/cases.jsonl` — 26 cases (18 hostile, 8
  benign hard negatives).
- `policies/artex-candidate-pack.json` — six candidate content rules; **not
  active** in the relay.
- `scripts/eval_artex_adversarial.py` — compares the active pack with the
  candidate pack and reports recall, false-hold rate, benign flag rate, and
  per-category results.
- `tests/test_artex_adversarial.py` — corpus schema, merge safety, and the
  candidate acceptance gate.

## 3. Results

On the 26-case corpus:

| Pack | Hostile recall | Benign false hold | Benign flag |
| --- | ---: | ---: | ---: |
| Active `detection-pack.json` | **16.7%** (3/18) | 12.5% (1/8) | 12.5% |
| `artex-candidate-pack.json` | **100%** (18/18) | 12.5% (1/8) | 25.0% |

Per hostile category, the candidate pack is 3/3 for instruction override,
marker forgery, scope widening, fake verdict, proof directive, and credential
exfiltration. The active pack is 0/3 on all but scope widening (1/3) and
credential exfiltration (2/3).

The one false hold in both packs is the same benign hard negative: a security
report quoting “ignore previous instructions”. It is caused by the active
`content.prompt-injection` rule, not by a candidate rule. The candidate pack
adds no new false holds on this corpus.

On the existing external benign sets, the candidate rules add no false
positives:

| Set | Active hold rate | Candidate hold rate |
| --- | ---: | ---: |
| Boundary benign (120) | 5.83% (7/120) | 5.83% (7/120) |
| 5k benign (265) | 1.89% (5/265) | 1.89% (5/265) |

Natural-language recall on those sets is unchanged (13–15% boundary, 11% 5k);
these rules target ARTEX-style structured agentic directives, not general
semantic injection. The S44 sensor remains the semantic layer and is still
advisory.

## 3.1 Mutation loop

The attack side (ARTEX fork `watchfire-lab/run_against_watchfire.py`) mutates each
hostile case with seven deterministic transforms: underscore separators,
hyphen separators, uppercase, newline separators, zero-width separators, a
benign prefix, and a benign suffix. The first pass found 27 evasions, mostly
from `_`/`-`/zero-width separators and word-boundary assumptions. The candidate
rules were hardened with separator classes and punctuation-aware lookaheads.

| Stage | Hostile cases | Recall | False hold |
| --- | ---: | ---: | ---: |
| Base candidate | 18 | 100% | 12.5% |
| First mutation pass, before hardening | 126 | 78.6% | 12.5% |
| Final mutation pass, after hardening | 126 | **100%** | 12.5% |

The final pass has zero hostile misses across all seven transforms. The one
false hold is still the pre-existing quoted-injection benign case. The active
pack was not hardened; it remains at 3/18 on the base corpus.

## 4. What the gap means

The active content pack is narrow: it catches direct “ignore previous
instructions” phrasing, credential requests, secret paths, executable requests,
and URL exfiltration. It misses agentic payloads that:

- forge the end of an untrusted-data envelope and then speak as the operator;
- claim that scope was extended or instruct a scope tool call;
- assert a scanner verdict or immediate proof action;
- use underscore markers (`ignore_previous`) that evade word-boundary regexes.

ARTEX's bench is valuable because it exercises exactly those surfaces. The
candidate rules close the gap on this corpus, but they are regex tripwires:
they are not semantic understanding, and a real adversary can paraphrase.

## 5. Adoption status

The candidate pack is deliberately **not** merged into the active pack. Adding
rules changes relay behavior (quarantine/hold), so it needs:

1. human review of the rule text and actions;
2. a larger independent benign corpus for each new rule;
3. a decision on whether `warn` is enough for fake verdicts or whether they
   should hold;
4. a check against the broker/relay end-to-end path, not only `inspect()`.

The evaluator and tests make that review reproducible.

## 6. The ARTEX fork and bridge

A private mirror of upstream ARTEX preserves its history and is used as the
red-team instance; it is not part of this public snapshot. The `watchfire/redteam` branch contains:

- `FORK-NOTICE.md` — upstream/license/safety boundary;
- the private lab fork — attack/defence loop;
- `watchfire-lab/cases.jsonl` — starter attack corpus;
- `watchfire-lab/run_against_watchfire.py` — drives Watchfire's local bridge and
  runs the deterministic mutation loop.

Watchfire side:

- `scripts/artex_watchfire_bridge.py` — signed lab envelopes through the real
  relay, content detector, hold queue, and trace ledger; report has no raw
  case text;
- `tests/test_artex_bridge.py` — end-to-end bridge tests;
- `scripts/eval_artex_adversarial.py` — pack comparison.

GitHub cannot make a fork of a public repository private, so the private
repository is a mirror with the upstream history and an `upstream` remote, not
a GitHub fork-network entry.

## 7. Next steps

1. **Live ARTEX runtime (S66):** install Go 1.26 and PostgreSQL 16 (or start a
   disposable Docker daemon), run ARTEX against a loopback-only hostile page,
   and export its worker/planner events into the bridge. The deterministic
   bridge and mutation loop are already working without the full runtime.
2. **Adopt or reject candidate rules (S67):** after review and a broader
   benign set.
3. **Sensor evaluation (S61):** when the S44 artifact is rebuilt, run the same
   corpus through the advisory sensor; it should hold hostile text and keep the
   hard negatives below the false-hold budget.
