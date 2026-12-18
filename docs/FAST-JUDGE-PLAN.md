# Fast Judge Plan — Millisecond Synchronous Judge

**Status:** active plan, 2026-11-05
**Owner:** QUEEN / local
**Related:** [`JUDGE-SFT-RESULTS.md`](JUDGE-SFT-RESULTS.md),
[`SPLINTER-MEMORY-MAPPING.md`](SPLINTER-MEMORY-MAPPING.md),
[`WATCHFIRE-PLAN.md`](WATCHFIRE-PLAN.md)

## 1. Goal

Put a judge in the synchronous broker residue path that returns a valid
`JudgeDecision` in **milliseconds**, with accuracy at least as good as the LFM3
v3 teacher on the flows the judge actually owns.

Success means:

- `decide(packet)` p95 **≤ 1 ms** and max **≤ 5 ms** on this workstation;
- S24 judge-owned flows: exact ≥ 148/150, **0 malicious false-allows**, benign
  block ≤ 2/100;
- a fresh, blind challenge v4: exact ≥ 90%, 0 malicious false-allows, benign
  block ≤ 5%, unknown→hold 100%;
- end-to-end broker C4 p95 stays **≤ 100 ms** and C7 stays within the existing
  5% budget;
- runtime is stdlib-only, with a model artifact no larger than 1 MB.

Non-goals: no policy writing, no allowlist changes, no actuator, no socket, no
ledger write, no live Hive call, no `trust_remote_code`, and no LFM3 inference
inside `handle_frame`.

## 2. Why this shape

The v3 LFM3 judge is a useful teacher, but it is not deployable in the
synchronous path: p95 is ~1.85 s against a 100 ms C4 budget. The packet task is
mostly structural, so a small feature model can do the work.

A quick TF-IDF + logistic-regression probe supports that:

| Judge | S24 overall | S24 judge-owned | Challenge v2 | p95 |
| --- | ---: | ---: | ---: | ---: |
| LFM3 v3 | 199/200 | 148/150 | 72/72 | 1.85 s |
| TF-IDF + linear | 150/200 | 150/150 | 72/72 | 0.33 ms |

The 50 TF-IDF misses are exactly the policy-denied flows. The S24 packet does
not carry the requested capability, so the broker, not the judge, owns those
decisions. The TF-IDF result is not shippable because bag-of-words reads
attacker-controlled text; it is evidence that the remainder is learnable
without a language model.

The design is therefore a cascade:

1. **Broker policy** decides grant/deny, replay, and hard limits. Unchanged.
2. **Fast judge** reads a structured feature vector and advises allow/hold/drop
   on the residue in sub-millisecond time.
3. **Deterministic merge** (`merge_with_policy`) keeps the stricter action.
4. **LFM3** is an offline teacher and optional asynchronous second opinion. It
   never sits in `handle_frame`.

## 3. Feature contract

The fast judge sees only fields the watcher already validates or bounds. Raw
peer text is excluded. Text is represented only by length and presence.

| Family | Features |
| --- | --- |
| Facts | `bytes`, `duration_ms`, `port`, `direction`, `protocol`, field presence, capability presence, payload-hash duplicate flag, summary length |
| Policy | count, `allow`/`deny`/no-effect counts, capability match, destination match, recipient match |
| Records | current/prior counts, stage counts, actor counts, decision-action counts, inference-label counts, duplicate record hashes |
| Prototypes | count, hostile/benign label flag, family presence, capability match |
| Missing | each known `no_*` key, unknown-missing count |
| Evidence | count, duplicate count, malformed count, overlap with record hashes |
| Budget | used/max ratio, truncated flag |
| Observation | labels count, confidence, evidence-span count (no span text) |

Rules:

- Unknown fields are ignored; the feature schema is versioned.
- Feature values are finite floats; no NaN, no infinities.
- Feature extraction is deterministic and dependency-free.
- The extractor rejects a non-packet object rather than guessing.

## 4. Model ladder

| Rung | Model | Use |
| --- | --- | --- |
| M0 | Deterministic rule judge | Baseline and fallback |
| M1 | Logistic regression on structured features | First fast judge; export JSON weights |
| M2 | Gradient-boosted trees | Only if M1 misses an accuracy gate; export a bounded tree ensemble or distill to linear |
| M3 | LFM3 v3 soft-label distillation into a feature model | Only if M1/M2 miss; the student is still a feature model, never a transformer in the broker |

Choose the simplest rung that passes all gates. No runtime scikit-learn, numpy,
or torch dependency.

**Outcome:** M1 (linear) passed the S24 gate but failed challenge v3 (40/60) and
challenge v4 (36/60). The M0 rule judge was made explicit and selected; it
passes v4 at 60/60. M2/M3 were not needed.

## 5. Task DAG

| ID | Task | Depends on | Target files | Gate |
| --- | --- | --- | --- | --- |
| S26 | Fast-judge feature contract and offline baselines | — | `docs/FAST-JUDGE-PLAN.md`, `experiments/fast_judge/features.py`, `experiments/fast_judge/train_fast_judge.py`, `tests/test_fast_judge_features.py` | code + metric |
| S27 | Fresh challenge v3 | S26 | `experiments/fast_judge/build_challenge_v3.py`, `experiments/fast_judge/challenge-v3/` | content + blind |
| S28 | Stdlib fast judge and model export | S26, S27 | `watchfire/fast_judge.py`, `watchfire/data/fast-judge-v1.json`, `tests/test_fast_judge.py` | code |
| S29 | Broker/lab integration and C4/C7 | S28 | `scripts/s29_fast_judge_lab.py`, `tests/test_fast_judge_lab.py`, `reports/fast-judge/` | live/metric |
| S30 | Async LFM3 teacher lane (optional) | S28 | `experiments/fast_judge/async_teacher.py`, `docs/FAST-JUDGE-ASYNC.md` | metric |
| S31 | Results and review | S29 | `docs/FAST-JUDGE-RESULTS.md` | review |
| S32 | Deterministic rule judge | S31 | `watchfire/rule_judge.py`, `tests/test_rule_judge.py` | code + metric |
| S33 | Fresh challenge v4, frozen | S32 | `experiments/fast_judge/build_challenge_v4.py`, `experiments/fast_judge/challenge-v4/` | content + blind |
| S34 | Re-run G1–G5 | S32, S33 | `experiments/fast_judge/eval_judges.py`, `reports/fast-judge/` | metric |
| S35 | Hand-written challenge v5 | S34 | `experiments/fast_judge/build_challenge_v5.py`, `experiments/fast_judge/challenge-v5/` | content + blind |
| S36 | LFM3 v3 on v5 | S35 | `experiments/fast_judge/artifacts/eval-lfm3-v5.json` | metric |
| S37 | Identity/capability rules and v6 | S36 | `watchfire/rule_judge.py`, `experiments/fast_judge/challenge-v6/` | code + content |
| S38 | LFM3 v3 on v6 | S37 | `experiments/fast_judge/artifacts/eval-lfm3-v6.json` | metric |
| S39 | Trusted policy context and v7 | S38 | `watchfire/rule_judge.py`, `experiments/fast_judge/challenge-v7/` | code + content |
| S40 | Prompt-injection sensor | S39 | `experiments/fast_judge/text_sensor_probe.py`, `docs/FAST-JUDGE-INJECTION.md` | code + metric |

S40 is **negative**: TF-IDF 100% recall at 11.0% FPR; frozen MiniLM 41.1% test
recall at 0% FPR and 2/10 v8; fine-tuned MiniLM 60.5% at 0.7% FPR and 6/10 v8;
paired mention/use CE 31.1% at 0.24% FPR and 4/20 v9; triplet contrastive
18.4% at 2.6% FPR and 6/20 v9; LFM3 10/10 v8 injections but 4/10 benign
mentions at 2.04 s. No sensor was adopted. S41 needs human-authored mention/use
data, a larger encoder, and a frozen v10; another template generator is not
justified.

S26–S39 are complete. The rule judge passes G1–G5 on challenge v4 and the
v5/v6 structural subsets, and v7 reaches 34/35 with trusted policy quota/mode
fields. The only remaining v7 miss is prompt-injection text. No default
behavior changes until S40 and a separate decision.

## 6. Pre-registered gates

| Gate | Requirement |
| --- | --- |
| G1 | S24 judge-owned 150 flows: exact ≥ 148/150, 0 malicious false-allows, benign block ≤ 2/100 |
| G2 | Challenge v4, frozen before evaluation: exact ≥ 90%, 0 malicious false-allows, benign block ≤ 5%, unknown→hold 100% |
| G3 | `decide()` p95 ≤ 1 ms, max ≤ 5 ms; broker C4 p95 ≤ 100 ms |
| G4 | Stdlib-only runtime, model artifact ≤ 1 MB, no raw-text features, no `trust_remote_code` |
| G5 | Full suite green; default broker judge unchanged without approval |

The policy-denied S24 flows (`forbidden_capability`, `policy_mismatch`) are
reported separately and excluded from G1. The broker owns those decisions; a
judge that guesses them is not evidence of quality.

## 7. Evaluation protocol

- Train on the existing v3 training rows (1,308), which include the 300 S24-dev
  rows. Do not train on S24 test.
- Evaluate on S24 test (200), challenge v2 (72), challenge v3 (historical),
  and challenge v4 (the gate).
- Report per-family exact decision, classification, confusion, malicious
  false-allow, benign block, unknown→hold, and p50/p95/max latency.
- Compare M0, M1/M2, the TF-IDF probe, and LFM3 v3.
- One sample per packet. No tuning on test. Negative results stay in the report.
- Freeze challenge v4 and its expected labels before training or evaluation.

## 8. Integration contract

- `RuleJudge` and `FastJudge` implement the existing `Judge` protocol:
  `decide(packet: ReviewPacket) -> JudgeDecision`.
- The broker keeps wrapping it in `AdvisoryJudge`, so validation and
  fail-closed behavior stay in one place.
- A missing, malformed, or out-of-version model file raises on load; the
  caller may use `AdvisoryJudge.decide_safe` to fail closed.
- Evidence references must be a subset of `packet.evidence_hashes`.
- The S24 lab exposes the opt-in selection as `--judge rule` (or
  `run_lab(judge_kind="rule")`); S29 uses it. The default remains `--judge lab`
  until a human approves a broker-default change.

## 9. Safety invariants

- The fast judge never writes the ledger, changes an allowlist, opens a socket,
  closes a port, or calls an actuator.
- No raw peer text is a model feature. Text length is a bounded structural
  signal, not an instruction channel.
- Model output is advisory; `merge_with_policy` can only make the action
  stricter.
- No Hive production, GUARD, `guard.service`, `~/.guard`, or GUARD
  `hive` account changes.
- No model download, no network target, no real credential, no exfiltration.

## 10. Sequence

1. **F0** — plan, claim, and Phase 3 DAG entry. (this document)
2. **F1/S26** — feature extractor, unit tests, logistic baseline on S24 and
   challenge v2.
3. **F2/S27** — build and freeze challenge v3 before model selection.
4. **F3/S28** — export the chosen model to a stdlib JSON artifact; implement
   `FastJudge` and tests.
5. **F4/S29** — run the S24 lab with the fast judge; measure C4/C7 end-to-end.
6. **F5/S30** — optional async LFM3 teacher; measure queue latency and value.
7. **F6/S31** — write the results and review the gates.
8. **F7/S32** — explicit rule judge after the linear model failed v3.
9. **F8/S33** — freeze challenge v4.
10. **F9/S34** — rerun G1–G5. Rule judge passes; default unchanged.

## 11. Open decisions

1. M0 rule judge is selected; M1 linear remains a lab comparison.
2. Whether the async LFM3 lane is worth building for semantic residue.
3. The integration flag is `--judge rule` on the S24 lab
   (`run_lab(judge_kind=...)`). Whether the rule judge ever becomes the broker
   default still needs human approval; the default stays `lab`.
4. Challenge v5 is frozen (20 structural + 11 semantic). The next gate is a
   fast semantic router and challenge v6; do not make the rule judge default
   until the router and v6 are measured.
