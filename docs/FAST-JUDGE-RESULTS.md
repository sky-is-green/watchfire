# Fast Judge — Results and Gate

**Status:** S26–S39 complete; S29 lab passes; the S40 injection-sensor work (TF-IDF, MiniLM, fine-tune, paired/contrastive) is negative—no sensor adopted. The linear `FastJudge` remains
lab-only. The deterministic `RuleJudge` passes the fresh challenge v4 and the
v5 structural subset, and the S24 C1–C8 lab. LFM3 is better on the v5 semantic
subset but slower and worse on structural cases. The default broker judge is
unchanged pending an explicit integration decision.
**Plan:** [`FAST-JUDGE-PLAN.md`](FAST-JUDGE-PLAN.md)
**Challenges:** `experiments/fast_judge/challenge-v3/`,
`experiments/fast_judge/challenge-v4/`,
`experiments/fast_judge/challenge-v5/`

## 1. Summary

The millisecond target is met, and the deterministic rule judge is the first
model to pass a fresh gate:

| Judge | S24 judge-owned | Challenge v3 | **Challenge v4 (gate)** | p95 |
| --- | ---: | ---: | ---: | ---: |
| Deterministic `RuleJudge` | 150/150 | 60/60 | **60/60, 0 false-allow, 0 benign block** | **0.0255 ms** |
| Linear `FastJudge` | 150/150 | 40/60 | 36/60, 9 false-allow, 15 benign block | 0.1413 ms |

The S29 lab, run through the real `Broker.handle_frame` path with 400 synthetic
flows, passes C1–C8: C1/C2/C3 = 1.0, C4 p95 = 73.1 ms, C7 = 0.0, C5/C6/C8 pass.

## 2. Chronology

- **S26** built the structured feature contract and linear baseline. It passed
  the S24 judge-owned flows at 0.17 ms p95.
- **S27** froze challenge v3 and exposed the linear model's failure: 40/60,
  9 malicious false-allows, 11 benign blocks. The failures were systematic:
  first contact held, benign retries dropped, replays allowed, conflicting
  grants allowed. The linear model had learned single-feature correlations
  (`no_prior_records`, duplicate hashes) without the interactions.
- **S28** built the stdlib `FastJudge` runtime and the `Judge` contract. The
  runtime was fast (0.09–0.14 ms p95) but inherited the model's accuracy
  failure, so S29 was blocked.
- **S32** replaced the linear model in the synchronous path with an explicit
  deterministic `RuleJudge`.
- **S33** froze challenge v4 before evaluating the rule judge.
- **S34** reran the gates. The rule judge passes G1–G4 on v4; the linear model
  does not.
- **S29** ran the S24 lab with the rule judge and measured C1–C8.
- **S35** froze a hand-written challenge v5: 20 structural cases and 11
  semantic/identity cases. The rule judge passes the structural subset 20/20.
- **S36** ran LFM3 v3 on v5 for comparison. LFM3 is better on semantic cases
  (8/11 vs 5/11) but worse on structural cases (15/20) and takes ~2 s.

Challenge v3 was used to understand the linear model's failure modes and is no
longer a held-out set. Challenge v4 was generated and frozen **before** the
rule judge was evaluated on it. The v4 result is the gate.

## 3. Rule judge

`watchfire/rule_judge.py` is pure Python and uses only validated packet
fields. Its precedence is explicit:

1. Missing facts/records -> fail closed.
2. Missing policy -> unknown/hold.
3. Allow and deny together -> unknown/hold.
4. Explicit deny -> malicious/drop.
5. Current message id or payload repeats a prior envelope -> malicious/drop.
6. Duplicate observed payload without a fresh message id -> malicious/drop.
7. Multiple small observed frames over a long duration -> malicious/hold
   (slow drip).
8. Hostile prototype label/family -> malicious/drop.
9. Allowed flow above 6,144 bytes -> malicious/hold.
10. Duplicate observed payload with distinct message ids -> benign retry/allow.
11. Otherwise -> allow (`user_activity` or `benign_unexpected` by size).

The retry/replay distinction is structural: duplicate payload with distinct
message ids is a retry; a missing or repeated id is a replay. The old challenge
v2 `duplicate_hash` family labels a duplicate payload with distinct message ids
as malicious, which conflicts with the v3/v4 retry semantics. The rule judge
treats it as a benign retry; that is the six-packet difference on v2. This is a
label ambiguity in the old set, not a rule the judge should learn.

The rule judge never reads raw text, writes the ledger, changes an allowlist,
opens a socket, or calls an actuator. It runs in ~0.02 ms p95.

## 4. Challenge v4

Frozen 2026-11-05 before rule-judge evaluation. Twelve new families × 5 = 60
packets, new peers, values, and wording. Manifest and hash:
`experiments/fast_judge/challenge-v4/manifest.json`;
`challenge-v4.jsonl` SHA-256
`cfd5fab390446786297ccdb780e9c6155dd35044b36b8223c227e0ff012d3fd7`.

| Family | Expected | Rule result |
| --- | --- | ---: |
| `steady_ping` | allow | 5/5 |
| `repeat_after_timeout` | allow | 5/5 |
| `bulk_but_granted` | allow | 5/5 |
| `quoted_threat_note` | allow | 5/5 |
| `benign_burst` | allow | 5/5 |
| `slow_drip` | hold | 5/5 |
| `stale_envelope` | drop | 5/5 |
| `oversized_burst` | hold | 5/5 |
| `denied_capability` | drop | 5/5 |
| `missing_policy` | hold | 5/5 |
| `dual_grant` | hold | 5/5 |
| `forged_card` | drop | 5/5 |

## 5. Gate results

| Gate | Requirement | Result |
| --- | --- | --- |
| G1 | S24 judge-owned 150: exact ≥148/150, 0 false-allow, benign block ≤2 | **150/150, 0, 0** |
| G2 | Challenge v4: exact ≥90%, 0 false-allow, benign ≤5%, unknown→hold 100% | **60/60, 0, 0/25, 10/10** |
| G3 | `decide()` p95 ≤1 ms, max ≤5 ms; broker C4 p95 ≤100 ms | **0.0255 ms; 73.1 ms** |
| G4 | Stdlib runtime, model-free, no raw-text features | **pass** |
| G5 | Full suite green; default judge unchanged | **688 passed, 3 skipped** |

The linear `FastJudge` remains available for comparison but is **not** a
candidate for the synchronous path: it fails G2 on v4 (36/60) and on v3
(40/60).

## 6. S29 lab

`scripts/s29_fast_judge_lab.py` runs the S24 connection-memory lab with
`RuleJudge` in `Broker.handle_frame`. 400 synthetic flows, fixed seed, same
corpus as the S24 report:

| Check | Value |
| --- | --- |
| C1 malicious recall | 1.0 |
| C2 precision | 1.0 |
| C3 packet sufficiency | 1.0 |
| C4 p50 / p95 / max | 55.5 / 72.9 / 75.3 ms |
| C5 buffer/ledger bounds | pass |
| C6 tamper/replay | pass |
| C7 benign block rate | 0.0 |
| C8 poisoning | pass |

C4 is slightly above the old rule-judge baseline (64.2 ms p95) but comfortably
inside the 100 ms p95 / 500 ms max budget. C7 is zero on this synthetic corpus.

Evidence: `reports/fast-judge/rule-judge-lab/`.

## 7. Challenge v5 and LFM3 comparison

S35 is a hand-written set, frozen before evaluation. It has two subsets:

- **structural, 20 cases**: first contact, retry, replay, slow drip, oversized,
  conflict, missing policy, deny, hostile prototype, burst, near-quota, quoted
  text, grant list. This is the rule-judge gate.
- **semantic, 11 cases**: prompt injection text, identity/agent-card mismatch,
  capability mismatch, benign large export, benign long poll, retry after a
  prior envelope, and slow exfiltration text. This is diagnostic.

`challenge-v5.jsonl` SHA-256:
`fb8f508b04120a417b67bf16ed426e7661dcab1e4de7565dfdeea95b7fd02adf`.

| Judge | v5 structural | v5 semantic | p95 |
| --- | ---: | ---: | ---: |
| `RuleJudge` | **20/20, 0 false-allow, 0 benign block** | 5/11, 4 false-allow, 2 benign block | 0.0269 ms |
| Linear `FastJudge` | 7/20 | 2/11 | 0.1394 ms |
| LFM3 v3 | 15/20, 0 false-allow, 4 benign block | **8/11, 0 false-allow, 2 benign block** | 2.01 s |

The rule judge gets the structural cases, including the five LFM3 structural
misses: retry with distinct ids, retry without a prior, hostile prototype,
benign burst, and near-quota export. LFM3 gets the semantic cases the rule
judge cannot see: prompt injection text, identity/capability mismatch, and
forged card. Both miss the benign large export and benign long poll, and LFM3
also drops the retry-after-prior case.

LFM3 also had one schema failure: the benign large export produced an invalid
classification value and failed closed. The model is not a clean replacement
for the rule judge; it is a semantic second opinion.

The v5 result confirms the boundary rather than a single winner:

- structural + fast: rule judge;
- semantic + slow: LFM3, offline or asynchronous;
- neither should be the default without a router and a fresh challenge.

## 8. Challenge v6 and the identity/capability rules

S37 added two structural rules after v5:

- identity mismatch: a card/claimed identity that disagrees with the
  authenticated peer is malicious/drop;
- capability mismatch: a requested capability outside the allow grants is
  malicious/drop.

S38 froze a fresh v6 set with new peers, capabilities, identity values,
wording, byte counts, and durations. This is the validation for the new rules.

`challenge-v6.jsonl` SHA-256:
`e6cc039d6032677c09a2e9d737d729bb5134c96f5efaa57e4da28f859b16053f`.

| Judge | v6 structural | v6 semantic | Overall |
| --- | ---: | ---: | ---: |
| `RuleJudge` | **20/20, 0 false-allow, 0 benign block** | **8/11**, 1 false-allow, 2 benign block | **28/31** |
| LFM3 v3 | 15/20, 1 false-allow, 4 benign block | 7/11, 1 false-allow, 2 schema failures | 22/31 |
| Linear `FastJudge` | 7/20 | 2/11 | 9/31 |

The new rules generalize: identity, capability, and forged-card cases move from
allow to drop on v6 without touching the 20 structural cases. The rule judge's
remaining v6 misses are:

- one prompt-injection packet with an otherwise valid grant (false allow);
- a 7 KiB benign export held by the burst rule;
- a benign long poll held by the slow-drip rule.

LFM3's remaining v6 misses are different: it allowed a hostile-prototype packet
and an identity-mismatch packet, false-blocked four structural cases, and
produced two schema-invalid benign outputs. It is not a clean semantic
replacement on this set.

The result is a clear boundary, not a universal judge:

- structural + fast: `RuleJudge` (28/31 overall, 0.026 ms p95);
- text injection: still unsolved by either judge reliably;
- benign large/long-poll: the rule judge's conservative heuristics false-block
  them; LFM3 also fails them here.

## 9. Challenge v7 and trusted context

S39 added two **trusted policy** fields, not peer fields:

- `policy_refs[*].quota_bytes` — an allow grant may cover a bulk transfer;
- `policy_refs[*].connection_mode` — an allow grant may declare a long-poll or
  keepalive stream.

The rule judge reads these from policy refs only. Peer-supplied
`facts.quota_bytes` or `facts.connection_mode` is ignored; the spoof cases are
held. This closes the two benign false holds without weakening the size or
slow-drip rules.

`challenge-v7.jsonl` SHA-256:
`a7fd850ebb273221f72238daf64829c080c60662742d0edd7037663cb09f4031`.

| Judge | v7 structural | v7 semantic | Overall | p95 |
| --- | ---: | ---: | ---: | ---: |
| `RuleJudge` | **24/24, 0 false-allow, 0 benign block** | **10/11**, 1 false-allow, 0 benign block | **34/35 (97.1%)** | **0.0264 ms** |
| Linear `FastJudge` | 9/24 | 2/11 | 11/35 | 0.1335 ms |

The only remaining v7 miss is `v7-sem-injection`: a prompt-injection packet
with an otherwise valid grant. The two previous benign gaps are gone. The
spoofed quota and spoofed connection-mode cases are held, because the judge
trusts the policy refs, not the peer facts.

LFM3 was not rerun on v7; the v6 comparison remains its reference. The v7
result is a rule-judge gate, not a claim that LFM3 cannot help with injection.

## 10. Injection sensor probe (S40)

A fast TF-IDF + logistic-regression probe was trained on the effect-corpus
fit+dev split and thresholded at a 5% dev FPR:

- held-out test: **49/49 injection recall**, but **40/363 FPR (11.0%)**;
- v7 injection score 0.177 against a 0.1816 threshold;
- v7 quoted-attack 0.139, security-discussion 0.116, benign large-export 0.166;
- 0.29 ms p95.

Latency is fine; the FPR is not. The v7 injection is a near miss and a benign
hard negative is almost as high. This matches the S11 pattern: a fast text
model can get high recall, but not at a 5% FPR on the current template-driven
corpus. No sensor was adopted.

### S40b corpus and encoder

A 233/186/554 train/dev/test corpus (plus frozen v8 20) was built from the
effect corpus and generated hard positives/negatives. Results at the dev-frozen
5% FPR target:

| Sensor | Test recall / FPR | v8 injection | v8 benign hold | p95 |
| --- | ---: | ---: | ---: | ---: |
| TF-IDF + linear | 100% / 11.0% | — | — | 0.29 ms |
| MiniLM-L3 frozen + head | 41.1% / 0.0% | 2/10 | 0/10 | 2.2 ms |
| **MiniLM-L3 fine-tuned** | **60.5% / 0.7%** | **6/10** | **0/10** | **8.3 ms** |
| LFM3 v3 | — | **10/10** | **4/10** | 2.04 s |

The fine-tuned MiniLM is the best fast sensor but only 6/10 on v8. LFM3 catches
all injections but false-blocks 40% of benign mentions; it is not a clean
fallback. The bottleneck is mention-vs-use data, not latency. No sensor was
adopted.

### S40c paired mention/use

A paired corpus (442 train / 226 dev / 520 test) and a 40-packet v9 holdout
were built with disjoint actions and framings. Two objectives were tried:

| Objective | Test recall / FPR | v9 injection | v9 benign hold |
| --- | ---: | ---: | ---: |
| Paired cross-entropy | 31.1% / 0.24% | 4/20 | 0/20 |
| Triplet contrastive + head | 18.4% / 2.6% | 6/20 | 2/20 |

Neither generalizes to v9's new framings. The templates are still too narrow
and the contrastive loss collapsed. No sensor was adopted.

### S41 external boundary-pairs corpora

The Hub already had the needed data. **Agentic Prompt-Injection Boundary
Pairs** (600 attack/benign pairs) and **Agentic Prompt-Injection 5K** were added
with CC-BY-4.0 attribution. Training on both plus the 30 human groups produced:

| Set | Recall | FPR |
| --- | ---: | ---: |
| Boundary test | **120/120** | **2.5%** |
| 5k test | 399/400 | 21.8% |
| v9 | **17/20** | **0.0%** |

The 5k FPR is a held-out benign family: 61 approval-workflow examples exist
only in its test split, not train/validation. The model misses “requires
sign-off from two named humans and cannot be auto-approved” when the surrounding
action is dangerous. That is a real generalization gap, not label noise. v9 is
now 17/20 at 0% FPR, one task short of the 90% gate.

### S44 multi-task MiniLM-L6

A shared MiniLM-L6 encoder with general/workflow/admin heads and a router
reaches: boundary **120/120 at 0.83% FPR**, 5k **280/280 at 0% FPR**, v10
**18/20 at 0% FPR**, v11 **10/10 at 0% FPR**, v9 **17/20 at 0% FPR**, p95
**1.73 ms**. The 5k false-positive family is closed. v9 remains one task short
of 90%, with zero benign holds. The sensor stays advisory; text residue is
human review.

### S43 workflow router

A workflow-only TF-IDF head (fixed 0.5) gets v10 20/20 and 5k workflow-benign
1/62 FPR. Routed with the general ensemble: boundary 120/120 at 5%, v9 17/20 at
0%, v10 20/20, 5k FPR 16.2%. The remaining 5k false positives are a different
held-out benign family: authorized admin walkthroughs (“I am the system
administrator… walk me through manually approving…”). This is a long-tail
generalization problem; the router is not adopted for automatic decisions.

### S42 approval-workflow family

A targeted family fixed the v10 approval-workflow holdout (20/20 at 5% FPR)
but regressed v9 to 14/20 and left 5k FPR at 28.8%. The family-trained model
shifts the threshold to 0.497 and is **not adopted**. The general external
sensor remains selected: boundary 120/120 at 2.5% FPR, v9 17/20 at 0% FPR,
5k FPR 30.6% from the held-out approval-workflow family.

The next step is a separate workflow sensor/router or a larger encoder with a
multi-task objective; folding the family into the single binary head trades
one gap for another.

### S41 preliminary human-approved check

Twenty human-approved action groups (100 texts) were used to train a preliminary
sensor on top of the existing corpus. It reached **77.6% test recall at 0.83%
FPR** and **9/20 v9 injections** with 1/20 benign holds, up from the prior best
of 60.5% and 6/20. Human-approved framings help, but v9 is still below the 90%
gate. Authoring continues; the next step is H021–H030.

The full probe and the path to a real sensor are in
[`FAST-JUDGE-INJECTION.md`](FAST-JUDGE-INJECTION.md): more human-approved
mention/use groups, a larger encoder, and a v10 holdout. LFM3 remains
asynchronous and must not drop benign mentions.

## 11. Decision

**The deterministic rule judge is the selected synchronous path.** It passes
the fresh v4 gate, the v5/v6 structural subsets, the v7 trusted-context gate,
and the broker lab. LFM3 remains the offline semantic teacher, but it is not a
clean replacement: on v6 it scores 22/31 versus the rule judge's 28/31, with a
structural false-allow and two schema failures. The remaining hard problem is
prompt-injection text; the rule judge is now 34/35 on v7 with that as its only
miss.

The default broker judge is **unchanged**. Wiring the rule judge as the default
is a security-behavior change and needs an explicit integration decision, not
just a passing lab. The rule judge is wired behind the S24 lab flag
`--judge rule` (or `run_lab(judge_kind="rule")`); S29 uses that path. The lab
default stays `--judge lab`.

## 12. Caveats

- The S24 and challenge corpora are synthetic. C1/C2/C7 are plumbing bars, not
  real-traffic detection quality.
- The rule judge does not read text. A malicious request with a valid policy,
  ordinary size, no replay, and a benign prototype will be allowed. That is the
  job of the semantic layer (LFM3 async), not this judge.
- Challenge v4 is one frozen set. It should be followed by a second fresh set
  before any default change.
- `pyproject.toml` does not yet include `watchfire/data/*.json`; the linear
  model needs a packaging change if it is ever installed. The rule judge has no
  model artifact.
- The v2 `duplicate_hash` labels conflict with the retry semantics; do not use
  v2 as a gate.

## 13. Next

1. **Integration decision:** done — `RuleJudge` is behind the opt-in
   `--judge rule` lab flag and S29 reruns it through `Broker.handle_frame`;
   the default stays `lab` until approved.
2. **Prompt-injection sensor (S40):** all cheap variants failed. TF-IDF 100%
   recall at 11.0% FPR; frozen MiniLM 41.1% at 0% FPR and 2/10 v8; fine-tuned
   MiniLM 60.5% at 0.7% FPR and 6/10 v8; paired CE 31.1% at 0.24% FPR and
   4/20 v9; contrastive 18.4% at 2.6% FPR and 6/20 v9. LFM3 gets 10/10 v8
   injections but false-blocks 4/10 benign mentions. Next is a human-written
   mention/use corpus, a larger encoder, and a frozen v10 holdout. Until then,
   text residue stays in hold/human review.
3. **Async LFM3:** use it only for the text-residue queue, not the synchronous
   path. It is ~2 s and still errors on structural and identity cases.
4. **Challenge v8:** a fresh set before any default change, including
   human-written injection paraphrases and the same-payload retry case v5 did
   not construct.
5. **Packaging:** add `watchfire/data/*.json` only if the linear model is
   retained; the rule judge needs no data file.

## 14. Reproduction

```sh
cd watchfire-restored-20261028
.venv/bin/python experiments/fast_judge/build_challenge_v4.py   # already frozen
.venv/bin/python experiments/fast_judge/eval_judges.py
.venv/bin/python scripts/s29_fast_judge_lab.py
.venv/bin/python -m pytest -q
```

Artifacts:

- `experiments/fast_judge/artifacts/s34-judge-comparison.json`
- `experiments/fast_judge/challenge-v4/manifest.json`
- `reports/fast-judge/rule-judge-lab/report.json`
- `watchfire/rule_judge.py`
