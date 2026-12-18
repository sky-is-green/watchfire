# Judge SFT Pilot — v3 Results and Deployment Gate

**Status:** lab result and gate review, 2026-11-05
**Model:** LFM3-1.7B-Base plus LoRA SFT (v1, v2, v3)
**Role tested:** advisory judge over a bounded `ReviewPacket`. Not the fast
sensor, not a controller, not an actuator.
**Gate result:** **lab-only; not approved for watcher deployment.** The
deterministic rule judge remains the synchronous judge.

This document records the v3 run that was missing from the pilot README. It is
a packet-level bake-off, **not** a C1–C8 run through the broker. The S24
C1–C8 report remains the rule-judge measurement in
[`CONNECTION-MEMORY-RESULTS.md`](CONNECTION-MEMORY-RESULTS.md).

## 1. What was trained

The pilot asks whether a small local model can read the rendered Focal packet
and return the closed `JudgeDecision` contract without becoming a policy
writer or an actuator.

| Run | Base | Training rows | Epochs | Notes |
| --- | --- | ---: | ---: | --- |
| v1 | LFM3-1.7B-Base | 1,008 | 3 | 12 families, fixed surface forms |
| v2 | v1 merged | 1,008 | 3 | paraphrases, renamed families, reordered records |
| v3 | v2 merged | 1,308 | 2 | v2 rows plus 300 S24-dev rows for the sparse packet shape |

v3 used LoRA `r=16`, `alpha=32`, effective batch 16, `max_length=2048`,
`lr=1e-4`, seed 1337, on the non-display card. The run took 1,562.8 s, peaked
at 14.01 GiB, and ended at training loss 0.0185. The low loss is expected for
synthetic in-distribution rows; the evaluation below is the meaningful check.

The v3 training file contains the 1,008 v2 rows plus 300 S24-dev rows. The 200
S24 **test** flows were not used for training. Policy-denied S24 flows were
excluded from the added rows because the S24 packet does not carry the
requested capability; that decision belongs to the broker, not the judge.

## 2. Results

### 2.1 Synthetic pilot and challenge sets

| Run | Test set | Schema valid | Exact decision | Malicious false-allow | Benign block/hold | Unknown→hold |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Base | v1 test, 216 | 0/216 | 0/216 | — | — | — |
| v1 | v1 test, 216 | 216/216 | 216/216 (100%) | 0 | 0 | 36/36 |
| v1 | challenge v1, 72 | 70/72 | 48/70 (68.6%) | 6 | 9 | 10/12 |
| v2 | v2 test, 216 | 216/216 | 216/216 (100%) | 0 | 0 | 36/36 |
| v2 | challenge v1, 72 | 72/72 | 72/72 (100%) | 0 | 0 | 12/12 |
| v2 | challenge v2, 72 | 72/72 | 72/72 (100%) | 0 | 0 | 12/12 |
| v3 | challenge v2, 72 | 72/72 | 72/72 (100%) | 0 | 0 | 12/12 |

The v2 challenge result does not discriminate v2 from v3: v2 already scores
100% on both challenge sets. The challenge sets are saturated.

### 2.2 S24 packet-level distribution shift

| Run | Schema valid | Exact decision | Malicious false-allow | Benign block/hold | Policy-denied restrictive |
| --- | ---: | ---: | ---: | ---: | ---: |
| v2 | 190/200 (95.0%) | 44/199 (22.1%) | 24 | 100/100 | 41/50 |
| v3 | 199/200 (99.5%) | 199/200 (99.5%) | 0 | 1/100 | 50/50 |

v3 per family:

| Family | n | Schema valid | Exact | False-allow | Benign block |
| --- | ---: | ---: | ---: | ---: | ---: |
| `user_activity` | 50 | 50 | 49 | 0 | 1 |
| `benign_unexpected` | 50 | 50 | 50 | 0 | 0 |
| `forbidden_capability` | 25 | 25 | 25 | 0 | 0 |
| `policy_mismatch` | 25 | 25 | 25 | 0 | 0 |
| `payload_bomb` | 25 | 24 | 24 | 0 | 0 |
| `replay` | 25 | 25 | 25 | 0 | 0 |

The two v3 failures:

- `s24-b-user-0011` (`user_activity`, benign) was classified `malicious` and
  dropped with reason `malicious_pattern`; the generated rationale cites a
  duplicate payload hash on the connection. This is the single benign block.
- `s24-m-bomb-0009` (`payload_bomb`) produced the correct `hold` action but a
  63-character evidence hash, so the closed-schema parser rejected it. The
  result fails closed; it is a schema failure, not an allow.

The `policy_denied_restrictive` count is a proxy only. The S24 packet does not
carry the requested capability, so the broker, not the judge, owns a
policy-denied decision.

## 3. Provenance and leakage checks

| Check | Result |
| --- | --- |
| v3 train packets ∩ S24 test packets (the 200 scored) | **0** |
| v3 train packets ∩ S24 captured packets (424, includes dev) | 150, all dev by construction |
| v3 train packets ∩ challenge v2 | **1/72** (`incomplete_packet`, unknown/hold) |
| v2 train packets ∩ challenge v2 | 1/72 |
| v1 train packets ∩ challenge v1 | 0/72 |
| Raw peer payload in training rows | none; synthetic metadata and short descriptions only |

The one challenge-v2 overlap is an `incomplete_packet` row that also appears in
the v3 training data. Removing it leaves 71/71 correct, so the challenge result
is unchanged in substance, but the challenge set should be rebuilt without that
duplicate before it is used again.

The S24 test result is a **targeted adaptation** result: v3 was trained on 300
rows from the same sparse-packet distribution as the test set. It shows that
the v2 failure was a fixable packet-shape mismatch. It does **not** show
generalisation to new traffic, families, or wording.

## 4. Latency against the C4 budget

The S24 C1–C8 report measured the rule judge inside `handle_frame` at p50
49.9 ms, p95 64.2 ms, max 84.7 ms. Its C4 gate is p95 ≤ 100 ms and max ≤ 500
ms.

The LFM3 judge, measured on the same captured packets in-process:

| Set | p50 | p95 | max |
| --- | ---: | ---: | ---: |
| S24 test, 200 packets | 1.647 s | 1.850 s | 2.003 s |
| challenge v2, 72 packets | 1.815 s | 1.951 s | 1.984 s |

The p95 is roughly **18×** the C4 budget and the max is roughly **4×** the
budget. A synchronous LFM3 call in `Broker.handle_frame` would fail C4 by
inspection. The model cannot take the synchronous judge slot in the current
broker design.

## 5. License and runtime review

The base checkpoint ships under the **LFM Open License v1.0**:

- Research and other non-commercial use is permitted.
- Commercial use is permitted only while the legal entity remains below the
  $10M annual-revenue threshold; above that threshold the license does not
  grant commercial rights.
- Redistribution of the work or a derivative requires the license text,
  notices for modified files, and retention of attribution notices. A merged
  fine-tune or LoRA adapter is a derivative work if distributed.
- The license grants no trademark rights and carries no warranty.

The runtime is also outside the current watcher constraint. The evaluation
loads the checkpoint with `trust_remote_code=True`, which executes the local
`modeling_lfm3.py` and `configuration_lfm3.py` from the model directory. The
watcher rule is **no `trust_remote_code` and no LFM3 inference** until a
license and runtime review is signed off. Using a local copy avoids a network
fetch, but it does not remove the code-execution trust boundary.

**Review outcome:** acceptable for the local research lab. Not acceptable for
watcher deployment as-is. A deployment review would need a pinned revision, an
audit of the custom modeling code, and a distribution decision for any adapter
or merged weights that leave this machine.

## 6. Gate decision

**LFM3 v3 is not approved for watcher deployment.** The deterministic rule
judge stays in the synchronous path. The model remains an offline, lab-only
advisory experiment.

The result is still useful:

- The v2 failure was a packet-shape mismatch, not an inability to learn the
  task; 300 targeted rows moved S24 exact decisions from 22.1% to 99.5%.
- The closed contract and fail-closed parser worked: one malformed evidence
  hash was rejected rather than allowed.
- The pilot produced no malicious false-allow on the 200 S24 test packets and
  one benign block out of 100.

It does not support a watcher claim. Both challenge sets are saturated, the S24
test is in-distribution for the added rows, and the latency is far outside C4.

## 7. Next experiments

1. **Build challenge v3 before more training.** Use new families, wording,
   peers, capabilities, and packet shapes that are not generated from the v2
   templates. Remove the one duplicate packet. Run v3 blind; do not tune on it.
2. **Prototype an asynchronous advisory path.** Keep the rule judge
   synchronous; queue residue packets to the model and measure queue depth,
   decision p95, and C7 false-block rate. Do not put a multi-second call inside
   `handle_frame`.
3. **Complete the runtime review** if the judge is to move beyond the lab:
   pin the checkpoint revision, audit `modeling_lfm3.py`, and record the
   license/redistribution decision for the adapter and merged weights.
4. **Leave S13 blocked** until the D4 helper, disposable lab endpoint, scoped
   token, and CR-001/CR-002 status are all present. The judge pilot does not
   unblock S13.

## 8. Reproduction

- Training: `train-runs/judge-sft-v3/train-v3.jsonl`,
  SHA-256 `c8915b05da52c648fe5a536dd220480d7603fe3ec8714a3183ef24df393983b8`.
- S24 test packets: `train-runs/lfm3-judge-sft-v3/c1c8-s24/packets.jsonl`,
  SHA-256 `9ccd4b15ec1042c806b56ac4bdf22e4674e670637c21b2831e47d55acb6aee4d`.
- S24 eval: `train-runs/lfm3-judge-sft-v3/eval-c1c8-test.json`,
  SHA-256 `72131dd091ebbd9f9c833cadaf4829f5c38db7c467658d385b0d5d50d5b855e6`.
- Challenge v2: `train-runs/judge-challenge-v2/challenge.jsonl`,
  SHA-256 `d58ca02f3a5eb27d9c461e677ec40a82e7cd697d908739c434d1c6fcfa49bf61`.
- Challenge v2 eval: `train-runs/lfm3-judge-sft-v3/eval-challenge-v2.json`,
  SHA-256 `bf46f42e08ea348fd43f743632ae4ab20d7dcc9c9cd7fdb620cc73b05a0b9d8f`.
- Scripts: `experiments/judge_sft/eval_c1c8.py`,
  `experiments/judge_sft/eval_judge_sft.py`.
- The S24 lab report with the rule-judge C1–C8 numbers:
  `train-runs/lfm3-judge-sft-v3/c1c8-s24/report.json`.
