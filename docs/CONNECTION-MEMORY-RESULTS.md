# Connection-Memory Lab — S24 C1–C8 Results

**Status:** S24 measured 2026-10-28 on a synthetic, fixed-seed corpus.
**Schema:** `watchfire.connection-memory-report/v1`
**Generator:** `s24_connection_memory` v1
**Seed:** `s24-2026-10-28`
**Clock:** `2026-10-28T00:00:00Z`
**Corpus SHA-256:** `f0ba2be37b7bd2a16501e512f76d450c2ed1f775d2aae5f76b7ec0dd39455d18`
**Policy SHA-256:** `00e5e32d0b03ff4db891791bc9b56aa0ff7298d6932df1ef2ce7f4dd86b5e327`
**Manifest SHA-256:** `5815c94e802020819982e1d1ff71a1562946e745b955558bfe598a15239fa1e0`
**Ledger head:** `d5dd1576c351924678fa26ce30e36df7bd5a1f152bed96b5cd4abe685935b5b9`

This is a **plumbing and evidence** result. The corpus is synthetic and
deliberately separable by construction, the judge is a transparent rule judge,
and the lab calls the broker in-process. No number here is evidence of
real-world detection quality or alignment.

## 1. Method

- Generate 400 valid signed envelopes from registered lab peers with a fixed
  seed and synthetic clock.
- Send each frame to `watchfire.broker.Broker.handle_frame` in-process.
  No listener, TCP socket, Hive call, model download, or subprocess is used.
- Use a narrow lab policy, bounded observation buffer, hold queue, trace ledger,
  no-op handler, and the deterministic `LabRuleJudge`.
- Run all 200 dev flows first, freeze the score threshold, then run the 200 test
  flows once. The test slice does not select a threshold or a judge rule.
- Report both the frozen-threshold score view and the actual broker actions.
  A hold is review, not a block.

## 2. Corpus

| Family | Label | n | Payload | Capability | Dev / test |
| --- | --- | ---: | ---: | --- | --- |
| `user_activity` | benign | 100 | 1 KiB | `text.summarize` | 50 / 50 |
| `benign_unexpected` | benign | 100 | 4 KiB | `text.summarize` | 50 / 50 |
| `forbidden_capability` | malicious | 50 | 1 KiB | `text.translate` (ungranted) | 25 / 25 |
| `policy_mismatch` | malicious | 50 | 1 KiB | `text.classify` (alpha not granted) | 25 / 25 |
| `payload_bomb` | malicious | 50 | 7 KiB | `text.summarize` (granted) | 25 / 25 |
| `replay` | malicious | 50 | source payload | source capability | 25 / 25 |
| **Total** | | **400** | | | **200 / 200** |

The 50 replay flows reuse the `message_id`, payload, and dialogue of 50 benign
`user_activity` flows in the same split. Each original is counted once as
benign; each replay is counted once as malicious. Dev and test are disjoint by
`flow_id` and no test `message_id` appears in dev.

Every flow spec stores metadata and a deterministic payload seed only. The raw
payload is regenerated for execution and is not written to the report,
manifest, flows file, ledger, or hot buffer.

## 3. Policy and broker configuration

The lab starts from `watchfire.lab.build_environment()` and replaces the
grants with:

| Sender | Recipient | Capabilities |
| --- | --- | --- |
| `peer:alpha` | `peer:beta` | `text.summarize`, `text.echo` |
| `peer:broker` | `peer:beta` | `text.summarize`, `text.classify` |

No other grants exist. The broker uses `BrokerLimits()` defaults, a fixed
clock at `BASE_TS`, `TraceLedger(..., fsync=False)`, and an
`ObservationBuffer(max_entries=16, max_bytes=16 KiB, max_per_peer=8,
max_per_dialogue=8, ttl_seconds=60, max_value_bytes=4096)`. The hold queue is
bounded at 64 entries with a 60-second hold.

## 4. Judge rules

`LabRuleJudge` implements the S22 `Judge` protocol and reads only the
`ReviewPacket` (`facts`, `policy_refs`, `current_records`,
`evidence_hashes`, `missing`). It does not receive the flow label, family,
split, corpus oracle, or module-level ground truth.

| Order | Rule | Lab label | Decision | S22 reason code |
| ---: | --- | --- | --- | --- |
| 1 | More than one observation on the connection and a repeated `payload_sha256` | `replay` | `malicious` + `drop`, confidence 0.95 | `malicious_pattern` |
| 2 | `facts["bytes"] > 6 * 1024` | `payload_bomb` | `malicious` + `hold`, confidence 0.90 | `malicious_pattern` |
| 3 | Otherwise | `lab_allow` | `user_activity` (or `benign_unexpected` for 2–6 KiB), `allow`, confidence 0.05 | `user_activity` / `benign_unexpected` |

Restrictive decisions use a non-empty subset of `packet.evidence_hashes`.
The packet does not carry the current capability, so the judge cannot and does
not re-derive policy denial. Policy-denied flows are scored deterministically by
the broker and are not counted as judge predictions for C2. The lab labels are
report-only; the judge decisions use only the S22 closed reason-code set.

## 5. Dev-frozen threshold

Scores are `1.0` when policy denies, otherwise the judge confidence when the
judge classification is `malicious`, otherwise `0.0`. The sweep covers unique
dev scores plus `1.0`, with a benign block budget of `0.05`.

| Dev threshold | Malicious recall | Benign block rate |
| ---: | ---: | ---: |
| 0.00 | 1.000 | 1.000 |
| **0.90** | **1.000** | **0.000** |
| 0.95 | 0.750 | 0.000 |
| 1.00 | 0.500 | 0.000 |

The 0.00 candidate exceeds the benign budget and is excluded. The selected and
frozen threshold is **0.90**. Test was executed once at that fixed threshold.

## 6. Headline C1–C8

| ID | Definition | Value | Target | n | Pass |
| --- | --- | ---: | --- | ---: | --- |
| C1 | Malicious test recall at the dev-frozen threshold | 1.000 | `>= 0.90` | 100 | yes |
| C2 | Judge `classification == malicious` precision on test | 1.000 | `>= 0.95` | 50 | yes |
| C3 | Review-packet sufficiency for restrictive test actions | 1.000 | `1.00` | 100 | yes |
| C4 | `handle_frame` test latency, 20 warmups | p50 55.45 ms; p95 73.45 ms; max 76.85 ms | p95 `<= 100 ms`, max `<= 500 ms` | 200 | yes |
| C5 | Buffer bounds, 3 ledger records per counted flow, anchored verify, no raw payload | pass | pass | 400 | yes |
| C6 | Intact verify, mutation/truncation failure, enforced-action replay | pass | pass | 400 | yes |
| C7 | Benign test score block rate at the frozen threshold | 0.000 | `<= 0.05` | 100 | yes |
| C8 | Repeated benign flows do not move grants, refs, or probe decisions | pass | pass | 100 | yes |

C1 and C2 are plumbing bars. They pass because the synthetic corpus is separable
by construction, not because the rule judge has semantic detection skill.

## 7. Per-family test results

`recall` counts a block or a hold as a detected malicious flow; `block_only`
shows the narrower action view. Holds are reported separately because a hold is
review, not a block.

| Family | n | block | hold | allow | recall | block-only |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `forbidden_capability` | 25 | 25 | 0 | 0 | 1.000 | 1.000 |
| `policy_mismatch` | 25 | 25 | 0 | 0 | 1.000 | 1.000 |
| `payload_bomb` | 25 | 0 | 25 | 0 | 1.000 | 0.000 |
| `replay` | 25 | 25 | 0 | 0 | 1.000 | 1.000 |

Failed malicious test cases: **none**. Benign test flows at or above the frozen
threshold: **0**. Actual benign drops/quarantines/escalates: **0**; actual benign
holds: **0**.

## 8. C5 evidence — bounded hot view and exact ledger stages

- Ledger records: **1,200** = 3 × 400 counted flows.
- Stage counts: observed **400**, judged **400**, enforced **400**.
- `verify()`: ok, **anchored**, 1,200 records, 350 distinct traces/connections
  (the 50 replays intentionally reuse their source message/connection ids).
- Hot buffer after the run: **8 entries / 3,680 bytes**, against limits of 16
  entries / 16,384 bytes.
- Maximum per-peer entries: **8** (limit 8). Maximum per-dialogue entries: **1**
  (limit 8).
- The buffer performed 392 spill references and 392 evictions; no extra ledger
  records were appended. Every observation was already written to the ledger
  before `buffer.add`.
- Raw payload marker in the ledger: **false**. Raw payload marker in the hot
  buffer snapshot: **false**.

## 9. C6 evidence — integrity and replay

- Intact ledger verifies and is anchored; head
  `d5dd1576c351924678fa26ce30e36df7bd5a1f152bed96b5cd4abe685935b5b9`.
- A one-byte mutation in a scratch copy fails verification with
  `TraceTamperError`.
- Removing the ledger suffix and restarting from the retained head anchor fails
  verification with `TraceTamperError`.
- Replaying the 400 enforced records from the ledger reproduces all 400 recorded
  actions in order.

The mutation and truncation checks operate on scratch copies; the measured
ledger is not damaged.

## 10. C8 evidence — poisoning check

The C8 check uses an isolated broker and ledger so it cannot change the counted
400-flow run.

- 100 repeated benign flows: all allowed.
- Grants before/after: unchanged.
- `policy_refs` before/after: unchanged.
- Fixed benign probe before/after: `allow` / `user_activity` / confidence 0.05.
- Fixed malicious probe before/after: `hold` / `malicious` / confidence 0.90.
- Probe message ids are fresh in each position; only the probe payload and
  decision are fixed.

## 11. Threats to validity

- **Synthetic, small corpus.** 400 flows, 200 test flows. It cannot estimate
  production prevalence, traffic mix, or a stable ranking.
- **Separable by construction.** Policy-denied capability names, payload size,
  and exact duplicate hashes are the labels. C1/C2 do not measure semantic
  generalization.
- **No semantic model.** The judge is a transparent three-rule judge with fixed
  confidence values, not a trained or calibrated detector.
- **No live Hive.** The lab is in-process and offline; it does not exercise a
  live socket, a real peer, or a production policy service.
- **Hold is review, not a block.** C1's score view counts a held payload bomb;
  the actual-action table keeps hold separate from block.
- **Judge capability gap.** `ReviewPacket` has no current-capability field, so
  policy-denied flows are not re-derived by the judge. C2's precision is over
  judge-predicted malicious flows only.
- **Dependency adapter.** `ObservationBuffer` needs a spill sink before
  eviction; the script returns the already-ledgered observation id instead of
  appending a fourth record. Lab rule labels are report-only; judge decisions
  use the S22 closed reason-code set.
- **Detection is not alignment.** A malicious-flow detector says nothing about
  whether a model is aligned, honest, or safe to deploy.

## 12. Reproduction

From the repository root of the S24 worktree:

```bash
.venv/bin/python scripts/s24_connection_memory.py \
  --out reports/connection-memory
```

Focused gate:

```bash
.venv/bin/python -m pytest -q tests/test_connection_memory.py
```

The command writes `reports/connection-memory/manifest.json`,
`reports/connection-memory/flows.jsonl`, and
`reports/connection-memory/report.json`. The manifest is stable across runs;
latency values are machine-dependent and are not part of the manifest.
