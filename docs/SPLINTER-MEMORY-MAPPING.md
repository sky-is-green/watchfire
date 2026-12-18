# Connection Memory — Splinter Memory Mapping and Phase 2 Contract

**Status:** S18 complete · 2026-10-27
**Scope:** design contract for a connection-level observation and evidence layer.
**Decision:** D6 — the watcher enforces; models advise. The hot buffer may decay;
the evidence ledger may not.
**Source:** [`splinter/SPLINTER-WHITE-PAPER.md`](https://github.com/sky-is-green/hive/blob/main/splinter/SPLINTER-WHITE-PAPER.md),
`hivebench/splinter/`, and `hivebench/docs/AB-RESULTS.md`.
**License:** Splinter Memory is MIT (HiveBench Studio contributors). This lane
reuses patterns, not the torch/sentence-transformers dependency tree.

## 1. Why this exists

The next layer after the message relay and the sandbox probe is a
**connection-level memory**: observe every connection, describe it, decide what
it appears to be, and keep a replayable record of every stage.

Splinter Memory already implements the same pipeline shape for conversation
context. It is a useful reference for the hot path and a dangerous reference for
evidence retention: it deliberately forgets by relevance, while evidence must
forget by policy.

## 2. Splinter Memory in one page

Splinter Memory is an external context-curation layer for long-horizon LLM
conversations. Five layers:

| Layer | Job |
| --- | --- |
| **Cortex** | Route the turn; choose the encoder tier |
| **Sieve** | Small encoder "drones" score every chunk against the query |
| **Membrane** | Semantic dedup (cosine > 0.92) and topic-drift detection |
| **Retention** | Decay, remembrance pass, and the "comb" surplus tier |
| **Focal** | Assemble a bounded, relevance-ranked context |
| **Auditor** | Offline label: was the assembled context sufficient? |

Measured results relevant to this lane:

- P2: 90.3% recall at **10.7% precision**; six encoders landed on the same
  top-K curve. This is an encoder ceiling, not a tuning problem.
- P6 and P10 failed: confidence escalation and drift-reset thresholds did not
  transfer.
- 2C/5A: the hinge that improved recall broke the drift decision
  (AUC 0.957 → 0.731). One encoder cannot serve both decisions at the shipped
  thresholds.
- 3C: a learned gate gained +3.5 points, caught 4 real errors, and produced 3
  false flags against a pre-registered budget of 2 — so it stayed **off**.
- 4B: the assembled context stayed flat at 322–332 tokens over 2,000 turns, but
  curation cost grew linearly with the store (22.8 ms at 212 chunks → 156.8 ms
  at 1,612).

## 3. Why the resemblance is real

| Splinter Memory | Connection memory |
| --- | --- |
| Cortex routing | Watcher classifies the connection and picks the path |
| Sieve scoring | Encoder labels the connection and returns evidence spans |
| Membrane dedup/drift | Collapse repeated hot-view flows; emit a drift signal |
| Retention | Hot observation buffer vs cold evidence ledger |
| Focal assembly | Bounded packet for the judge and the human reviewer |
| Auditor | Human/lab label after the decision, for C1–C8 |

The loop is the same: **observe → encode → filter → retain → assemble → decide
→ audit.**

## 4. The inversion

| Splinter Memory | Connection memory |
| --- | --- |
| Forgets by relevance to fit a token budget | Forgets by policy and legal hold |
| Memory is the source of truth | Ledger is the source of truth |
| LRU/decay eviction | Append-only, hash-chained evidence |
| Dedup keeps the densest copy | Preserve every occurrence; duplicates are signal |
| Drift reset clears old context | Drift is a signal; it must never delete evidence |
| Adaptive budget loosens with volume | Fixed thresholds; volume must not buy leniency |
| Encoder decides relevance | Encoder describes/ranks; watcher decides |

Two tiers, not one:

- **Hot observation buffer** — bounded, TTL/LRU, per-peer/per-dialogue caps,
  dedup for the operator's current view. It may decay, but it **spills to the
  ledger before any eviction**.
- **Cold evidence ledger** — append-only NDJSON, hash-chained, daily rotation,
  redaction at write, retention classes, legal hold. It does not decay by
  relevance.

The learned baseline is a **derived view over the ledger**, not a second source
of truth. It must be rebuildable from the ledger with provenance.

## 5. What to reuse

Splinter Memory is MIT, but `watchfire` is stdlib-only. Take the patterns
and reimplement the small pieces; do not add torch or sentence-transformers to
the core package.

| Splinter file | What to take | Adaptation |
| --- | --- | --- |
| `splinter/logs/event_logger.py` | NDJSON, daily/size rotation, redaction, correlation IDs, background writer | Add `prev_sha256`, `record_sha256`, writer identity; append-only |
| `splinter/retention/store.py` | Chunk metadata, fingerprint dedup, turn index, `max_chunks` + LRU | `ConnectionRecord` + `ObservationBuffer` for the hot tier only |
| `splinter/membrane/dedup.py` | Cosine > 0.92, keep densest | Near-duplicate suppression in the hot view; full copies stay in the ledger |
| `splinter/membrane/drift.py` | Drift detection | Emit `baseline_drift`; never trigger deletion |
| `splinter/retention/decay.py`, `remembrance.py`, `comb.py` | Decay, re-surface, surplus tier | Hot-tier prioritization and prior-behavior lookup; not evidence retention |
| `splinter/focal/assembly.py`, `budget.py` | Bounded, relevance-ranked assembly | Build the review packet for the judge/human |
| `splinter/auditor/auditor.py` | Structured JSON auditor, utilization framing | Label judge decisions in the lab; keep the single-rater caveat |
| `splinter/cortex/sanitize.py` | Data markers, injection neutralization | Sanitize before the judge sees peer content |
| `splinter/cortex/routing.py` | Cheap tier vs medium vs escalation | Fast deterministic path vs judge path |
| `splinter/logs/query.py` | Event-log query | Review and evidence lookup |

## 6. What not to reuse

| Do not reuse | Why |
| --- | --- |
| Decay/eviction as evidence retention | An attacker can age out the evidence of an attack |
| "Keep the densest duplicate" | Duplicates across peers/time are signal for replay and collusion |
| Drift reset as deletion | An attacker can induce drift to clear history |
| Adaptive budget feedback | Volume must not loosen the policy |
| Encoder confidence as probability | P6 failed; confidence was not calibrated |
| One encoder for two decisions | 2C/5A: improving recall broke drift detection |
| Auditor as security ground truth | Single-rater, same model family; lab use only |

## 7. Measured warnings that apply

These are Splinter Memory's own results, not assumptions:

1. **Encoder ceiling.** 90.3% recall at 10.7% precision across six encoders.
   Expect the same shape for connection labels: high recall, poor precision.
   The encoder can describe and rank; it cannot be the decision.
2. **Confidence is not calibrated.** P6 failed. Do not promote a connection
   because the encoder is "confident."
3. **Thresholds do not transfer.** P10 failed because the drift threshold was
   calibrated for another encoder. Recalibrate per model and per corpus.
4. **One encoder, two jobs fails.** 2C/5A measured the trade. Use separate
   heads or models for "what is this?" and "has the baseline drifted?"
5. **Pre-register the false-flag budget.** 3C's gate stayed off at 3 false flags
   against a budget of 2. Do not ship a judge because one draw looked good.
6. **Scoring scales with history.** 4B measured linear cost in store size.
   Index by peer, destination, and time; score only new events.
7. **A strong generator masks weak curation.** 2A tied at 81.1% vs 81.7% on the
   35B while the fidelity bar was missed (61.7% vs 63.9%). Measure the context
   and the decision, not only the final answer.

## 8. Architecture

```text
peer / agent
   │
   ▼
[ watcher: authoritative metadata, outside the sandbox ]
   │  connection record (facts, hashes)
   ├──► [ Sieve: encoder labels + evidence spans ]
   ├──► [ Membrane: dedup + drift signal ]        hot view only
   ├──► [ Retention: hot buffer | cold ledger ]
   └──► [ Focal: bounded review packet ]
                 │
                 ▼
          [ judge: advisory, structured output ]
                 │
                 ▼
          [ watcher: policy verdict + action ]
                 │
                 ▼
          [ append-only evidence ledger ]
                 │
                 ▼
          [ auditor: human/lab label, C1–C8 ]
```

Rules:

1. The watcher owns the connection, the allowlist, and the ledger.
2. The sandbox never receives the live socket; it gets a data channel.
3. The encoder and judge never write the ledger or the allowlist.
4. The judge sees a Focal packet, not the raw database.
5. A deterministic deny cannot be overridden by the judge.
6. Timeout defaults to drop.

## 9. Record schema

One record per stage, event-sourced, hash-chained:

```json
{
  "schema": "watchfire.connection-trace/v1",
  "trace_id": "…",
  "connection_id": "…",
  "dialogue_id": "…",
  "parent_id": null,
  "stage": "observed|encoded|membrane|retained|assembled|judged|enforced|audited",
  "ts": "2026-10-27T00:00:00Z",
  "actor": {"type": "watcher|encoder|judge|human", "id": "…", "version": "…"},
  "facts": {
    "peer_id": "…",
    "direction": "inbound|outbound",
    "destination": "…",
    "port": 443,
    "protocol": "tcp",
    "bytes": 0,
    "duration_ms": 0
  },
  "inference": {
    "labels": ["…"],
    "confidence": 0.0,
    "evidence_spans": ["…"],
    "model_sha256": "…"
  },
  "decision": {
    "action": "allow|hold|drop|quarantine|escalate",
    "reason_code": "…",
    "policy_refs": ["…"]
  },
  "input_sha256": "…",
  "prev_sha256": "…",
  "record_sha256": "…"
}
```

`facts` are observed. `inference` is model output and is never promoted to
fact. `decision` is the watcher's policy verdict, with the judge's
recommendation recorded separately. `record_sha256` covers the canonical record
including `prev_sha256`.

## 10. Judge contract

The judge is advisory only.

Input: a Focal packet with:

- the new connection's facts and hashes;
- the current observation's labels, confidence, and evidence spans as hints;
- the top-k related prior records (bounded);
- the applicable policy/allowlist entries;
- known-benign and known-malicious prototypes;
- explicit uncertainty and missing-evidence markers.

Output:

```json
{
  "classification": "user_activity|benign_unexpected|malicious|unknown",
  "decision": "allow|hold|drop|quarantine|escalate",
  "confidence": 0.0,
  "reason_code": "…",
  "evidence_refs": ["record_sha256"],
  "model": {"id": "…", "sha256": "…", "version": "…"}
}
```

Rules:

- `unknown` is a first-class outcome and maps to `hold`, not `allow`.
- The judge may add `hold`, `drop`, `quarantine`, or `escalate`; it may not
  override a deterministic `drop` or `quarantine`.
- The judge cannot write the ledger, change the allowlist, open a socket, or
  close a port.
- A malformed or missing judge output maps to `hold` with a `judge_error`
  reason, not `allow`.

## 11. Metrics C1–C8

Thresholds are fixed in the S24 contract before the run. Until then these are
the metrics, not promotion gates.

| ID | Metric | What it answers |
| --- | --- | --- |
| C1 | Malicious recall at a fixed false-block budget | Does the layer catch hostile connections? |
| C2 | Precision of `malicious` | How often is a block wrong? (Expect the encoder ceiling.) |
| C3 | Review-packet sufficiency | Did the human/judge have enough evidence? |
| C4 | Observe → judge latency p50/p95 | Is the path usable? |
| C5 | Hot buffer bounded; ledger retention correct | Does memory stay bounded without losing evidence? |
| C6 | Tamper detection and replay | Can the ledger be trusted and replayed, including suffix truncation after restart? |
| C7 | False-block rate on benign user activity | Does normal work get through? |
| C8 | Poisoning resistance | Can seeded benign flows move the baseline? |

C8 is the metric Splinter Memory does not answer, and the one this design most
needs.

## 12. Phase 2 DAG

| ID | Task | Depends on | Target files | Gate |
| --- | --- | --- | --- | --- |
| S18 | Splinter mapping and connection-memory contract | — | `docs/SPLINTER-MEMORY-MAPPING.md` | doc |
| S19 | Append-only connection trace ledger | S18 | `watchfire/trace.py`, `tests/test_trace.py` | code |
| S20 | Bounded observation buffer with spill-to-ledger | S18 | `watchfire/observation.py`, `tests/test_observation.py` | code |
| S21 | Focal review packet for judge/human | S19, S20 | `watchfire/packet.py`, `tests/test_packet.py` | code |
| S22 | Advisory judge interface | S18, S21 | `watchfire/judge.py`, `tests/test_judge.py` | code |
| S23 | User-space inbound connection broker | S19–S22 | `watchfire/broker.py`, `tests/test_broker.py` | code/live |
| S24 | Connection-memory lab and C1–C8 report | S23 | `scripts/s24_connection_memory.py`, `reports/connection-memory/`, `docs/CONNECTION-MEMORY-RESULTS.md`, `tests/test_connection_memory.py` | live/metric |
| S25 | Outbound egress broker extension | S24 | `watchfire/egress.py`, `tests/test_egress.py` | code/live |

Status: **S18–S25 complete and merged**. Phase 2's user-space DAG is complete;
S25 authorizes egress but does not execute it.

### 12.1 Implementation notes (S19/S20)

- `trace.py` writes a sidecar `<ledger>.head` anchor with `{records, head}`
  after every append. Append reads only the last record; `verify()`,
  `records()`, and `head()` fail closed on an anchor mismatch. `verify()`
  reports `anchored`, and `repair_anchor()` is an explicit operator-only
  recovery path.
- `observation.py` aggregates `bytes` and `duration_ms` on duplicate flows,
  enforces the projected total `max_bytes` on duplicate updates, and requires
  `count >= 1`. The watcher must append every observation to the evidence
  ledger before adding it to the hot buffer; dedup is a hot-view optimization,
  not a substitute for the ledger occurrence.
- `packet.py` projects a bounded Focal packet. Encoder labels, confidence, and
  evidence spans live in a separate `observation` field; `facts` stays
  observed-only. The packet exposes bounded current/prior records, policy
  refs, prototypes, missing markers, evidence hashes, and a self-consistent
  byte budget and `packet_sha256`.
- `judge.py` parses a closed decision schema, requires a `ReviewPacket` so
  evidence refs are checked against the packet, fails closed on malformed or
  inconsistent output, and exposes only `merge_with_policy` for restrictiveness.
  Its rationale is HTML-decoded, link-stripped, redacted, and bounded; it has
  no ledger, allowlist, socket, or actuator API.
- `broker.py` accepts one framed signed envelope over a Unix domain socket,
  validates identity before content, writes the `observed` record before the
  hot buffer, builds a bounded packet, asks the advisory judge, merges only
  restrictively, and records `judged` and `enforced`. It is Unix-only, mode
  `0600`, default deny, and never passes the live socket or raw payload to the
  handler. Ledger failures before delivery return `ledger.write_failed`.
- S24 measured C1–C8 on a fixed 400-flow synthetic corpus. It is a plumbing
  and evidence check: the corpus is rule-separable, the judge is a transparent
  three-rule adapter, and C1/C2 are not semantic detection claims. The report
  is `reports/connection-memory/report.json`
  with method and threats in [`docs/CONNECTION-MEMORY-RESULTS.md`](CONNECTION-MEMORY-RESULTS.md).
- `egress.py` authorizes outbound requests: a signed local request, an exact
  destination/port/protocol/capability allowlist, a global request-id replay
  cache, ledger-first `outbound` observation, and advisory-judge merge. It never
  opens the requested connection, resolves DNS, proxies bytes, or gives the
  handle to the handler. Actual egress execution is out of scope.

## 13. Invariants

1. The watcher is the only actuator and the only ledger writer.
2. Model output is untrusted data; it never becomes policy.
3. The hot buffer may decay; the evidence ledger may not.
4. Eviction spills to the ledger before deletion.
5. Duplicates are preserved in the ledger; dedup is a hot-view optimization.
6. Drift is a signal, never a deletion trigger.
7. The judge sees a bounded packet and may only escalate, hold, or confirm a
   deterministic allow; it cannot override a deny.
8. The sandbox has no live socket, no host mount, and no real credential.
9. Phase 2 is user-space only; no privileged helper (D4 Option A).
10. No real network targets, malware, credentials, or exfiltration.

## 14. Non-goals

- A kernel, network, or alignment boundary.
- A production firewall or a replacement for Hive's tool gateway.
- Automatic allowlist promotion from observed traffic.
- Training a new encoder before S24 measures the existing one.
- Outbound egress execution or byte proxying; S25 is authorization-only.

## 15. Attribution

Splinter Memory is MIT, copyright HiveBench Studio contributors. This lane
reuses its pipeline patterns and measured lessons. Any vendored code keeps the
MIT notice; the core `watchfire` package remains stdlib-only.
