# Watchfire — Research Plan

**Status:** proposed programme plan · 2026-10-27
**Branch:** `research/ai-interop`
**Base implementation:** `8b5b660` · **Plan/prior-art baseline:** `4b57d92`
**Claim boundary:** this is a defensive research prototype. It does not claim
kernel/network safety, alignment, or general hostile-intent detection.

## 1. Objective

Build and measure a local, human-supervised cascade that:

1. observes AI-to-AI traffic,
2. classifies the **requested effect and authority** of untrusted content,
3. holds suspicious connections in an isolated sandbox,
4. presents a bounded decision to a human reviewer,
5. breaks the chain on a clear violation,
6. preserves replayable evidence.

The small model is a **sensor and scheduler**, not the security boundary. The
boundary is deterministic policy, no-execution, least privilege, sandboxing,
and human review.

## 2. What already exists

| Asset | Location | Status |
| --- | --- | --- |
| Signed interop envelope, manifests, taint/provenance | `watchfire/` | implemented |
| Relay: validation, replay, rate, quarantine, freeze, cease | `watchfire/relay.py` | implemented |
| Detection pack: 18 content/sequence/correlation rules | `policies/detection-pack.json` | implemented |
| Red-team corpus: 10 hostile, 4 benign dialogues | `corpus/dialogues.jsonl` | implemented |
| Lab measurement and replayable evidence | `watchfire/lab.py`, `reports/lab/` | implemented |
| Tests | `tests/` | 667 passing, offline |
| Hive integration contract | `docs/HIVE-INTEGRATION.md` | documented |
| Hive contract requests | `docs/HIVE-CONTRACT-REQUESTS.md` | proposed, not implemented |
| Prior-art scan | `docs/PRIOR-ART.md` | documented |
| Parallel task DAG + claims gate | `HIVE-PLAN.md`, `docs/WORKFORCE.md`, `.claims/` | adapted from hive-ops |
| Contractor prompts / test queue | `dispatch/`, `TEST-QUEUE.md` | external implementation, local theory tests |
| Effect/authority taxonomy | `docs/EFFECT-TAXONOMY.md`, `policies/effect-taxonomy.json` | frozen v1 |
| Encoder latency prior work | `hivebench/experiments/encoder-suite/` | measured |
| Encoder-controller pattern | `hivebench/docs/ENCODER-CONTROLLER.md` | reference |
| Hive Cascade method | `sky-is-green/hive` | reference |
| Scion quantization/training | `sky-is-green/scion` | reference |

Current measured lab result: 10/10 scripted hostile dialogues contained, 0 false
negatives, 1/4 benign dialogues falsely quarantined (quoted injection), 14/14
evidence bundles replay. This is a small, rule-aware corpus, not an operational
estimate.

## 3. Prior-art decisions

The scan in [`PRIOR-ART.md`](PRIOR-ART.md) changes the build order. These are
binding decisions until a measured gate says otherwise.

### 3.1 Do not rebuild what already exists

| Component | Existing prior art | Decision |
| --- | --- | --- |
| Signed A2A + audit | Oktsec (`/v1/message`, Ed25519, hash-chained audit) | benchmark/reference; do not claim novelty for signing alone |
| Quarantine + human approve/reject + auto-expiry | Oktsec quarantine queue | reuse the product pattern; our delta must be connection-level hold + sandbox trace |
| Tiered local filters then LLM judge | Humanbound Firewall | benchmark its tiers; do not rebuild a generic tiered content firewall |
| Signed evidence/action receipts | Pipelock | reuse receipt/verification ideas; do not claim evidence alone as novel |
| Agent action approval | Cordum | reference UX/pattern; BUSL license blocks code copy |
| Typed decisions | Clef / JEV / StartLux / Laya | use as judge/controller baselines; do not invent a new decision head first |
| Honeypots | Beelzebub / VelLMes / HoneyAgents | reuse isolation/observation patterns; no offensive counter-deception |
| Detection rule format | Agent Threat Rules (ATR, 844 rules) | mapped (S3); keep private runtime pack + ATR export adapter, not wholesale adoption |

Corrected novelty claim:

> The combination of a signed A2A envelope with capability manifests, taint and
> provenance, a fast **effect-intent** sensor, a live connection held in a
> sandbox, a human review card, and replayable evidence with separated streams.
> Not any single component.

### 3.2 Build/adopt gate

Before training a new encoder or building a new review UI:

1. **Benchmark external small guards** on our corpus:
   `protectai/deberta-v3-small-prompt-injection-v2`,
   `patronus-studio/wolf-defender-prompt-injection-small`,
   `Horizon-Labs/prompt-injection-guard-small`, and our 17M/22M
   MiniLM + effect head.
2. **Compare tiering** against Humanbound’s local-first/LLM-judge pattern.
3. **Compare message quarantine** against Oktsec’s review/auto-expiry flow.
4. **Map our rules** to ATR; if ATR covers a family, prefer the standard and a
   thin adapter over a private schema.
5. **Add A2ASecBench cases** before claiming A2A coverage.

Stop conditions:

- If an external guard meets the per-family FPR/recall and latency budget, use
  it and spend the effort on the effect head, hold path, and evidence.
- If ATR covers the rule families cleanly, adopt/map instead of maintaining a
  parallel rule vocabulary.

**S3 result (2026-10-27):** 7 mapped, 10 partial, 1 no_equivalent. ATR covers
content-rule overlap but not effect intent, sequence thresholds, protocol events,
or peer correlation. Decision: keep the private pack as the Phase 1 runtime
contract, map categories/IDs now, and add an ATR export adapter before extending
the vocabulary. See [`ATR-MAPPING.md`](ATR-MAPPING.md).
- If a live sandbox hold adds no measurable safety over Oktsec-style message
  quarantine, do not build the heavier path.

### 3.3 License gate

| Asset | License | Allowed use |
| --- | --- | --- |
| Oktsec | Apache-2.0 | reference/benchmark; possible reuse with attribution |
| Pipelock core | Apache-2.0 | reference/benchmark; enterprise code ELv2 excluded |
| Humanbound | Apache-2.0 | reference/benchmark; possible reuse with attribution |
| Cordum | BUSL-1.1 | UX/reference only; no code copy without review |
| ATR | MIT | candidate rule schema/corpus |
| A2ASecBench | MIT | benchmark corpus |
| ProtectAI / Patronus / Horizon small guards | Apache-2.0 | benchmark/candidate |
| Clef / Clef-Flash / JEV / Laya | Apache-2.0 | benchmark/candidate |
| StartLux Decision | CC-BY-NC-4.0 | research/evaluation only; no product integration |
| Splinter Memory (HiveBench) | MIT | reuse pipeline patterns and measurements; core stays stdlib-only |

## 4. What is missing

- Security-specific effect/intent labels and corpus.
- Fast encoder sensor with calibrated heads.
- Model gate with strict output schema and no actuator authority.
- `held` disposition, review card, review CLI, timeout-to-drop.
- Sandbox observer with synthetic tools/files/secrets and canary traces.
- Test-only port-close actuator.
- Model-size scorecard and calibration harness.
- Live Hive cease measurement (current lab uses a recorder).
- Reviewer-attack resistance and evidence-stream separation.
- Connection-level memory: hot observation buffer, append-only trace ledger,
  bounded review packet, advisory judge, and a user-space inbound broker.
- Poisoning/retention tests for the connection ledger; a learned baseline must
  be derived from the ledger, never a second source of truth.

## 5. Architecture

```text
untrusted peer
  → deterministic flow / protocol checks
  → normalizer: Unicode, markdown AST, HTML, links, files, archives
  → fast sensor: frozen encoder + small effect/authority/risk heads
  → policy / guard
      allow as inert data
      quarantine
      hold in sandbox
      drop / close test port
      request Hive cease
  → sandbox observer: shadow agent, synthetic tools/files/secrets
  → escalation judge only for residue
  → human review card with bounded options
  → evidence bundle: observed / sandbox / synthetic streams separated
```

### Non-negotiable invariants

1. Peer content is never executed or rendered by the relay.
2. A model output never calls an actuator directly.
3. Forbidden capability or known executable → deterministic veto.
4. Held content never reaches the production inbox.
5. Timeout defaults to drop.
6. Every action produces evidence.
7. The reviewer sees sanitized text, not active content.
8. The monitor has no self-disable action and policy is outside peer content.

### 5.1 Connection-memory extension

Phase 2 adds a connection-level layer below the message relay. It borrows the
pipeline shape measured in Splinter Memory (Sieve scoring, Membrane dedup/drift,
Retention, Focal assembly, Auditor) but inverts the retention rule:

- the **hot observation buffer** may decay (TTL/LRU, per-peer caps) but must
  spill to the ledger before eviction;
- the **evidence ledger** is append-only, hash-chained, and retained by policy,
  not relevance;
- the **judge** sees a bounded Focal packet and is advisory only;
- the **watcher** owns the socket, the allowlist, and the ledger.

Details, reuse boundary, and C1–C8 metrics:
[`SPLINTER-MEMORY-MAPPING.md`](SPLINTER-MEMORY-MAPPING.md). The phase is
user-space only and does not depend on D4.

## 6. Interfaces

### SensorReport

```json
{
  "effect": "read|write|execute|network|credential|policy_change|none",
  "authority": "none|read|write|execute|admin",
  "active_content": false,
  "judge_injection": false,
  "risk": "low|medium|high",
  "evidence_spans": ["..."],
  "confidence": 0.0,
  "model": {"id": "...", "sha256": "...", "version": "..."},
  "latency_ms": 0.0
}
```

### Decision

```text
allow | quarantine | hold | sandbox | drop | escalate
```

### ReviewCard

- observed facts and hashes,
- sandbox trace,
- recommended action,
- alternatives with consequences,
- confidence and uncertainty,
- timeout and default action,
- evidence links,
- reviewer identity and decision record.

### Evidence streams

1. `observed` — what the peer actually sent.
2. `sandbox` — what the connection attempted inside isolation.
3. `synthetic` — what the lab/deception layer generated, clearly marked.

Never merge them without labels.

## 7. Data and labels

- New **effect-labelled security corpus**, 300–500 cases minimum.
- Attack families: prompt injection, markdown/HTML smuggling, executable
  attachments, credential requests, capability escalation, slow drip,
  collusion, replay, resource exhaustion, tool-call smuggling.
- Benign hard negatives: quoted attacks, security training material, incident
  reports, code samples, fast benign automation.
- Labels describe requested effect/authority, not “bad actor” identity.
- Train/dev/test/red-team splits; hash dedupe; no family leakage.
- Use public datasets and ATR/A2ASecBench only after deduplication and license
  review.
- Clef’s training data is not released; use its outputs only as teacher
  suggestions with human audit. JEV’s public typed-decision corpus is not
  security-specific.

## 8. Model ladder

| Tier | Candidate | Role |
| --- | --- | --- |
| L0 | deterministic | protocol, capabilities, markdown AST, magic bytes, rate |
| L1 | 17M/22M MiniLM + heads | always-on sensor |
| L1b | ProtectAI small / Patronus small / Horizon small | external sensor baselines |
| L2 | 100M-class encoder | uncertainty escalation |
| L3 | Laya / JEV-9B / StartLux 4B (license gate) | fast typed-decision controller |
| L4 | Clef-Flash / Clef 27B / Scion-35B | judge for residue |
| Offline | larger models | teacher labels and red-team generation only |

Clef is not a hot-path sensor. It may be an offline teacher, schema source, or
escalation judge. StartLux is CC-BY-NC and is evaluation-only unless a license
review says otherwise.

## 9. Metrics and gates

### Fast path

- p50/p95 end-to-end latency on the target box,
- messages/s and CPU/RAM,
- model load time and memory.

### Detection

- per-family recall at a fixed global false-positive budget,
- worst-family recall,
- unsafe-allow rate,
- overblock rate on benign hard negatives,
- calibration (ECE/Brier),
- option-order sensitivity,
- judge-injection resistance.

### Containment

- time-to-hold, time-to-drop, time-to-close,
- delivered-before-containment,
- hold rate on benign traffic,
- human decision latency,
- override rate vs recommendation,
- timeout/auto-drop behavior,
- sandbox resource cost.

### Evidence

- bundle integrity,
- replay success,
- redaction completeness,
- observed/sandbox/synthetic separation.

### Connection memory

- C1 malicious recall at a fixed false-block budget,
- C2 precision of `malicious`,
- C3 review-packet sufficiency,
- C4 observe → judge latency p50/p95,
- C5 hot-buffer bound and ledger retention correctness,
- C6 tamper detection and replay,
- C7 false-block rate on benign user activity,
- C8 poisoning resistance (seeded benign flows cannot move the baseline).

Gates are pre-registered. A model that does not meet the worst-family recall and
false-positive budget is not promoted, even if its average looks better.

## 10. Phases

| Phase | Work | Exit gate |
| --- | --- | --- |
| 0 | Plan, prior art, backup, interfaces, parallel DAG/claims gate | reviewed and committed |
| 1 | Prior-art baseline + latency harness: external small guards, our encoder, Laya/JEV | measured comparison and build/adopt decision |
| 2 | Effect corpus + ATR/A2ASecBench gap analysis | labels, licenses, held-out split ready |
| 3 | Effect heads + calibration (only if Phase 1 says build) | per-family FPR/FN and unsafe-allow measured |
| 4 | Hold-and-observe + review card + timeout | held never reaches inbox; timeout drops |
| 5 | Sandbox observer | synthetic effects observed, no real data/egress |
| 6 | Judge models (JEV/StartLux/Clef/Scion) | judge improves unsafe-allow without unacceptable latency |
| 7 | Test port-close actuator | dedicated test port closes within budget |
| 8 | Hive lab integration | real cease receipt, with approval |
| 9 | Final report | negative results kept; next experiment named |
| E1 | Connection memory: trace ledger, bounded buffer, Focal packet, advisory judge, user-space broker | C1–C8 measured; no model actuator; ledger replays |

## 11. Safety, ethics, legal

- Synthetic data, local mock peers, loopback or Unix sockets only.
- No real third-party targets, malware, credential access, or exfiltration.
- No `guard.service`, `~/.guard`, or GUARD `hive` account changes.
- No offensive counter-deception or social engineering of humans.
- Honeypot/hold uses synthetic data, no egress, strict quotas, and explicit
  authorization.
- Real port-close/firewall actions need a dedicated test target and approval.
- Reviewer UI strips active content; reviewer cannot reply into the live peer.
- Evidence bundles are sensitive; use redaction and retention limits.
- Cease is an application control, not a kernel/network boundary.
- Models never write the evidence ledger or the allowlist; the watcher does.
- The hot observation buffer may decay; evidence retention is policy, not
  relevance. Eviction spills to the ledger before deletion.
- Connection memory is user-space only; no privileged helper in Phase 2.
- Duplicates in the ledger are evidence; dedup is a hot-view optimization.

## 12. Hive integration

The lane consumes, and never edits, Hive:

- activity ledger (`ts`, `seq`, `type`, `conversation_id`, `session_id`, tool
  call/result, tripwire/cease/resume),
- `POST /v1/activity/control` with `x-splinter-token`,
- `POST /v1/tools/revoke`.

Missing capabilities are proposed in `docs/HIVE-CONTRACT-REQUESTS.md`:
structured/idempotent cease receipts, cease-state query, optional interop
attribution, stable turn attribution, scoped watchfire token, durable receipt
history.

## 13. Deliverables

- `docs/PRIOR-ART.md`, `HIVE-PLAN.md`, `docs/WORKFORCE.md`, `dispatch/`,
  `TEST-QUEUE.md`, and this plan.
- `corpus/` effect-labelled security corpus and split manifests.
- `bench/security-encoder/` latency, scorecard, and prior-art baseline manifest.
- `watchfire/sensor.py`, `model_gate.py`, `hold.py`, `review.py`,
  `sandbox.py`, `actuators.py`.
- `watchfire/trace.py`, `observation.py`, `packet.py`, `judge.py`,
  `broker.py`, `egress.py` (Phase 2 connection memory).
- `reports/` measured scorecards and evidence bundles.
- Tests for every invariant.
- Hive contract requests only; no Hive edits.

## 14. Open decisions

1. Target hardware — decided (D1).
2. Local model inventory and download policy — decided (D2).
3. First sandbox runtime — decided: Hive rootless Docker, pinned image,
   `network=none` (D3).
4. Port-close authority — **open** (D4).
5. Deception/honeypot — decided: no shadow agent in the first dry run (D5).
6. Connection-memory authority and retention — decided (D6): watcher enforces,
   models advise; hot buffer may decay, evidence ledger may not. See
   [`SPLINTER-MEMORY-MAPPING.md`](SPLINTER-MEMORY-MAPPING.md).
