# Prior Art — AI Agent Security, A2A, Guards, and Honeypots

**Scan date:** 2026-10-27
**Scope:** public GitHub repositories, Hugging Face models/datasets, papers, and
vendor research notes. This is a non-exhaustive landscape, not a systematic
review.

**Bottom line:** no exact match was found for the full combination in
`docs/WATCHFIRE-PLAN.md`. The individual pieces are mature and crowded. The
defensible novelty is the combination and the measurement, not “an AI firewall.”

## 1. Closest systems

### Oktsec

- Repo: <https://github.com/oktsec/oktsec>
- License: Apache-2.0
- What it does: local runtime security for agents; Ed25519-signed A2A messages;
  deterministic 10-stage pipeline; rate limiting, identity, suspension, policy,
  content scanning (268 rules), intent validation, quarantine, tamper-evident
  audit chain; human-reviewed async LLM analysis.
- Overlap: signed A2A message, policy, inspection, quarantine, audit, local-only.
  It also has a **quarantine queue** with human approve/reject, CLI/dashboard/MCP
  review, and auto-expiry.
- Difference: no capability-manifest/taint-chain model, no live connection held
  in a sandbox (its quarantine is message-level), and no learned effect sensor.
  The human review workflow itself is prior art, not our novelty.

### Pipelock

- Repo: <https://github.com/pipelab-org/pipelock>
- License: Apache-2.0 core; enterprise ELv2.
- What it does: AI agent firewall and egress control; scans mediated HTTP,
  WebSocket, MCP, A2A; secret exfiltration, SSRF, prompt injection, tool
  poisoning, risky tool-call chains; signed action receipts; public
  `agent-egress-bench` corpus.
- Overlap: A2A traffic inspection, egress policy, signed evidence, signed
  action receipts, evidence viewer/incident replay, benchmark corpus.
- Difference: network boundary, not a peer trust/capability protocol; no live
  sandbox hold or capability-manifest/taint model.

### Humanbound Firewall

- Repo: <https://github.com/humanbound/humanbound-firewall>
- License: Apache-2.0
- What it does: multi-tier firewall for request/ingest/recall content; local
  tiers first, LLM judge only when uncertain; DeBERTa Tier 1; fail-closed;
  withholds or rejects content.
- Overlap: exactly the “cheap tier first, judge only on uncertainty” pattern;
  content boundaries by authorship class; Tier 0 Unicode sanitization, Tier 1
  local model, Tier 2 agent-specific classifier, Tier 3 LLM judge; fail-closed.
- Difference: content firewall inside an agent, not A2A transport/capability
  trust; no live sandbox hold.

### Cordum

- Repo: <https://github.com/cordum-io/cordum>
- License: BUSL-1.1
- What it does: agent control plane; action firewall; human approval before
  risky tool calls, shell commands, workflows, production changes; auditable
  governance.
- Overlap: human approval gate, policy, audit.
- Difference: tool/action control plane, not peer-to-peer message trust.

### Clawshield

- Repo: <https://github.com/SleuthCo/clawshield-public>
- What it does: Go security proxy for AI agents; prompt injection, PII, secrets;
  iptables firewall + eBPF kernel monitor.
- Overlap: defense-in-depth, host/network containment.
- Difference: host/network security, not A2A semantics.

### Arcjet / AgentWall / Rampart

- Arcjet: runtime security for AI apps, prompt injection, tool-call
  authorization, redaction, rate limiting.
- `apobyte/AgentWall`: local-first agent firewall, prompt injection, secret
  leaks, shell/file/network gating, audit.
- `peg/rampart`: open-source agent firewall/policy engine for local AI tools.
- Overlap: runtime policy, audit, gating.
- Difference: not a signed AI-to-AI protocol or human hold workflow.

## 2. A2A-specific work

| Project/paper | Relevance |
| --- | --- |
| `oktsec` | `/v1/message` with Ed25519 signing for agent-to-agent systems |
| `pipelock` | A2A traffic scanning and signed action receipts |
| `cisco-ai-defense/a2a-scanner` | Scans A2A agents for threats/security issues |
| `capiscio/a2a-demos` | Agent Guard/MCP Guard: trust badges, identity, tool authorization |
| **A2ASecBench** (`SaFo-Lab/A2ASecBench`, ICLR 2026) | AgentCard spoofing, capability cloaking, ASRF, artifact-triggered script injection, cycle overflow, half-open task flooding |
| **A2ABreak** (arXiv 2609.10871) | Specification-level A2A security analysis; opaque execution, cascading injection, credential harvesting, coordinated manipulation |
| Palo Alto / CSA / Ars Technica 2026 notes | Agent Card poisoning, MCP↔A2A “protocol pivoting,” indirect prompt injection in the wild |

**Takeaway:** use A2ASecBench attack families in our corpus. Compare our
capability manifest/identity model to A2A Agent Cards rather than assuming our
envelope is complete.

## 3. Small guard models

| Model | Notes |
| --- | --- |
| `protectai/deberta-v3-small-prompt-injection-v2` | Apache-2.0; DeBERTa-v3-small; broad prompt-injection mix; ONNX available |
| `patronus-studio/wolf-defender-prompt-injection-small` | Apache-2.0; ModernBERT/mmBERT-small; ONNX/CPU/edge; multilingual; indirect injection |
| `Horizon-Labs/prompt-injection-guard-small` | Apache-2.0; mmBERT-small; ONNX; multilingual; agent/RAG examples |
| `protectai/deberta-v3-base-prompt-injection-v2` | Larger base model; strong downloads; slower |
| `arekusandr/last_layer` | Claims ultra-fast prompt-injection/jailbreak detection; verify independently |

**Takeaway:** benchmark these before training a new prompt-injection encoder.
Our added value is the effect/authority head and the cascade, not another binary
injection classifier.

## 4. Typed decision models

| Family | Role |
| --- | --- |
| **Clef / Clef-Flash** | 27B/9B multimodal typed decisions; good escalation judge, too slow for always-on |
| **JEV-9B / JEV-27B** | Typed decisions, calibrated probabilities, 2–16 options |
| **StartLux Decision 4B/9B/27B** | JEV-style typed decisions; 4B “Instant” is a candidate real-time controller; CC-BY-NC |
| **Laya** | ~808 MB, very low latency; weak on broad benchmarks, useful tiny baseline |
| **Kev 9B / DiffusionGemma Jev** | Additional fast typed-decision baselines |

**Takeaway:** the typed-decision interface is the right controller API. Do not
put Clef on the hot path.

## 5. Rules and benchmarks

| Artifact | Use |
| --- | --- |
| **Agent Threat Rules (ATR)** — 844 YAML rules, MIT, “Sigma for AI agents” | candidate rule schema; map or adopt instead of inventing |
| **A2ASecBench** | protocol-aware A2A attack benchmark |
| **Lakera b3 agent security benchmark** | small agent-security benchmark |
| **Pipelock agent-egress-bench** | egress/exfiltration corpus |
| Public prompt-injection datasets (neuralchemy, S-Labs, deepset, NVIDIA Nemotron indirect, etc.) | pretraining/hard negatives after dedupe and license review |
| OWASP Agentic Top 10 / MITRE ATLAS / CSA notes | taxonomy and incident context |

**Takeaway:** our corpus should be an **effect-labelled security corpus**, not a
generic injection dataset. Public data is for pretraining and negative mining;
the test set stays human-labelled and held out.

## 6. Honeypots and hold-and-observe

| Project | What it does |
| --- | --- |
| `beelzebub-labs/beelzebub` | low-code AI deception runtime / system virtualization |
| `stratosphereips/VelLMes-AI-Deception-Framework` | interactive LLM honeypots |
| `mrwadams/honeyagents` | AI-driven honeypots + agents |
| `Tcotl/AgentCapture` | honeypot with “reverse prompt injection”/counter-control claims — offensive counter-deception; not in scope |
| `jamesalmeida/agent-honeypot` | simple agent honeypot/guestbook |

**Takeaway:** hold-and-observe is not novel as a honeypot. Integrating it with a
signed A2A relay, capability manifest, human review card, and separated evidence
streams is the differentiator.

## 7. Papers and vendor research

- **LLM Firewall Using Validator Agent** (MDPI Appl. Sci. 2026, 16(1):85) —
  output-level validator; prompt injection, redaction, policy; three-layer
  input/retrieval/output defense.
- **Agentic firewalls** — data firewalls, trajectory firewalls, input firewalls;
  action-sequence validation and data abstraction.
- **Dual-LLM pattern** — quarantined model output never reaches privileged
  systems; close to the “content is data” boundary.
- **Role-Constrained Agentic Firewall (RCAF)** — embedding-based role-drift
  detection.
- **GenTel-Shield** — prompt-injection detection trained on attack taxonomies.
- **OpenAI, “Designing AI agents to resist prompt injection”** — argues AI
  firewalling alone is insufficient; runtime containment and least privilege
  matter.
- **CSA / Google / Forcepoint 2026** — indirect prompt injection is operational
  in the wild.

## 8. What is novel in our combination

1. Signed AI-to-AI envelope with capability manifests, taint, provenance,
   replay, and rate control.
2. Fast **effect-intent** sensor (requested effect/authority), not just a
   prompt-injection classifier.
3. Hold-and-observe sandbox for the uncertain residue, with no production
   delivery.
4. Human review card with bounded options, default-deny timeout, and
   reviewer-attack resistance.
5. Replayable evidence bundle separating observed, sandbox, and synthetic
   streams.
6. Measured model-size ladder for sensor/controller, including negative results.

Several of these are individually prior art: signed A2A (Oktsec), message
quarantine with human review (Oktsec), signed receipts/incident replay
(Pipelock), and tiered local/LLM guards (Humanbound). Claiming “we invented an
AI firewall” would be false. Claiming this combination — especially the
effect-intent sensor, live sandbox hold, and separated evidence streams — and
its measurement is defensible.

Connection-level memory is an extension, not a new category. Firewalls, egress
brokers, and context curation are prior art; the delta is the combination with
the signed A2A envelope, effect intent, hold/review, and separated evidence.

## 9. Decisions taken from this scan

| Decision | Consequence |
| --- | --- |
| Benchmark external small guards before training | Phase 1 becomes a bake-off, not a new encoder project |
| Treat Oktsec as the closest system | Do not claim signed A2A, quarantine queue, or human approve/reject as novel |
| Treat Pipelock as the evidence/egress reference | Do not claim signed receipts or incident replay as novel |
| Treat Humanbound as the tiering reference | Do not rebuild a generic tiered content firewall |
| Map rules to ATR before extending ours | Prefer a standard adapter over a private 18-rule vocabulary |
| Add A2ASecBench cases | The corpus must include protocol-aware attacks, not just prompt text |
| Keep Clef/JEV/StartLux/Laya off the hot path | They are judges/controller baselines; measure them there |
| Exclude BUSL/ELv2/CC-BY-NC code from product integration | License review is a gate, not a footnote |

Corrected novelty statement:

> The combination of a signed A2A envelope with capability manifests, taint and
> provenance, a fast effect-intent sensor, a live sandbox hold, a human review
> card, and replayable evidence with separated streams. Not any single
> component.

## 10. What to reuse and what not to rebuild

**Reuse / benchmark:**

- ProtectAI small, Patronus small, Horizon small as sensor baselines.
- ATR for rule schema/mapping.
- A2ASecBench/A2ABreak for attack families.
- Pipelock agent-egress-bench for egress cases.
- Cordum/Oktsec patterns for human approval and audit.
- Humanbound’s tiering pattern.

**Do not rebuild:**

- Generic prompt-injection classifier.
- Generic MCP/LLM gateway.
- Generic sandbox runtime.
- Generic honeypot.

**Differentiate:**

- The A2A trust protocol + effect intent + hold/review + evidence chain.

## 11. Next actions

1. Shortlist 5 systems for deeper review: Oktsec, Pipelock, Humanbound, Cordum,
   A2ASecBench.
2. License review before any code reuse.
3. Benchmark the small guard models on our effect corpus.
4. Decide whether to adopt ATR rules or maintain our own pack and map to ATR.
5. Add A2ASecBench cases to the held-out red-team set.

## 12. Addendum — agent-controlled firewalls and connection memory

The Phase 2 connection layer sits in a well-populated space. The literature
converges on a split that this lane adopts:

> **The model authors or advises policy; a deterministic enforcement point
> outside the agent enforces it. The model is on the loop, not in the loop.**

### 12.1 Agentic firewalls and egress control

| Work | Contribution | Relevance to this lane |
| --- | --- | --- |
| **Abdelnabi et al., “Firewalls to Secure Dynamic LLM Agentic Networks”** (TMLR 2026, arXiv:2502.01822) | Dual firewall: incoming messages projected onto a closed structured protocol; outgoing data projected to task-appropriate granularity; firewalls run in a trusted environment isolated from external input. 864 attacks: privacy 84%→10% (GPT-5), security 60%→3%, task quality maintained. | The strongest evidence that **projection onto a known-good shape** beats per-message classification. |
| **“Rethinking Agent Security as a Networking Problem”** (arXiv:2608.12172) | Sidecar + control plane; deterministic enforcement plus context-aware semantic control; capability-based access; default deny; the unit is the agent execution graph, not the 5-tuple. Notes ingress is harder than egress. | The architectural argument for a watcher outside the agent and a judge that cannot enforce. |
| **NYU natural-language firewall prototype** (arXiv:2512.10789; Help Net Security, 2026-01-06) | LLM extracts intent into a strict intermediate representation; deterministic linters, compiler, simulator, and human approval. ~85% success; the model never enforces. | The policy-authoring pattern: model output is structured, reviewed, and compiled. |
| **Northflank, “How to design networking for secure AI-agent sandboxes”** | Default-deny egress; allowlists enforced independently of the agent; the agent cannot modify its own network permissions. | Direct support for the broker owning the socket and the allowlist. |
| **Egress-control practitioner guidance** | An allowlist alone does not stop exfiltration; the proxy must be the single chokepoint and inspect the request, not only the destination. | The judge/Focal packet exists because destination allowlists are insufficient. |
| **Agent-firewall product category** (Cordum, AgentWall, Rampart, Pipelock, agenticcontrolplane) | Action-layer deterministic enforcement, human approval, audit. | Confirms that “agent firewall” is not a novel label. |

### 12.2 Internal prior art — Splinter Memory

Splinter Memory is a context-curation system, not a security system. Its layers
(Cortex, Sieve, Membrane, Retention, Focal, Auditor) are a strong reference for
the **hot path**; its retention rule is the wrong one for evidence.

| Take | Do not take |
| --- | --- |
| Staged observe → encode → filter → retain → assemble → decide → audit loop | Relevance-based decay/eviction for evidence |
| Bounded hot store with TTL/LRU and per-agent caps | “Keep the densest duplicate” for security events |
| Focal-style bounded packet for the judge/human | Drift reset as deletion |
| Structured auditor and pre-registered metrics | Encoder confidence as a probability |
| Event log with rotation, redaction, correlation IDs | Adaptive budget that loosens with volume |

Measured warnings adopted from Splinter Memory:

- P2: 90.3% recall at 10.7% precision; six encoders hit the same top-K curve.
  The encoder is a sensor, not the decision.
- P6/P10 failed: confidence and drift thresholds did not transfer.
- 2C/5A: one encoder cannot serve both relevance and drift at the shipped
  thresholds.
- 3C: a learned gate stayed off at 3 false flags against a pre-registered
  budget of 2.
- 4B: context stayed flat, but curation cost grew linearly with the store.

Full mapping and Phase 2 contract:
[`SPLINTER-MEMORY-MAPPING.md`](SPLINTER-MEMORY-MAPPING.md).

### 12.3 Decisions from this addendum

| Decision | Consequence |
| --- | --- |
| Treat firewalls, egress brokers, and connection memory as prior art | Do not claim “agent-controlled firewall” or “connection memory” as novel |
| Model is policy author/advisor, never actuator | The watcher owns sockets, allowlist, ledger, and close |
| Reuse Splinter Memory's hot-path patterns, not its retention | Hot buffer may decay; evidence ledger is append-only and hash-chained |
| Inbound first, outbound deferred | S23–S24 measure the inbound path before S25 egress |
| User-space only in Phase 2 | No privileged helper; D4 remains a separate decision for S13 |

### 12.4 Corrected novelty statement

> The combination of a signed A2A envelope with capability manifests, taint and
> provenance, a fast effect-intent sensor, a bounded connection-memory layer
> with an append-only evidence ledger, a live sandbox hold, a human review card,
> and replayable evidence with separated streams. Not any single component; not
> a generic firewall, egress broker, or context curator.
