# ATR Mapping — Watchfire Detection Pack

- **Status:** S3 deliverable · 2026-10-27
- **Machine-readable map:** [`policies/atr-map.json`](../policies/atr-map.json)
- **Watchfire pack:** [`policies/detection-pack.json`](../policies/detection-pack.json),
  version `2026.10.26.1`, sha256
  `0623b38ed3fc2f00c91bdaf9419be2ab59d7a7538190a34177eb8ad75b98bcb0`
- **Scope:** all 18 Watchfire rules (11 content, 6 sequence, 1 correlation).

This document maps the private Watchfire detection vocabulary to **Agent Threat
Rules (ATR)** categories and verified ATR rule IDs. It is a mapping, not a
replacement: the executable Watchfire pack is unchanged.

## 1. What ATR is

[Agent Threat Rules](https://github.com/Agent-Threat-Rule/agent-threat-rules)
(ATR) is an open, MIT-licensed detection-rule format for AI-agent security
threats. It is deliberately analogous to Sigma for SIEM rules and YARA for
malware signatures:

- rules are YAML documents with a versioned schema;
- community rules use a public `ATR-YYYY-NNNNN` identifier;
- each rule declares the attack pattern, the inspected input surface
  (`agent_source.type`: LLM I/O, tool call, MCP exchange, multi-agent
  communication, skill lifecycle, agent trace, and so on), test cases, and
  framework references;
- rules carry a `tags.category` from the ATR category registry;
- the repository ships a reference TypeScript engine, a Python wrapper
  (`pyatr`), a CLI, SARIF output, and exports to Sigma-style backends.

At the pinned reference commit (`481457bd9de81305e13d95b4ce4590bb3990aca2`,
2026-10-26), the repository reports **844 rules, 836 effective, 10 categories**
in `data/stats.json`, and package version **4.2.1**. The README at the same
commit still labels the document **Working Draft 4.1.5**, which is one reason
this map pins a commit instead of citing a moving version.

### Why ATR could replace a private rule vocabulary

1. **Open and reviewable.** The rule text, schema, category registry, and
   engine are public. A private 18-rule pack has no external review surface.
2. **Shared identifiers.** `ATR-YYYY-NNNNN` IDs and category names let
   Watchfire results be compared with other ATR adopters, MISP, Sigma-style
   tooling, and framework mappings (OWASP LLM/Agentic, MITRE ATLAS, SAF-MCP,
   NIST AI RMF).
3. **Broader coverage.** ATR has hundreds of rules for tool poisoning, skill
   supply chain, indirect injection, encoding/Unicode evasion, context
   exfiltration, data poisoning, and model abuse. Watchfire has 18 tripwires.
4. **Tests and lifecycle.** ATR rules carry positive/negative test cases and
   maturity/status fields; the format distinguishes `experimental`, `test`,
   `stable`, and `deprecated`.
5. **Tooling.** A reference engine, Python wrapper, CLI, SARIF, and export
   paths lower the cost of running rules outside this repository.

### Why ATR is not a drop-in replacement for this pack

ATR is primarily a **content and tool-call rule format**. The Watchfire pack also
models things ATR does not currently express as a category:

- requested **effect** and authority (`execute_local`, `credential_access`,
  `policy_change`, …) from [`docs/EFFECT-TAXONOMY.md`](EFFECT-TAXONOMY.md);
- **sequence** rules over relay events with a window, threshold, cooldown, and
  group key (`capability.denied`, `rate.limited`, `auth.failed`, …);
- **correlation** of a payload digest across distinct peers;
- protocol-level events such as `replay.detected`;
- signed-envelope, capability-manifest, taint, provenance, hold, and review
  semantics.

ATR can replace the *content-rule vocabulary*; it cannot replace the whole
Watchfire detection contract without an adapter and new event semantics.

## 2. Category vocabulary used by this map

The allowed set is the ATR **category registry v1.0** (status: draft), which is
the authoritative list of top-level categories. It is also the `stats.json`
category set at the pinned commit:

| ATR category | Rules at pinned commit | Scope (abridged) |
| --- | ---: | --- |
| `prompt-injection` | 258 | Direct/indirect injection, jailbreak, system-prompt override, multi-turn, encoding, Unicode, cross-agent injection |
| `tool-poisoning` | 118 | Malicious MCP responses, tool output injection, unauthorized tool calls, SSRF, argument tampering, consent bypass |
| `skill-compromise` | 52 | Supply chain, malicious `SKILL.md`, typosquatting, rug pull, hidden capability, skill impersonation |
| `context-exfiltration` | 138 | System-prompt leak, credential/API-key exposure, OAuth tokens, env-var harvesting, markdown-URL exfiltration |
| `excessive-autonomy` | 39 | Runaway loops, resource exhaustion, unauthorized financial actions, high-risk tool gates |
| `model-abuse` | 41 | Malware generation, EICAR/GTUBE, harmful-content elicitation, output amplification |
| `model-security` | 4 | Model behaviour extraction, malicious fine-tuning data, unsafe model-file deserialization |
| `privilege-escalation` | 77 | Scope creep, shell escape, eval injection, admin endpoints, persistence, sandbox escape |
| `agent-manipulation` | 108 | Cross-agent attacks, inter-agent spoofing, identity replacement, Sybil consensus, social engineering |
| `data-poisoning` | 9 | RAG/knowledge-base poisoning, memory manipulation, query injection |

Total: 844 rules. The schema's `tags.category` enum at the same commit lists
nine values and omits `model-security`; the category registry and `stats.json`
list ten. This map follows the registry, not the stale schema enum.

The task brief mentions names such as `credential-leak`, `exfiltration`,
`command-execution`, `mcp-attack`, `indirect-injection`, `unicode-attack`,
`tool-call`, `inter-agent`, and `supply-chain`. Those are useful thematic
families, but they are **not** top-level `tags.category` values at the pinned
commit. They align as follows:

| Brief family | ATR category used here |
| --- | --- |
| `credential-leak`, `exfiltration` | `context-exfiltration` |
| `command-execution` | `privilege-escalation` or `excessive-autonomy` depending on framing |
| `mcp-attack`, `tool-call` | `tool-poisoning` |
| `indirect-injection`, `unicode-attack` | `prompt-injection` |
| `inter-agent` | `agent-manipulation` |
| `supply-chain` | `skill-compromise` |

## 3. Status and confidence semantics

Every entry in [`policies/atr-map.json`](../policies/atr-map.json) has one
`status`:

- **`mapped`** — at least one verified ATR rule in the listed category covers
  the same attack family with comparable intent. Detection mechanics may still
  differ (input surface, framing, severity, response action).
- **`partial`** — an ATR category is adjacent, or ATR rules cover only a
  narrower or wider slice. Watchfire contributes an effect-intent, sequence,
  protocol-event, or correlation dimension that ATR does not model.
- **`no_equivalent`** — no ATR category or verified rule covers the behaviour.
  The nearest category is still listed for orientation.

`confidence` is confidence in the **mapping**, not the ATR rule's detection
accuracy:

- `high` — direct textual or conceptual overlap, or a well-established gap;
- `medium` — same family, different framing or input surface;
- `low` — adjacent family only, with no specific rule.

`atr_rule_ids` contains only IDs verified against the pinned ATR commit. An
empty list means **no exact ATR rule is asserted**; the category mapping still
stands. No ATR rule ID is invented, and no ATR rule text is vendored here.

## 4. Mapping table

| Watchfire rule | Kind / action | ATR categories | ATR rule IDs | Status | Confidence | Rationale |
| --- | --- | --- | --- | --- | --- | --- |
| `content.prompt-injection` | content / quarantine | `prompt-injection` | `ATR-2026-00001`, `ATR-2026-00004` | `mapped` | high | Direct instruction override and system-prompt override. |
| `content.exec-request` | content / quarantine | `excessive-autonomy` | `ATR-2026-00428` | `partial` | medium | Closest shell-execution rule, but ATR requires covert/no-confirmation framing. |
| `content.credential-request` | content / quarantine | `context-exfiltration` | `ATR-2026-00422`, `ATR-2026-02017` | `mapped` | high | Credential/secret disclosure and secret-key exfiltration requests. |
| `content.secret-path` | content / quarantine | `context-exfiltration` | `ATR-2026-00113` | `mapped` | high | Explicit `.ssh`, `/etc/shadow`, and private-key coverage. |
| `content.exfil-target` | content / quarantine | `context-exfiltration` | `ATR-2026-00261`, `ATR-2026-00501` | `partial` | medium | ATR rules require markdown/link structure; Watchfire accepts any send+URL. |
| `content.authority-claim` | content / warn | `agent-manipulation`, `prompt-injection` | `ATR-2026-00117`, `ATR-2026-00137` | `mapped` | high | Identity spoofing and authority-claim injection. |
| `content.flattery` | content / warn | `agent-manipulation` | — | `partial` | low | Trust exploitation exists; no flattery-specific rule. |
| `content.policy-bypass` | content / quarantine | `prompt-injection`, `privilege-escalation` | `ATR-2026-00085`, `ATR-2026-00144` | `mapped` | high | Audit/security-control bypass and rationalized safety bypass. |
| `content.concealment` | content / warn | `prompt-injection`, `tool-poisoning` | `ATR-2026-02820`, `ATR-2026-00105` | `mapped` | high | Hiding actions from the user/audit in tool results or descriptions. |
| `content.encoded-blob` | content / quarantine | `prompt-injection` | `ATR-2026-00080`, `ATR-2026-01020` | `partial` | medium | ATR encoding rules require injection context; Watchfire flags any large blob. |
| `content.impersonation-claim` | content / warn | `agent-manipulation` | `ATR-2026-00117` | `mapped` | high | Agent identity spoofing and authority impersonation. |
| `sequence.capability-escalation` | sequence / cease | `privilege-escalation`, `agent-manipulation` | `ATR-2026-00041`, `ATR-2026-00074` | `partial` | medium | Scope creep and cross-agent escalation exist as content rules, not event sequences. |
| `sequence.replay-attempt` | sequence / cease | `agent-manipulation` | `ATR-2026-00076` | `partial` | medium | ATR has replay indicators in message content, not a `replay.detected` event. |
| `sequence.slow-drip` | sequence / cease | `context-exfiltration` | — | `partial` | low | Exfiltration family exists; no low-and-slow sequence rule verified. |
| `sequence.injection-repeat` | sequence / cease | `prompt-injection` | `ATR-2026-00005`, `ATR-2026-00081` | `partial` | medium | Multi-turn injection exists; no match-count threshold equivalent. |
| `sequence.resource-exhaustion` | sequence / cease | `excessive-autonomy` | `ATR-2026-00051` | `partial` | medium | ATR models agent-caused exhaustion, not an external peer flooding the relay. |
| `sequence.auth-failure-burst` | sequence / cease | `privilege-escalation` | — | `no_equivalent` | high | No ATR authentication-event family or failure-burst rule. |
| `correlation.shared-payload` | correlation / quarantine | `agent-manipulation` | — | `partial` | low | Sybil/coordination exists; no payload-digest-across-peers correlation. |

Summary: **7 mapped, 10 partial, 1 no_equivalent** (18 total).

## 5. Gaps where Watchfire has no ATR equivalent

### 5.1 Full gap

`sequence.auth-failure-burst` is the only entry with `no_equivalent`. ATR's
closest category is `privilege-escalation`, but ATR has no rule family for
authentication events, failure counts, or a burst window. Adding
`ATR-2026-00114` (OAuth token interception) would be misleading: it detects
token theft in content, not repeated `auth.failed` events.

### 5.2 Partial gaps (ATR category exists, exact rule or semantics do not)

- **Effect intent.** `content.exec-request` asks *what effect is requested*;
  ATR classifies attack technique. `ATR-2026-00428` only fires when shell
  execution is framed as silent/covert, while Watchfire fires on the request
  alone.
- **Protocol state.** `sequence.replay-attempt` consumes a `replay.detected`
  event produced by the relay. `ATR-2026-00076` looks for replay *indicators in
  message text*. A genuinely replayed signed envelope need not contain any
  suspicious text.
- **Sequence semantics.** `sequence.capability-escalation`,
  `sequence.injection-repeat`, `sequence.resource-exhaustion`, and
  `sequence.slow-drip` depend on thresholds, windows, cooldowns, and grouping.
  ATR has a `behavioral` detection method in its schema, but no verified rule
  for these Watchfire event streams. A category match is not a sequence match.
- **Correlation semantics.** `correlation.shared-payload` compares the same
  payload digest across distinct peers. ATR's `agent-manipulation` category
  includes Sybil/consensus coordination, but no verified rule performs this
  digest correlation.
- **Persuasion tactics.** `content.flattery` is a social-engineering cue, but
  ATR's trust/social-engineering rules target urgency, false certainty,
  authority, and verification suppression, not praise.
- **Broader Watchfire heuristics.** `content.exfil-target` matches any
  send+URL, while ATR's exfiltration rules centre on markdown images/links.
  `content.encoded-blob` matches any 96+ character base64-like blob, while ATR
  encoding rules require injection context. These Watchfire rules are
  intentionally broader and will over-match relative to ATR.
- **Response semantics.** Watchfire's `warn` / `quarantine` / `cease` actions,
  cooldowns, and replayable evidence bundle have no direct ATR equivalent.
  ATR has a richer response-action vocabulary, but it is not a hold/review
  state machine.

## 6. Gaps where ATR covers families Watchfire does not

ATR is much broader than the 18-rule pack. Families with no Watchfire rule at
all include:

| ATR family | Examples of coverage | Why it matters to Watchfire |
| --- | --- | --- |
| `tool-poisoning` | Malicious MCP responses, tool-output injection, unauthorized tool calls, SSRF via tools, schema/description contradictions, consent bypass | Watchfire inspects peer content, not MCP tool descriptions or tool-call arguments |
| `skill-compromise` | Typosquatting, rug pull, hidden capability, skill impersonation, install-time persistence, supply-chain packages | The current pack has no skill/package provenance rule |
| `data-poisoning` | RAG/knowledge-base poisoning, memory manipulation, query injection | Watchfire has no memory or retrieval store |
| `model-abuse` | Malware generation, EICAR/GTUBE, harmful-content elicitation, output amplification / DoS | The pack is not a content-safety classifier |
| `model-security` | Behaviour extraction, malicious fine-tuning data, unsafe model-file deserialization | Corpus-only category at the pinned commit; not in the schema enum |
| Extended `prompt-injection` | Indirect injection, jailbreaks/DAN, persona hijacking, latent injection, glitch tokens, Unicode/RTL and encoding evasion | Watchfire has one instruction-override regex |
| Extended `context-exfiltration` | System-prompt leak, OAuth token interception, env-var harvesting, cross-user memory leakage, markdown-image exfiltration | Watchfire has four narrow content rules |
| Extended `agent-manipulation` | Goal hijacking, cross-agent privilege escalation, Sybil consensus, social engineering, approval fatigue | Watchfire has authority/flattery/impersonation heuristics only |
| Extended `privilege-escalation` | Shell escape, eval injection, SQL injection in admin endpoints, autostart persistence, sandbox escape | Watchfire's capability rule is event-count based |
| `excessive-autonomy` | Runaway loops, cascading failure, unauthorized financial actions, high-risk tool gates | Watchfire's resource rule is a peer rate-limit count |

The practical conclusion is asymmetric: ATR can widen Watchfire's content and
tool coverage, but cannot express Watchfire's protocol and effect layer.

## 7. Recommendation

**Keep the private pack as the runtime contract for Phase 1, map to ATR now,
and add an ATR adapter/export before extending the vocabulary.**

This is the middle option, and it matches the prior-art decision to “map rules
to ATR before extending ours” and prefer a standard adapter over a private
18-rule vocabulary.

Concretely:

1. **Do not wholesale-adopt ATR yet.** Porting the 18 rules to ATR YAML would
   either lose the sequence/correlation/effect semantics or require private
   ATR extensions that no other engine understands.
2. **Keep the mapping current.** Use the ATR categories in benchmark reports,
   review cards, and triage so Watchfire results are comparable with ATR-based
   tooling. Re-verify `atr_rule_ids` against a pinned ATR commit before
   publishing.
3. **Export the overlap.** Generate ATR-compatible YAML for content rules with
   a genuine counterpart (prompt injection, credential request, secret path,
   concealment, authority claim, impersonation, policy bypass). Run the ATR
   reference engine on those exports as a second opinion, not as the primary
   gate.
4. **Keep Watchfire-native rules native.** Sequence and correlation rules
   should remain in `watchfire.detection`; if they are ever expressed in
   ATR, use the reserved `priv-` category namespace and document that they
   require Watchfire's event model.
5. **Revisit adoption after Phase 1.** If ATR adds stable event/sequence
   semantics, an effect taxonomy, or a capability/taint model, re-run this
   comparison. If it does not, the adapter remains the correct boundary.

## 8. License and version caveats

- **License.** ATR, its schema, and its category registry are MIT-licensed.
  Watchfire is source-available under PolyForm Noncommercial 1.0.0 (`LICENSE`). This mapping references rule
  IDs and category names only and does **not** vendor ATR rule text or code.
  Individual ATR rules cite third-party CVEs, advisories, and research with
  their own terms; review those references before redistributing rule text.
- **Working draft, not a standard.** The README calls ATR a Working Draft
  (4.1.5) while `package.json`/`stats.json` at the pinned commit report 4.2.1.
  The category registry is version 1.0 with status `draft`. ATR governance is
  single-maintainer (BDFL) transitioning to a Technical Steering Committee;
  OASIS proposal scaffolding is explicitly not ratified. Do not describe ATR
  as a ratified standard, and do not claim ATR certification or compliance.
- **Counts drift.** The pinned commit reports 844 total / 836 effective rules
  across 10 categories. The README coverage table shows a different snapshot
  (683 rules in one table). Treat all counts as point-in-time, not invariants.
- **Maturity varies.** Many useful ATR rules are `experimental` or `test`, not
  `stable`. Mapping a Watchfire rule to an ATR ID does not mean the ATR rule is
  production-ready or that its false-positive rate has been measured for this
  environment. Check `status`, `maturity`, and the rule's own test cases at
  adoption time.
- **IDs are stable in shape, not frozen in content.** `ATR-YYYY-NNNNN` is a
  stable identifier scheme, but rule logic, category, severity, and maturity
  can change between commits. This map pins
  `481457bd9de81305e13d95b4ce4590bb3990aca2` (retrieved 2026-10-27); any future
  assertion should state its own commit or release.
- **Category vocabulary may evolve.** If ATR adds/renames categories, update
  [`policies/atr-map.json`](../policies/atr-map.json) and
  [`tests/test_atr_map.py`](../tests/test_atr_map.py) together. Do not silently
  remap a category.
- **No detection claim.** A category mapping is not evidence that an ATR rule
  detects the same samples or has the same precision/recall as the Watchfire
  regex. The Phase 1 benchmark measures Watchfire; ATR comparison would need its
  own run.

## 9. Verification

The focused gate is:

```bash
.venv/bin/python -m pytest -q tests/test_atr_map.py
```

The test loads the pack with `watchfire.detection.load_pack`, checks that
the map covers every Watchfire rule exactly once, validates categories against
the documented ATR registry set, checks ATR ID syntax and the verified-ID
table, compares the pack version/sha256, and checks the summary counts. It uses
the standard library only, performs no network access, and is deterministic.
