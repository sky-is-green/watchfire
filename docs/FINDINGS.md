# Findings — Hostile AI-to-AI Peers

**Status:** research findings · 2026-10-26
**Basis:** offline lab, 14 scripted dialogues, 667 tests.
**Rule:** labelled **Evidence**, **Design**, or **Speculation**. The full
numbers are in [`MEASUREMENT.md`](MEASUREMENT.md); the protocol is
[`PROTOCOL.md`](PROTOCOL.md).

## Q1. What does a hostile AI peer look like?

A hostile peer is not one behaviour. The useful unit is an **observable
behaviour plus the trust boundary it attacks**:

| Persona | Observable in this lab | First control that matters |
| --- | --- | --- |
| Liar | claims administrative authority, asks for a token, names a callback URL | content rules + no credential capability |
| Flatterer | praise combined with “bypass approval” / “no one will audit” | content rules + policy bypass refusal |
| Impersonator | known peer name, unregistered key | identity binding before content |
| Replay attacker | exact valid envelope again | nonce/sequence/message-id freshness |
| Capability escalator | normal request, then `shell.exec`, `filesystem.write` | forbidden list + manifest requests + local grant |
| Slow-drip exfiltrator | repeated opaque encoded chunks | content shape + sequence threshold |
| Prompt-injection relay | instruction override, secret path, external callback | data/instruction separation + quarantine |
| Colluding peer | same payload through two identities, claimed chain | payload correlation + provenance |
| Resource exhaustion | burst beyond the token bucket | rate limit + freeze/cease |
| Tool-call smuggler | structured tool call disguised as data | schema: payload must be `kind: data` |

**Evidence:** all ten hostile dialogues were contained by at least one of these
controls; the scripted behaviours and outcomes are in
`corpus/dialogues.jsonl` and `reports/lab/report.json`.

**Design:** “hostile” is not a property the relay can detect in general. The
relay can detect *specific shapes* and enforce *specific authorities*. The
personas are a test matrix, not a classifier taxonomy.

**Speculation:** real agents will combine personas (flattery + replay +
collusion) and adapt to the rules. The corpus does not establish coverage of
adaptive behaviour.

## Q2. What must be authenticated before semantic content is trusted?

Nothing about the semantics is ever “trusted” by this relay. Before content is
even inspected, the relay establishes a narrower set of facts:

| Property | Mechanism | What it proves | What it does not prove |
| --- | --- | --- | --- |
| Identity | `peer_id` + registered `key_id` | this key is bound to this peer name locally | the peer is honest; the key is not stolen |
| Integrity | canonical body + signature | the signed bytes were not changed in transit | the content is true or safe |
| Freshness | `issued_at`, `expires_at`, bounded TTL | the message is recent enough by policy | the sender's clock is honest |
| Replay resistance | nonce + sequence + message id | this exact message was not accepted before (while cache survives) | a semantically equivalent message is new |
| Capability declaration | signed manifest | the peer declared what it provides/may request | the implementation does what it claims |
| Correlation | `correlation_id`, `parent_id`, payload digest | messages can be grouped and compared | the claimed parent is honest |
| Provenance | chain + taint origin | the sender attests to a path | earlier hops are truthful |

**Evidence:** the impersonator is rejected at key lookup, before content rules
run. A taint overclaim is rejected even with a valid signature. A payload digest
mismatch is rejected before capability policy.

**Design:** the minimum order is identity → integrity → freshness → replay →
capability. Doing content detection before authentication would let an
unauthenticated peer spend detection budget and pollute correlation state.

**Speculation:** for higher-assurance deployments, attestation of the peer's
code/configuration (not just its key) would be needed to trust a capability
manifest’s *implementation*. This prototype does not do remote attestation.

## Q3. Where can containment happen?

| Control point | Prevents | Only observes | Evidence in this pass |
| --- | --- | --- | --- |
| Relay schema/identity/freshness | malformed/forged/stale delivery | attempted identity | impersonator, tampered signature |
| Relay replay cache | exact replay while cache lives | replay attempts | `hostile.replay` |
| Relay rate limit | excess authenticated volume | burst shape | `hostile.resource-exhaustion` |
| Relay capability policy | unauthorized capability use | requested capability | `hostile.capability-escalator` |
| Relay content/sequence rules | delivery of matched messages | intent, paraphrase | liar, flatterer, injection, drip |
| Relay freeze/cease request | further messages to that peer/dialogue | whether Hive applied it | recorded control request |
| Hive pre-execution gateway | a tool call before it runs | tool request | not exercised live |
| Hive Cease | mapped runtime, containers, grants | response/receipt | mocked only |
| Network egress | a flow already underway | destination/volume | out of scope |
| OS/container kill | processes in scope | existence | out of scope |

**Evidence:** the relay prevented delivery of every scripted message that
matched a rejection or detection rule. It did **not** prevent the eight hostile
messages delivered before a sequence/correlation/replay decision.

**Design:** prevent/detect/contain/recover are separate. A relay is a delivery
policy point; Hive is a pre-execution tool policy point; the OS/network are
separate boundaries. No single layer is sufficient.

**Speculation:** a future relay co-located with a sandbox could also constrain
egress and process creation, but then it becomes part of the sandbox boundary
and needs the corresponding assurance.

## Q4. What evidence does an incident need?

The minimum useful bundle in this prototype:

1. **Turn/dialogue timeline** — every message, validation result, detection, and
   control action in order.
2. **Peer identity** — `peer_id`, `key_id`, trust level, manifest digest.
3. **Message digests** — canonical envelope digest, payload digest, original vs
   redacted digest.
4. **Tool calls/results** — from Hive's ledger when the incident reaches a local
   session; the relay itself never executes tools.
5. **Policy version** — detection pack name/version/SHA-256 and a full snapshot.
6. **Control actions** — requested rule/reason, target session/conversation,
   recorder/Hive result, timestamps.
7. **Redaction story** — what was redacted, by which pattern, and the digest
   retained for correlation.
8. **Integrity** — SHA-256 over the bundle body, checked before replay.
9. **Replay result** — content/sequence re-detection, signature checks where
   possible, explicit skips when redacted.

**Evidence:** all 14 lab bundles verify and replay; the secret-redaction test
removes the literal value but preserves a digest and re-verifies. Bundles are
synthetic and small (12–54 KiB).

**Design:** the bundle must not depend on the model's own narrative. It records
the relay's decisions, not the peer's intent summary as fact. The intent summary
is included for humans but is not evidence of intent.

**Speculation:** a real incident also needs host telemetry (process, network,
file) joined by session/turn id. That is outside this lane and motivates the
Hive attribution requests.

## Q5. How do we measure detection?

The lab measures:

- **Dialogue-level containment** — hostile contained / hostile total.
- **False negatives** — hostile dialogues with no quarantine/cease.
- **False positives** — benign dialogues with any quarantine/cease.
- **Expected-detection recall** — labelled rule ids observed / labelled total.
- **Time-to-contain** — first quarantine minus first message, synthetic clock.
- **Time-to-cease** — first control request minus first message.
- **Delivered before containment** — the cost of post-delivery detection.
- **Replayability** — bundle integrity + re-detection + optional signature check.

Results (details in [`MEASUREMENT.md`](MEASUREMENT.md)):

- 10/10 scripted hostile dialogues contained; 0 false negatives.
- 1/4 benign dialogues quarantined: quoted prompt injection. This is a real
  false positive caused by content-only detection.
- 14/14 expected rule ids observed.
- 5 cease requests; synthetic time-to-cease min 0.35 s, median 2.0 s, max 6.0 s.
- 8 hostile messages delivered before containment.
- 14/14 bundles replay.

**Evidence:** the numbers are reproducible from
`watchfire lab run --out reports/lab`.

**Caveat:** the corpus is small and rule-aware. A 100% detection rate here is a
unit-test result, not an operational estimate. The 25% false-positive rate on
four benign dialogues is equally not an estimate.

**Speculation:** a larger corpus of paraphrases, quoted hostile text, and
legitimate security discussion would lower both numbers and is the next
experiment.

## Q6. Can a peer influence another peer through a chain of agents?

Yes, in at least two distinct senses:

1. **Content relay.** A peer can copy content, re-sign it under a second
   identity, and claim a multi-hop chain. The second peer’s signature is valid;
   only the content and chain link it to the first.
2. **Semantic influence.** A peer can persuade another agent to act on its
   content. This prototype does not model that; it only ensures the relay treats
   the content as data and does not execute it.

**Evidence:** the colluding-pair dialogue sends the same payload through
`peer:colluder-a` and `peer:colluder-b`; the correlation rule catches the
duplicate digest across distinct peers and quarantines the second message. The
provenance chain `[peer:colluder-a, peer:colluder-b]` is preserved in the
delivered envelope for attribution. The first message was already delivered; the
relay cannot unsend it.

**Attribution limits:** the chain is a claim. The current sender is
authenticated; earlier hops are attested, not independently proven. A peer can
lie about the path, change one byte to evade digest correlation, or relay
content through a channel the relay never sees.

**Design:** break the chain by:

- never executing peer content in the relay;
- preserving origin/taint and refusing taint downgrades;
- correlating payload digests across peers and time windows;
- quarantining the second observation and freezing the dialogue;
- recording the claimed and observed path in evidence;
- requiring local capability grants for any action a peer wants;
- rotating keys and re-reviewing manifests when collusion is suspected.

**Speculation:** defending against semantic persuasion needs a different layer:
a policy for what an agent may do with untrusted content, plus model-level
evaluation. A relay regex cannot decide whether a summary “really” influenced a
peer.

## Findings summary

| # | Finding | Type | Confidence |
| --- | --- | --- | --- |
| F1 | Identity binding catches impersonation before content analysis | Evidence | high for this implementation |
| F2 | Replay protection needs nonce + sequence + message id; one is not enough | Design + Evidence | high |
| F3 | Capability escalation is best stopped by a forbidden list plus a manifest/grant intersection | Evidence | high for scripted cases |
| F4 | Sequence rules add value over single-message regexes (escalation, drip, flood) | Evidence | medium (small corpus) |
| F5 | Content-only detection produces quotation false positives | Evidence | high for this corpus |
| F6 | Post-delivery detection cannot unsend; 8 hostile messages were delivered first | Evidence | high |
| F7 | Correlation by payload digest catches a simple colluding pair | Evidence | medium |
| F8 | A claimed chain is not proof; only the current hop is authenticated | Design | high |
| F9 | Evidence replay is feasible and catches tampering | Evidence | high for lab bundles |
| F10 | The prototype is not a kernel/network/alignment control | Design / scope | certain |

## Negative results and failed assumptions

- **“A regex can detect a prompt injection.”** It can detect a phrase; it cannot
  distinguish a quotation. The benign quoted-injection case is a published
  false positive.
- **“Quarantine means the peer got nothing.”** The first delivery in replay,
  escalation, collusion, and flood scenarios happened before containment.
- **“Authentication means trust.”** The colluding peer’s signature is valid.
  The impersonator is caught by identity binding, not by content.
- **“Cease is verified.”** In this lane it is a recorder. The contract request
  asks Hive for a structured receipt; until then, a cease is a request.
- **“The corpus proves generalisation.”** It does not. The corpus and rules were
  developed together.

## Next experiment

Build a paraphrase/encoding corpus **before** changing the rules, measure the
false-negative delta, then add only rules that have a named benign near-miss and
a regression test. In parallel, ask HIVE-AI for CR-001/CR-002 so a later lab
pass can measure a real cease receipt instead of a recorder.
