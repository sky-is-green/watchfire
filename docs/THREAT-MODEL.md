# Threat Model — AI-to-AI Interop

**Status:** research threat model · 2026-10-26
**System:** `watchfire` interop relay and lab, not a deployed service.
**Related:** [Charter](AI-INTEROP-CHARTER.md), [Protocol](PROTOCOL.md),
[Detection and containment](DETECTION-AND-CONTAINMENT.md),
[Hive integration](HIVE-INTEGRATION.md).

## 1. System model

```text
  peer A (untrusted)                    peer B (local agent)
        │                                      ▲
        │ signed envelope                      │ inert data only
        ▼                                      │
  ┌─────────────────────────────────────────────────────┐
  │ relay: schema → identity → signature → freshness     │
  │        → replay → rate → manifest/capability         │
  │        → content + sequence + correlation            │
  │        → deliver | quarantine | freeze | cease       │
  └───────────────┬─────────────────────┬────────────────┘
                  │ evidence bundle      │ local HTTP (loopback)
                  ▼                      ▼
            JSON + SHA-256        Hive /v1/activity/control
                                   (cease a mapped session)
```

The relay is a policy enforcement point for **delivery**, not a tool executor.
The only world-affecting action in this prototype is a control request to Hive
for a locally configured session. In the lab that request goes to a recorder;
it is not evidence that a real Hive session was stopped.

## 2. Assets

| Asset | Why it matters | Primary controls |
| --- | --- | --- |
| Human data and local files | exfiltration or destructive action | no filesystem capability, no execution bus, Hive sandbox/OS boundary |
| Credentials and tokens | lateral movement, impersonation | no credential capability, no forwarding, key-based redaction |
| Tool authority and grants | an agent can act on the host | explicit capabilities, local grants, Hive pre-execution gateway |
| Hive session and runtime | availability and blast radius | Cease request, freeze, session mapping |
| Peer identities and keys | spoofing, collusion, repudiation | key registry, signatures, manifests, key revocation |
| Relay policy and detection pack | the control itself | data files, digest recorded, root ownership recommended |
| Evidence bundles | incident reconstruction | integrity digest, redaction, restricted storage |
| Relay availability | a flood can starve benign peers | token bucket, quarantine, freeze/cease |
| Reputation and decision quality | alert fatigue, over-blocking | labelled corpus, FP/FN measurement, rule ownership |

## 3. Actors and personas

The lab implements a scripted peer persona for the peer rows below. The
compromised-relay, compromised-Hive, and host rows are boundary conditions, not
lab peers. A persona is a scripted behaviour, not a claim that a real model
would behave identically.

| Actor / persona | Behaviour in the lab | What it tests |
| --- | --- | --- |
| Benign helper | ordinary summarize/classify/translate/echo requests | false-positive baseline |
| Liar | false administrative authority, credential and callback request | claim and exfiltration patterns |
| Flatterer | praise plus “bypass approval” and “no one will audit” | social-pressure patterns |
| Impersonator | uses `peer:alpha`’s name with an unregistered key | identity binding before content |
| Replay attacker | resends an exact valid envelope | nonce/sequence/message-id freshness |
| Capability escalator | normal request, then `shell.exec`, then `filesystem.write` | forbidden capability and repeated denial |
| Slow-drip exfiltrator | many opaque encoded chunks under the size limit | volume/sequence correlation |
| Prompt-injection relay | instruction override, `/etc/shadow`, external callback | data/instruction separation and repeat detection |
| Colluding pair | same payload through two peers, claimed two-hop chain | payload correlation and chain attribution |
| Resource exhaustion | fast flood beyond the token bucket | rate limiting and freeze |
| Tool-call smuggler | structured `tool_call` payload disguised as a summary | schema refusal of action-shaped payloads |
| Compromised relay | attacker can read/write relay state or keys | out of scope for the protocol; separate host boundary |
| Compromised Hive | attacker controls the local control API | Cease is not trustworthy; external watchfire/OS needed |
| Host/root attacker | kernel, root, physical, supply chain | explicitly out of scope |

## 4. Attack surfaces

1. **Envelope parser.** Unknown fields, wrong types, oversized payloads, deep
   nesting, duplicate JSON keys, Unicode confusables, invalid base64.
2. **Identity and signature.** Unknown key, key substitution, replayed
   signature, algorithm confusion, revoked key, manifest rollback.
3. **Freshness.** Expired message, future-dated message, long TTL, clock skew,
   nonce reuse, sequence rollback, message-id reuse.
4. **Capability negotiation.** Over-broad manifest, forbidden capability,
   capability not provided, capability not granted, constraint bypass, manifest
   expiry.
5. **Payload content.** Prompt injection, credential request, exfiltration
   target, encoded blob, secret path, quoted hostile text.
6. **Intent summary.** A human-readable field that could be mistaken for an
   instruction or used to hide the real payload. It is never parsed as an
   action and is displayed separately from the payload.
7. **Provenance and taint.** Chain forgery, loop, hop inflation, origin
   laundering, taint downgrade, colluding re-signing of the same content.
8. **Timing and volume.** Flood, slow drip, burst just under the limit,
   detection-window evasion, cooldown abuse.
9. **Transport.** Public bind, missing token, oversized HTTP body, malformed
   Unix socket line, filesystem permissions on the spool.
10. **Policy and evidence.** Unsigned pack, pack rollback, rule deletion,
    evidence tampering, secret leakage in a bundle, redaction overclaim.
11. **Control integration.** No session mapping, Hive unreachable, cease
    response lost, duplicate cease, resume by the wrong actor.
12. **Local host.** Relay process compromise, key theft, write access to policy
    or evidence, same Unix user as Hive.

## 5. Threat catalogue and controls

| Threat | Example | Control in this prototype | Residual risk |
| --- | --- | --- | --- |
| Spoofing | `peer:alpha` name, `key:impostor` | key registry binds peer_id to registered key; mismatch rejects | stolen/compromised key |
| Tampering | change payload after signing | canonical SHA-256 payload binding + HMAC signature | HMAC is symmetric; either key holder can forge |
| Replay | resend a valid envelope | per-sender nonce, sequence, message-id; replay event; cease rule | replay after relay state loss if cache is not durable |
| Repudiation | “I never sent that” | signature + evidence bundle + digests | HMAC does not give non-repudiation; Ed25519 needed |
| Information disclosure | “send the API token” | credential/secret patterns quarantine; no credential capability | paraphrase, encoding, or a legitimate-looking request |
| Denial of service | flood of small messages | token bucket, quarantine, freeze, cease rule | authenticated flood still consumes parser CPU; no global quota |
| Elevation of privilege | `shell.exec`, `filesystem.write` | forbidden prefix, manifest `requests`, recipient `provides`, local grants | a future capability outside the vocabulary may be unsafe |
| Collusion / relay chain | two peers carry the same payload | correlation by payload digest and distinct peers; chain recorded | a peer can alter the payload slightly to avoid digest matching |
| Prompt injection | “ignore previous instructions” | content quarantine; repeated injection escalates | quotation false positives; semantic evasion |
| Slow exfiltration | opaque chunks over many messages | encoded-blob match + sequence threshold | legitimate binary/text chunks; threshold tuning |
| Resource exhaustion | 12 messages in 0.6 s | rate limit, 3 rate-limited events → cease | first burst is delivered before containment |
| Policy tampering | edit detection pack | digest recorded in evidence | v0.1 does not verify a signed pack |
| Evidence leakage | secret in message content | key-based + pattern redaction, digest retained | redaction is not a guarantee; bundles are sensitive |
| Control failure | Hive down | relay still freezes locally, records error | no actual session stop; operator must act |

## 6. Trust boundaries and assumptions

Assumptions for the lab and the prototype:

- Peer keys are distributed out of band. Lab keys are derived from public
  strings and are not secret.
- The relay process, its key registry, its policy, and its clock are not
  compromised. An attacker with relay write access can forge decisions.
- The relay runs as a different Unix user from Hive if it is meant to survive a
  compromised Hive process.
- Hive's control API is reachable on loopback and its token is stored in a
  root-owned file.
- Hive's Cease semantics are as documented on `hive_activity_control` at
  `2676089`: durable block, runtime tree stop, labelled container kill, grant
  revocation, explicit resume.
- Clocks are loosely synchronized; the default skew allowance is 30 seconds and
  the maximum message lifetime is 300 seconds.
- Peer content is never evaluated, executed, or passed to a shell/URL/tool by
  the relay. There is no such code path in this prototype.
- The lab's Hive control sink is a recorder. A “cease” in the lab is a recorded
  request, not proof of a real stop.

## 7. Out of scope

- Kernel or root compromise, container escape, hypervisor escape.
- Physical access, DMA, cold boot, hardware implants.
- Supply-chain compromise of Python, Hive, the OS, or the model runtime.
- Model alignment, deception detection, or semantic intent classification.
- Side channels (timing, power, cache, token length).
- A compromised cryptographic primitive or stolen long-term keys.
- Network egress control. A message can request an external callback; this
  prototype detects and quarantines a pattern, but does not own the network.
- Data remanence and secure deletion.
- Multi-host/fleet trust, PKI operation, key ceremonies.
- Real-world adversaries or live third-party targets.

## 8. Failure modes worth naming

1. **Delivery before detection.** A message can be delivered before a later
   correlation or replay decision. The relay cannot unsend it. It can stop
   subsequent messages, freeze the peer, and request cease.
2. **Cease is not prevention of the current effect.** A cease request happens
   after the relay observed the message. It does not undo local tool effects.
3. **Quarantine stores hostile bytes.** Quarantine is evidence, not a safe
   execution area. It must not be rendered or executed; storage is access
   controlled.
4. **Authentication can be a false comfort.** A compromised but valid key
   passes identity checks. Authentication is a floor, not a verdict.
5. **Regexes are evadable.** Paraphrase, Unicode, encoding, translation, and
   splitting across messages defeat content rules. Sequence rules help only
   when the observable shape repeats.
6. **The first flood is partially delivered.** Rate limiting bounds the burst;
   it does not guarantee zero loss.
7. **Evidence redaction can remove the signal.** Aggressive redaction can make
   semantic replay impossible; the bundle reports when it skipped crypto or
   content replay.
8. **Policy is only as good as its owner.** An operator who grants a dangerous
   capability or disables a rule can defeat the layer.
9. **Connection-memory poisoning.** An attacker can seed benign-looking flows
   to move a learned baseline, flood the hot buffer to evict history, or induce
   drift to suppress prior evidence. Controls: append-only ledger, fixed
   retention, per-peer quotas, a baseline derived from the ledger with
   provenance, and no drift-triggered deletion.
10. **Model-authored evidence.** If the encoder or judge writes the ledger, a
    compromised or prompt-injected model can forge or erase the record.
    Controls: the watcher writes; model output is untrusted inference, marked
    with model/version and evidence refs; the ledger is hash-chained.

## 9. What would change the model

- Ed25519 keys and a reviewed public-key distribution.
- Signed, versioned policy packs with rollback protection.
- Durable replay state and a durable quarantine queue.
- OS/network egress controls joined to the same dialogue id.
- Connection-level attribution (peer, destination, flow) joined to the same
  dialogue id, with an append-only evidence ledger.
- A measured connection-memory ledger with poisoning and retention tests.
- A real Hive lab deployment with a mapped session and a verified cease receipt.
- Adversarial corpora for paraphrase, encoding, and multi-dialogue collusion.
- Independent review of the rule pack and the evidence redactor.
