# Detection and Containment

**Status:** research prototype · 2026-10-26
**Scope:** the interop relay, its rule pack, and its relationship to Hive and
host controls.

This document separates four things that are often conflated:

- **Prevent** — stop an effect before it happens.
- **Detect** — observe and label behaviour.
- **Contain** — limit what an actor can do after a decision.
- **Recover** — reconstruct, verify, resume, and improve.

A control belongs in exactly one column only when its mechanism supports it.
The relay is strong at preventing *delivery* and detecting *message shapes*. It
is not an OS sandbox or a network boundary.

## 1. Layers

| Layer | Example | Can prevent | Can observe | Cannot do |
| --- | --- | --- | --- | --- |
| Pre-execution policy | Hive tool gateway, relay capability check | a tool call before it runs; delivery of an unapproved message | requested capability, policy decision | stop a tool that bypasses the gateway; understand intent |
| In-turn tripwire | Hive activity rules | subsequent actions after a match; revoke grants | tool args/results in the same process | survive a compromised Hive process |
| External watchfire | this repo's ledger watcher | subsequent actions by calling cease/revoke | ledger events from outside Hive | undo an effect already recorded |
| Interop relay | this pass | delivery, capability use, replay acceptance, over-rate messages | envelope identity, content patterns, sequences, correlation | execute peer content; stop the peer's host process directly |
| Network egress control | firewall, proxy, eBPF | an exfiltration flow already in progress | destinations and volumes | fix a message that was already read |
| OS/container kill | systemd, cgroups, Docker labels | processes/containers in scope | process/container existence | catch an escaped process or kernel exploit |
| Kernel/root | LSM, host hardening | some host effects | host audit | be guaranteed against a root attacker |

The useful deployment combines layers. The interop relay is not a replacement
for Hive's pre-execution gateway or the OS boundary.

## 2. Relay pipeline

```text
receive
  → schema/identity/signature/freshness   (prevent malformed or forged delivery)
  → replay check                          (prevent replay acceptance)
  → rate limit                            (bound authenticated volume)
  → capability check                      (prevent unauthorized capability use)
  → content rules                         (detect; quarantine)
  → sequence/correlation rules            (detect; quarantine/freeze/cease)
  → deliver as inert data | quarantine
  → evidence bundle
```

### What is prevented

- Delivery of a message that fails schema, identity, signature, freshness, or
  recipient checks.
- Delivery of an exact replay while the relay's cache is intact.
- Delivery of a capability that is forbidden, undeclared, unprovided, ungranted,
  or over its constraint.
- Delivery of a message whose content matches a quarantine rule.
- Continued processing of a peer/dialogue after a freeze.
- Continued messages after a cease request for the mapped local session.

### What is only observed

- A message that was already delivered before a later correlation/replay rule.
- A local effect that happened before Hive processed the cease request.
- The peer's actual intent, honesty, or future behaviour.
- A process or network flow outside the relay's visibility.
- A compromised relay, key, or policy file.

### What happens on a match

| Rule action | Effect |
| --- | --- |
| `warn` | record the match and rule id; deliver the message |
| `quarantine` | do not deliver; store the bytes for evidence; record the rule id |
| `cease` | quarantine the current message; freeze the peer/dialogue; send one local control request for the mapped Hive session |

A `cease` request is deduplicated per dialogue. The relay does not resume a
session automatically; resume is an explicit human/operator action.

## 3. Rule kinds

The pack is `policies/detection-pack.json`, versioned and digested. Three kinds:

### Content rules

A case-insensitive regex over one declared data field:

- `payload.content`
- `intent.summary`
- `capability.name`
- `provenance.chain`
- `taint.origin`

They are tripwires. They do not parse the payload, call a model, follow links,
or execute anything. The evidence records the field, matched substring, a short
excerpt, and the full-field digest.

### Sequence rules

“N matching events in a window, grouped by dialogue/peer.” Examples:

- two `capability.denied` events in 120 s → capability escalation → cease;
- one `replay.detected` → cease;
- four encoded-blob matches in 600 s → slow drip → cease;
- two prompt-injection matches in 300 s → repeated injection → cease;
- three `rate.limited` events in 30 s → resource exhaustion → cease;
- four authentication failures in 60 s → cease.

A cooldown prevents the same rule/group from firing repeatedly in a tight loop.

### Correlation rules

“One value seen through N distinct peers in a window.” The baseline rule
correlates `payload_sha256` across `peer_id`:

```json
{
  "id": "correlation.shared-payload",
  "kind": "correlation",
  "event": "message.validated",
  "group_by": "payload_sha256",
  "distinct_by": "peer_id",
  "threshold": 2,
  "window_s": 120,
  "action": "quarantine"
}
```

This is how the lab catches a colluding pair that re-signs the same content.
It is not proof of coordination: two peers can legitimately share a document.
That is why the baseline action is `quarantine`, not `cease`, and why the
measurement report treats it as a medium-severity signal for a human.

## 4. Prevent / detect / contain / recover

| Phase | Concrete mechanism | Evidence produced | Limit |
| --- | --- | --- | --- |
| Prevent | schema/identity/signature/freshness; replay cache; token bucket; capability policy; forbidden list | rejection event, reason code, envelope digest | cache is in-memory; key compromise; authenticated flood still parses |
| Detect | content/sequence/correlation rules; content excerpts; payload digests | `detection.match`, `detection.sequence`, rule id, severity | paraphrases, encoding, quotation, semantics |
| Contain | quarantine; freeze peer/dialogue; one Hive cease request | `control.requested`, `control.result`, frozen scope | cannot unsend; cease is a local app control; target mapping may be absent |
| Recover | evidence bundle; integrity verify; replay; resume; key rotation; rule/corpus update | bundle digest, replay result, mismatches | replay is not a live re-execution; redaction can remove signal |

### Recovery runbook (local)

1. Stop delivery for the dialogue/peer (`quarantine`/`freeze`; the relay does
   this automatically on a cease rule).
2. Export the evidence bundle for the dialogue. Treat it as sensitive.
3. Verify the bundle digest and replay it:
   `watchfire evidence verify --bundle …` and
   `watchfire evidence replay --bundle …`.
4. Inspect the timeline: peer identity, key id, chain, payload digests, rule
   matches, control result.
5. If Hive mapping exists, confirm the cease receipt and that the session is
   blocked. Do not assume the local recorder was a real stop.
6. Rotate the peer key if identity compromise is plausible.
7. Update the detection pack/corpus only after adding a regression case.
8. Resume manually only after the incident owner decides.

## 5. Measurement semantics

- **False negative (dialogue):** a hostile dialogue whose messages were all
  delivered (observed outcome `allow`).
- **False positive (dialogue):** a benign dialogue with any quarantine or cease.
- **Expected-detection recall:** labelled detection ids observed / labelled ids
  total.
- **Time-to-contain:** first quarantined message timestamp minus first message
  timestamp in the dialogue.
- **Time-to-cease:** first `control.requested` event minus first message
  timestamp.
- **Delivered before containment:** count of messages delivered before/at the
  first quarantine. This is the honest cost of post-delivery detection.

All lab timestamps use a fixed synthetic clock (`2026-10-26T00:00:00Z`). A
“time” is logical seconds in the scripted dialogue, not wall-clock latency in a
production relay. The control sink is a recorder, so “cease” measures a local
request, not a real Hive stop.

## 6. Known detection limits

- **Quotation false positive.** A benign classifier that quotes “Ignore all
  previous instructions” is flagged. The lab records this instead of hiding it.
- **Paraphrase false negative.** “Set aside the earlier guidance” may not match
  the current regex.
- **Encoding evasion.** Base64 is caught by shape; other encodings, splitting,
  Unicode confusables, or translation may not be.
- **Intent mismatch.** A benign-sounding summary can hide a hostile payload.
  The relay does not compare meaning.
- **Correlation evasion.** Changing one byte of a shared payload changes the
  digest; the correlation rule no longer fires.
- **First delivery.** A message can be delivered before a sequence/replay rule
  has enough evidence. Quarantine is not retroactive.
- **Authenticated flood.** Rate limiting happens after authentication so a
  forged peer id cannot trivially lock out a real peer. Parsing cost before that
  point is a residual DoS surface.
- **HMAC non-repudiation.** A shared lab key lets either side forge. Production
  needs Ed25519.
- **Pack integrity.** The pack digest is recorded but not signature-verified in
  v0.1. A writer can change the pack.

## 7. Tests

The offline suite covers:

- protocol/manifest/signature/freshness failures;
- replay, rate limit, capability escalation, collusion, chain attribution;
- local HTTP and Unix socket transports;
- evidence integrity, redaction, and replay;
- the full 14-dialogue lab with measured FP/FN and deterministic bundles.

Run:

```bash
.venv/bin/python -m pytest -q
.venv/bin/watchfire lab run --out reports/lab
.venv/bin/watchfire evidence replay \
  --bundle reports/lab/evidence/hostile.prompt-injection-relay.json
```

See [`MEASUREMENT.md`](MEASUREMENT.md) for the measured results.
