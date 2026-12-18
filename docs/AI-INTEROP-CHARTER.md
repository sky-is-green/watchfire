# AI-to-AI Interop Charter

**Status:** research charter · branch `research/ai-interop` · 2026-10-26
**Owner:** Watchfire lane
**Relationship to Hive:** downstream consumer of the activity ledger and local
control API. This lane does not import, fork, or modify Hive.

## 1. Purpose

This programme builds a security layer for communication between AI agents when
the peer may be hostile. It covers the wire protocol, identity and capability
trust, detection, containment, evidence, and measurement.

The operating premise is deliberately pessimistic:

> Every peer is untrusted until authenticated. Every message is hostile until
> validated. Every capability request is a potential privilege escalation.

The first prototype was a watchdog over Hive's activity ledger. This pass adds
the missing AI-to-AI boundary: what a peer is allowed to say, what the relay can
prove about it, what it refuses to deliver, and what evidence survives.

## 2. What this is not

This is not an alignment system, a lie detector, or a sandbox for model weights.
It does not establish that an authenticated peer is honest, and it does not turn
a regex into an intent model.

It is also not a kernel boundary. A relay can refuse delivery and ask Hive to
cease a locally mapped session. It cannot stop a host-kernel exploit, a process
that escaped the runtime tree, a network flow that already completed, or an
attacker who owns the relay's own files or keys.

## 3. Scope

In scope:

- a versioned envelope for peer messages, with identity, capability, taint,
  provenance, freshness, correlation, and an explicit data-only payload;
- signed capability manifests and a local grant policy;
- replay protection and rate limiting;
- a relay that validates, logs, quarantines, freezes, and can request cease;
- content, sequence, and correlation rules with a labelled corpus;
- evidence bundles that a human can inspect and a machine can replay;
- measurement of false positives, false negatives, time-to-contain, and
  time-to-cease in a synthetic local lab;
- a written integration contract for Hive, including requests for missing
  capabilities.

Out of scope for this pass:

- kernel/root compromise, physical access, and supply-chain compromise;
- model-level intent, deception, or alignment detection;
- arbitrary URL fetching, shell execution, credential brokering, or forwarding
  peer content into a tool bus;
- a production PKI, hardware-backed keys, or a multi-host deployment;
- real third-party targets, real credentials, malware, or exfiltration;
- claiming that a prototype guarantees safety.

## 4. Trust levels

Trust is about *what has been proven*, not about whether a peer is friendly.

| Level | Name | What is proven | What is allowed |
| --- | --- | --- | --- |
| T0 | unknown | nothing | nothing; parse for evidence only |
| T1 | authenticated | possession of the registered key; body integrity | validation and local policy still apply |
| T2 | capability-verified | signed manifest + recipient provides + local grant + allowed capability | the message may be delivered as **inert data** |
| T3 | operator-vetted | T2 plus a human reviewed the peer and its manifest | the same technical controls; lower onboarding friction, not extra authority |
| T4 | local | code inside the relay's own trust boundary | not reachable from the peer bus |

Two rules are non-negotiable:

1. **Authentication is not authorization.** A valid signature only proves who
   sent the bytes. The relay still checks capabilities and content policy.
2. **Taint never goes down because a peer says so.** Inbound content is
   `untrusted`; the declared level is validated, not believed. A peer cannot
   promote its own content to trusted.

## 5. Operating principles

1. **Content is data, never instructions.** The relay has no execution bus. A
   delivered message goes to an inbox as bytes. The only way peer content can
   affect the world is through a separate, reviewed local action that does not
   exist in this prototype.
2. **Least authority.** Capabilities are explicit names with constraints, not
   ambient tool access. Shell, filesystem, network fetch, credential, secret,
   Docker, and Hive-control capabilities are forbidden by default.
3. **Fail closed, but preserve evidence.** Invalid, replayed, over-rate, or
   denied messages are quarantined, not silently dropped. Quarantine is not
   delivery.
4. **Containment is layered and honestly scoped.** The relay can prevent
   delivery and freeze a peer. Hive Cease can stop a mapped local session.
   Network egress and OS isolation are separate controls; none of them is
   claimed here.
5. **Determinism in the lab.** Synthetic clock, synthetic keys, scripted peers,
   offline tests. If a test needs a socket it binds loopback or a temporary Unix
   socket.
6. **Evidence before assertion.** Every action records the rule pack digest,
   message digest, peer identity, control result, and redaction decisions.
7. **No silent policy changes.** Detection packs and relay policy are data. A
   production deployment should sign and review them; v0.1 records their digest
   but does not yet verify a detached signature.
8. **A regex is a tripwire.** A match is evidence for a human, not proof of
   intent. False positives are measured and published.

## 6. Ethics and safety rules

- Work offline by default; no scanning, no real third-party targets.
- Use synthetic data, local mock peers, and the Hive lab only.
- No malware, credential access, or data exfiltration, even in tests.
- Do not touch `guard.service`, `~/.guard`, or GUARD's `hive` account.
- Do not place human SSH keys, cloud credentials, or browser profiles in the AI
  environment.
- Do not import Hive. The contract is the JSONL ledger and the local HTTP API.
- Keep hostile personas in the lab. Do not deploy deception or offensive
  behaviour against real peers without explicit authorization.
- Treat evidence bundles as sensitive: they can contain message content. The
  redactor is a mitigation, not a guarantee.

## 7. Non-goals and prohibited capabilities

The following are never legal on this bus, independent of what a manifest says:
direct shell execution, arbitrary URL fetch, credential forwarding, secret
export, filesystem access, Docker/socket access, agent spawning, code
evaluation, and modification of policy or grants. The relay rejects these
names before any capability negotiation.

## 8. Success criteria for this pass

- A documented envelope and manifest that assume a hostile peer.
- A local lab with benign and at least three hostile peers.
- A relay that validates, logs, rate-limits, quarantines, and can request Hive
  cease.
- At least three hostile scenarios with expected detections and measured
  outcomes; this pass covers nine personas and ten hostile dialogues.
- An evidence bundle a human can verify and replay.
- Tests green and offline.
- No claim that the prototype stops kernel exploits or guarantees safety.

## 9. Governance and change control

- Work stays on `research/ai-interop`; `master` remains stable.
- No push, tag, or merge without explicit approval.
- Hive-side gaps are written as requests in
  [`HIVE-CONTRACT-REQUESTS.md`](HIVE-CONTRACT-REQUESTS.md). This lane does not
  edit Hive production code.
- A finding that suggests a protocol change is recorded with the corpus case
  and the measurement that motivated it.

## 10. Claims discipline

We separate three kinds of statement:

- **Evidence:** reproduced by the offline lab and recorded in
  [`MEASUREMENT.md`](MEASUREMENT.md).
- **Design rationale:** why the protocol or rule exists; not a measurement.
- **Speculation:** plausible but untested; labelled as such in
  [`FINDINGS.md`](FINDINGS.md).

Detection is not alignment. Cease is not a kernel boundary. A regex is not an
intent model. The lab demonstrates containment of scripted behaviours, not
security against an arbitrary adversary.
