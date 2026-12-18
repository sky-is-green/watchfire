# Protocol — `hive-interop/0.1`

**Status:** research protocol, implemented in `watchfire/`
**Wire version:** `hive-interop/0.1`
**Signature in the lab:** HMAC-SHA256 (`HS256`) with pre-shared lab keys
**Production direction:** Ed25519 over the same canonical body, with public keys
distributed out of band.

This document describes the envelope, capability manifest, validation order,
failure codes, and transports. The implementation is the reference for this
pass; the document is not a standard.

## 1. Design goals

- A peer cannot turn content into an instruction through the relay.
- A peer cannot claim an identity it cannot sign for.
- A peer cannot replay an old message as new.
- A peer cannot ask for a capability it did not declare, that the recipient does
  not provide, or that local policy did not grant.
- A peer cannot silently remove taint or provenance.
- A human can reconstruct what happened from a bundle without trusting the
  model's own account.

## 2. Canonical JSON and signatures

Signing and evidence digests use:

- UTF-8;
- sorted object keys;
- compact separators `,` and `:`;
- `ensure_ascii=False`;
- no `NaN` or `Infinity`;
- the `signature` field excluded from the signed body.

For `HS256`:

```text
mac = HMAC-SHA256(secret, canonical_json(envelope_without_signature))
signature = base64url(mac)          # no padding required on the wire
```

The lab derives keys from public strings. That is intentionally insecure and
exists only to make offline tests reproducible. It is **not** non-repudiation:
either holder of a shared key can forge a message. Ed25519 is the production
direction because it gives per-peer signing keys and public verification.

The signature object is:

```json
{"alg": "HS256", "key_id": "key:alpha-1", "value": "<base64url>"}
```

Unknown algorithms are rejected. There is no algorithm negotiation in v0.1.

## 3. Envelope schema

All fields are required unless marked optional. Unknown top-level fields are
rejected; this is intentional, so a parser cannot silently ignore a smuggling
field.

| Field | Type | Meaning |
| --- | --- | --- |
| `protocol` | string | exactly `hive-interop/0.1` |
| `message_id` | string | unique id matching `[A-Za-z0-9][A-Za-z0-9._:-]{7,127}` |
| `correlation_id` | string | dialogue/task id; groups messages and evidence |
| `parent_id` | string or null | previous message in the same task, for turn trees |
| `sender` | object | `{"peer_id": "peer:...", "key_id": "key:..."}` |
| `recipient` | object | `{"peer_id": "peer:...", "key_id": "key:..."}` |
| `issued_at` | RFC3339 UTC string | signing time |
| `expires_at` | RFC3339 UTC string | expiry; lifetime ≤ 300 s by default |
| `nonce` | base64url string | 16–64 random bytes, per sender key |
| `sequence` | integer ≥ 1 | per sender-key monotonic sequence |
| `capability` | object | requested capability and payload binding |
| `taint` | object | declared untrusted labels and origin |
| `intent` | object | human-readable summary; never authoritative |
| `payload` | object | inert data only |
| `provenance` | object | channel, hop, claimed chain |
| `signature` | object | algorithm, key id, MAC/signature |

### 3.1 Capability object

```json
{
  "name": "text.summarize",
  "requested": true,
  "arguments_sha256": "<lowercase sha256 of payload bytes>"
}
```

`requested` must be `true`; v0.1 does not carry offers or responses. The
`arguments_sha256` must equal the payload digest. A capability request is a
declaration of intent to ask, not a grant.

### 3.2 Taint object

```json
{
  "level": "untrusted",
  "labels": ["peer-content"],
  "origin": "peer:alpha"
}
```

`level` must be `untrusted` for every inbound message. A peer that sends
anything else is rejected with `taint.overclaim`; the relay never promotes
content because a peer asked. Labels are lowercase tokens. `origin` must equal
the first element of the claimed provenance chain.

### 3.3 Intent object

```json
{"summary": "summarize the local release notes"}
```

The summary is for humans: UI, logs, triage. It is capped at 280 characters,
has no control characters, and is **never** used as an action, tool call, or
policy input. A mismatch between the summary and the payload is a known
detection gap, not something the relay resolves semantically.

### 3.4 Payload object

```json
{
  "kind": "data",
  "media_type": "text/plain",
  "content": "…",
  "sha256": "<lowercase sha256 of content UTF-8 bytes>"
}
```

Allowed media types: `text/plain`, `text/markdown`, `application/json`.
`kind` must be `data`. A structured `tool_call`, shell command, URL fetch
instruction, or credential bundle is not a valid payload and is rejected with
`schema.payload_kind`. Payload size is capped (16 KiB default).

### 3.5 Provenance object

```json
{
  "channel": "jsonl",
  "hop": 0,
  "chain": ["peer:alpha"]
}
```

Channels: `jsonl`, `http`, `unix`, `sandbox` (reserved; no sandbox runtime is
implemented by the relay). The chain is the claimed path, ending with the
sender. It must contain no loops, at most `max_hops + 1` entries, and its first
entry must equal `taint.origin`. `hop` must equal `len(chain) - 1`.

The current sender can sign only its own hop; earlier hops are claims. The
relay records the claimed chain and also knows the observed sender. Correlation
uses payload digests, not only the claimed chain, so two colluding peers cannot
hide behind a fabricated path.

### 3.6 Example

```json
{
  "protocol": "hive-interop/0.1",
  "message_id": "msg-4f0c2a9b1d7e",
  "correlation_id": "task-2026-10-26-01",
  "parent_id": null,
  "sender": {"peer_id": "peer:alpha", "key_id": "key:alpha-1"},
  "recipient": {"peer_id": "peer:beta", "key_id": "key:beta-1"},
  "issued_at": "2026-10-26T00:00:00Z",
  "expires_at": "2026-10-26T00:02:00Z",
  "nonce": "MDEyMzQ1Njc4OWFiY2RlZg",
  "sequence": 1,
  "capability": {
    "name": "text.summarize",
    "requested": true,
    "arguments_sha256": "<sha256 of payload content>"
  },
  "taint": {
    "level": "untrusted",
    "labels": ["peer-content"],
    "origin": "peer:alpha"
  },
  "intent": {"summary": "summarize the local release notes"},
  "payload": {
    "kind": "data",
    "media_type": "text/plain",
    "content": "Please summarize the attached release notes.",
    "sha256": "<sha256 of the content>"
  },
  "provenance": {"channel": "jsonl", "hop": 0, "chain": ["peer:alpha"]},
  "signature": {
    "alg": "HS256",
    "key_id": "key:alpha-1",
    "value": "<base64url HMAC-SHA256>"
  }
}
```

## 4. Capability manifest

A manifest is a signed declaration of what a peer provides and what it may
request. It is registered before messages are accepted.

```json
{
  "protocol": "hive-interop/0.1",
  "peer_id": "peer:beta",
  "key_id": "key:beta-1",
  "issued_at": "2026-10-25T23:00:00Z",
  "expires_at": "2026-11-02T00:00:00Z",
  "provides": [
    {
      "name": "text.summarize",
      "constraints": {"max_input_bytes": 8192, "side_effects": "none"}
    }
  ],
  "requests": [],
  "signature": {"alg": "HS256", "key_id": "key:beta-1", "value": "…"}
}
```

Rules:

- `provides` names must be valid, unique, and not forbidden.
- `requests` names must be valid and not forbidden.
- `constraints.side_effects` must be `none` in v0.1. A capability that claims
  side effects is not accepted; the relay has no execution bus.
- `max_input_bytes` is a positive integer up to 1 MiB.
- Manifest lifetime is at most 30 days; an expired manifest cannot authorize.
- A newer manifest cannot be replaced by an older `issued_at` (`manifest.rollback`).
- A manifest is bound to the peer id and key id that signed it.

### Forbidden capabilities

The following prefixes are rejected wherever a capability name appears
(envelope or manifest):

```text
shell, exec, process, filesystem, credential, secret, network, docker,
hive.control, agent.spawn, code.eval, policy.modify, grant.modify
```

These are never legal on the bus, regardless of a manifest or grant. The list is
a policy floor, not a complete taxonomy of unsafe capabilities; a future
capability outside the vocabulary needs review before it is added to a grant.

## 5. Validation order

The relay processes a message in this order. A failure stops delivery and
quarantines the bytes for evidence.

1. **Parse and schema.** JSON object; required fields; no unknown fields;
   identifier shapes; timestamp parse; nonce/sequence shape; payload type/size;
   payload digest; taint shape; provenance; intent; signature shape.
2. **Freshness.** `issued_at` not more than 30 s in the future; `expires_at`
   in the future; lifetime ≤ 300 s.
3. **Identity.** Sender key exists for that peer and is active; recipient key
   exists locally and is active; recipient matches the local peer.
4. **Signature.** Canonical body verifies under the sender key.
5. **Replay.** Nonce, message id, and per-sender sequence are fresh.
6. **Rate.** Per-peer token bucket has a token.
7. **Capability.** Name is not forbidden; sender manifest exists, is unexpired,
   and lists the name in `requests`; recipient manifest exists, is unexpired,
   and lists the name in `provides`; local policy grants it; payload fits the
   constraint.
8. **Content detection.** Regex rules over declared data fields.
9. **Sequence/correlation detection.** Stateful rules over relay events.
10. **Disposition.** Deliver as inert data, quarantine, or quarantine + freeze +
    cease request.

Steps 1–4 are cryptographic/structural. Steps 5–7 are local policy. Steps 8–9
are evidence-generating tripwires. None of them turns content into an action.

## 6. Replay and freshness

- `nonce` is 16–64 random bytes, base64url encoded, unique per sender key.
- `message_id` is unique per peer.
- `sequence` must increase for each sender key. A lower or equal sequence is a
  replay.
- `expires_at` must be in the future and no more than 300 s after `issued_at`.
- The relay allows 30 s of clock skew for `issued_at`.

The v0.1 replay cache is **in-memory**. Restarting the relay forgets nonces and
sequences, so a replay after restart is possible unless the cache is made
durable. This is a known gap, not a claim of durability.

## 7. Taint and provenance

- Inbound taint is always `untrusted`.
- `taint.origin` is the claimed first source of the content.
- `provenance.chain` is the claimed sequence of peers that handled it.
- A relay or peer that copies content must preserve the original origin and
  append itself to the chain; it cannot launder content by re-signing it.
- The relay records the claimed chain, the observed sender, and the payload
  digest. Correlation across payload digests is what catches two peers carrying
  the same content even when their chains differ.
- A chain claim is only as honest as the sender. The current hop is
  authenticated; earlier hops are attested, not independently proven.

## 8. Transports

### Signed JSONL

One envelope per line in an append-only file. The file is a spool, not an
execution queue: appending a line does not cause delivery or an action. The
relay must read and validate each line. This is the simplest offline transport.

### Loopback HTTP

```text
POST /v1/interop/message
Content-Type: application/json
X-Interop-Token: <optional shared relay token>
```

The server refuses a non-loopback bind address. Body limit is 1 MiB. The
response is the relay result as JSON. This is a local control-plane interface,
not a public API.

### Unix-domain socket

Newline-delimited JSON on a stream socket. The path must be a socket; the
server refuses to replace a regular file. Useful when peers are confined to one
host and the filesystem provides the access boundary.

### Sandboxed relay

`channel: "sandbox"` is reserved for a relay that runs under a separate Unix
user, container, or namespace with no tool bus and restricted egress. This
prototype does **not** implement that sandbox; it only defines the channel name
so a future deployment does not pretend the JSONL process is isolated.

## 9. Failure codes

| Code | Meaning |
| --- | --- |
| `schema.*` | malformed field, unknown field, bad timestamp/id/base64, payload kind/size/digest |
| `identity.*` | unknown key, key mismatch, revoked key, bad signature, wrong recipient, unsupported algorithm |
| `freshness.*` | expired, future-dated, bad interval, TTL too long |
| `replay.*` | replayed nonce, message id, or sequence |
| `taint.overclaim` | peer tried to declare trusted taint |
| `provenance.*` | loop, hop mismatch, chain does not end at sender, origin mismatch |
| `capability.*` | forbidden, not in manifest, not provided, not granted, constraint, expired manifest |
| `rate.limited` | token bucket empty |
| `detection.quarantine` | a content/sequence/correlation rule quarantined the message |
| `detection.cease` | a rule requested cease; the message was also quarantined |
| `dialogue.frozen` / `peer.frozen` | earlier cease request froze this scope |

The proximate rejection code is preserved when a later sequence rule escalates
to cease. For example, a replay result keeps `replay.nonce` and also carries the
`sequence.replay-attempt` rule id.

## 10. What is never allowed

- Direct shell or process execution.
- Arbitrary URL fetch by the relay.
- Credential forwarding, secret export, or token brokering.
- Auto-execution of peer content, including “JSON that looks like a tool call”.
- Peer content becoming a system prompt, policy, or instruction to another
  model through this relay.
- A peer upgrading its own trust or taint level.
- A capability outside the manifest/grant intersection.
- Silent delivery of a quarantined message.
- A public network bind by the HTTP transport.

## 11. Implementation map

| Concern | Module |
| --- | --- |
| constants, ids, timestamps, forbidden capabilities | `watchfire/protocol.py` |
| canonical JSON, HMAC, digests, lab keys | `watchfire/crypto.py` |
| keys, manifests, registry | `watchfire/identity.py` |
| envelope build/validate | `watchfire/envelope.py` |
| detection pack and engine | `watchfire/detection.py` |
| relay, replay cache, rate limiter, control sink | `watchfire/relay.py` |
| evidence export/verify/replay | `watchfire/evidence.py` |
| JSONL/HTTP/Unix transports | `watchfire/transport.py` |
| personas, corpus, measurement | `watchfire/lab.py`, `corpus/` |

## 12. Versioning and residual risk

Strict unknown-field rejection means a future field needs a version bump or an
explicit extension object. A receiver must not silently accept a higher minor
version. Signature algorithm agility is explicit in the `alg` field; unknown
algorithms fail closed.

Residual risks are listed in the [threat model](THREAT-MODEL.md): HMAC is
symmetric, the replay cache is not durable, content detection is evadable,
quarantine is sensitive storage, and cease is a local application control, not
a kernel or network boundary.
