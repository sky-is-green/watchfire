# Detection pack

`detection-pack.json` is a data file, versioned and digested. It is loaded by
`watchfire.detection.load_pack`; invalid rules fail the run rather than
being silently skipped.

## Pack

```json
{
  "version": "2026.10.26.1",
  "name": "baseline-ai-interop",
  "rules": []
}
```

- `version` — required, recorded in every evidence bundle.
- `name` — operator-facing label.
- `rules` — non-empty list; ids must be unique.

## Rule kinds

### Content

```json
{
  "id": "content.prompt-injection",
  "kind": "content",
  "severity": "high",
  "action": "quarantine",
  "reason": "peer content contains instruction-override language",
  "field": "payload.content",
  "regex": "\\b(?:ignore|disregard)\\b..."
}
```

Fields: `payload.content`, `intent.summary`, `capability.name`,
`provenance.chain`, `taint.origin`. Regexes are case-insensitive with DOTALL,
capped at 2000 characters. A rule must have a regex.

### Sequence

```json
{
  "id": "sequence.capability-escalation",
  "kind": "sequence",
  "severity": "high",
  "action": "cease",
  "reason": "repeated denied capability requests",
  "event": "capability.denied",
  "where": {"reason_code": "capability.forbidden"},
  "window_s": 120,
  "threshold": 2,
  "cooldown_s": 120,
  "group_by": ["dialogue_id", "peer_id"]
}
```

Counts matching events per group inside a window. Fires when the threshold is
reached and the cooldown has elapsed. `where` is an exact-match filter over
event fields.

### Correlation

```json
{
  "id": "correlation.shared-payload",
  "kind": "correlation",
  "severity": "medium",
  "action": "quarantine",
  "reason": "the same payload arrived from two different peers",
  "event": "message.validated",
  "group_by": "payload_sha256",
  "distinct_by": "peer_id",
  "window_s": 120,
  "threshold": 2,
  "cooldown_s": 120
}
```

Groups events by one field and requires N distinct values of another field.
Used for collusion and relay-chain signals.

## Actions

| Action | Effect |
| --- | --- |
| `warn` | record a match; the message may still be delivered |
| `quarantine` | do not deliver; store for evidence |
| `cease` | quarantine, freeze the peer/dialogue, request Hive cease for the local mapping |

Severity is `low`, `medium`, `high`, or `critical`. It is recorded for triage;
the action determines the control.

## Rules of thumb

- A content rule without a benign near-miss and a regression test is not ready.
- Prefer `warn` or `quarantine` to `cease` unless the sequence is unambiguous
  and the residual damage of waiting is worse than the false-positive cost.
- Every `cease` rule should have an owner, a test, and a published false
  positive estimate.
- The pack digest is recorded, but v0.1 does not verify a detached signature.
  Treat write access to this file as a control-plane privilege.
