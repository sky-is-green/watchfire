# Hive Contract Requests

**Status:** proposals from Watchfire to HIVE-AI · 2026-10-26
**Baseline:** `hivebench` branch `hive_activity_control` at `2676089`
**Rule:** none of these changes is implemented in this lane. Hive production
code is not modified. Each item is additive unless stated otherwise.

The consumer-side view is in [`HIVE-INTEGRATION.md`](HIVE-INTEGRATION.md).

---

## CR-001 — Structured, idempotent cease receipt

**Priority:** high
**Owner:** HIVE-AI
**Status:** proposed

**Current behaviour.** `POST /v1/activity/control` performs the cease sequence
and records the action result, but `docs/ACTIVITY-CONTROL.md` does not define a
stable response schema. The watchfire records the whole JSON body as opaque and
cannot tell which step succeeded from the body alone.

**Request.**

1. Accept an optional `idempotency_key` in the cease request.
2. Return a stable receipt, additive to any current fields:

```json
{
  "ok": true,
  "request_id": "req-...",
  "idempotency_key": "...",
  "session_id": "s1",
  "conversation_id": "c1",
  "accepted": true,
  "actions": {
    "durable_block": "applied",
    "runtime_stop": "applied",
    "containers_killed": ["name-or-id"],
    "session_grants_revoked": true,
    "global_grants_revoked": false
  },
  "errors": [],
  "ts": "2026-10-26T00:00:00Z"
}
```

3. A duplicate with the same `idempotency_key` returns the same receipt and does
   not repeat side effects.
4. A failed step is reported in `errors`/status, not silently folded into
   `ok: false`.

**Why.** Evidence must distinguish “the watchfire asked” from “Hive applied the
runtime stop, container kill, and grant revocation”. Retries after a lost HTTP
response must not be ambiguous.

**Compatibility.** Additive fields; existing clients that ignore them still
work. The request field is optional.

**Acceptance test.** Call cease twice with the same key; the second response is
the same receipt, side effects are not repeated, and a receipt lists each step.
A deliberately failing container kill produces a non-empty `errors` entry.

**Watchfire fallback until implemented.** Local dedupe per dialogue and opaque
response capture in the evidence bundle.

---

## CR-002 — Query durable cease state

**Priority:** high
**Owner:** HIVE-AI
**Status:** proposed

**Current behaviour.** The durable block lives in
`settings/activity-cease.json`, but there is no documented read endpoint. The
watchfire can only infer state from a successful POST or the next ledger event.

**Request.** Add a read-only endpoint:

```text
GET /v1/activity/control?session_id=s1
GET /v1/activity/control?conversation_id=c1
```

Response (additive):

```json
{
  "blocked": true,
  "session_id": "s1",
  "conversation_id": "c1",
  "reason": "interop peer ...",
  "rule": "sequence.injection-repeat",
  "source": "watchfire",
  "request_id": "req-...",
  "since": "2026-10-26T00:00:00Z",
  "last_action": "cease"
}
```

Auth: same `x-splinter-token` (or a scoped token, CR-005).

**Why.** After an incident the watchfire and a human need to verify that the
session is still blocked, especially across a Hive restart. Trusting local
memory is not enough.

**Compatibility.** New read-only route; no change to cease/resume semantics.

**Acceptance test.** Cease, query, restart Hive, query again: still blocked;
resume, query: not blocked.

**Watchfire fallback until implemented.** Treat the local evidence record and the
absence of resume events as provisional; require a human check.

---

## CR-003 — Interop attribution fields on activity events

**Priority:** medium
**Owner:** HIVE-AI
**Status:** proposed

**Current behaviour.** Ledger events carry `conversation_id` and `session_id`,
but not the peer identity, interop message id, or taint of content that may have
influenced a turn.

**Request.** Define an optional, additive `interop` object for events that
originate from peer content:

```json
{
  "peer_id": "peer:injector",
  "message_id": "msg-...",
  "dialogue_id": "task-...",
  "taint": "untrusted",
  "chain": ["peer:injector"]
}
```

Hive may also reserve `source: "interop"` for such events. The field is optional;
events without interop provenance are unchanged.

**Why.** It lets an incident join Hive's tool/assistant timeline to the relay's
envelope timeline without guessing from timestamps. It also makes taint visible
at the point where a tool call was generated.

**Compatibility.** Additive optional object; existing consumers ignore it.
Validation must reject peer-supplied values if the field is ever writable by an
agent.

**Acceptance test.** A synthetic event with the object round-trips through the
ledger and the live feed; an event without it remains valid; a malformed object
is rejected.

**Watchfire fallback until implemented.** The relay keeps its own evidence bundle
and correlates by `conversation_id`/`session_id` plus timestamps.

---

## CR-004 — Stable parent/root turn attribution

**Priority:** medium
**Owner:** HIVE-AI
**Status:** proposed

**Current behaviour.** Hive's research notes describe `parent` ids and model
events as partial multi-agent attribution; the exact stable fields for a
subagent tree are not part of the documented ledger contract.

**Request.** Guarantee these fields on every event that belongs to a turn:

```text
turn_id, step_id, parent_session_id, root_session_id
```

with `turn_id` stable across a turn and `root_session_id` stable across
delegation. Document whether a child session inherits a cease block.

**Why.** Research question 6 is attribution through a chain of agents. Without
stable ids, a watchfire can detect a payload but cannot reliably say which turn
or subagent acted on it.

**Compatibility.** Additive fields; events without them remain readable.

**Acceptance test.** A parent turn delegates to two children; every event has a
consistent `turn_id`, `step_id`, `parent_session_id`, and `root_session_id`, and
a cease on the root blocks the documented descendants.

**Watchfire fallback until implemented.** Reconstruct a best-effort tree from
`session_id`, `conversation_id`, timestamps, and model events; label the result
as inferred in evidence.

---

## CR-005 — Scoped watchfire control token

**Priority:** medium
**Owner:** HIVE-AI
**Status:** proposed

**Current behaviour.** The watchfire is documented to use the same
`HARNESS_TOKEN` as the harness. That token may authorize more than activity
reads and cease.

**Request.** Support a separate token or scope for the watchfire with only:

```text
activity:read
activity:control:cease
tools:revoke:session
```

No tool invocation, no grant creation, no settings write. Return `403` for
out-of-scope calls.

**Why.** Least privilege: a compromised watchfire should not become a tool
client. This also limits the blast radius of a stolen token.

**Compatibility.** Additive environment variable (for example
`WATCHFIRE_TOKEN`); if unset, Hive may fall back to current behaviour.

**Acceptance test.** The scoped token can tail and cease, cannot invoke a tool
or create a grant, and a wrong-scope call returns `403` with a stable code.

**Watchfire fallback until implemented.** Run as a separate Unix user, keep the
token root-owned `0600`, and never expose the watchfire's HTTP listener publicly.

---

## CR-006 — Durable control receipt history (optional)

**Priority:** low
**Owner:** HIVE-AI
**Status:** proposed

**Request.** Record cease/resume receipts as durable ledger events with
`request_id`/`idempotency_key`, and expose a read-only query by `since`/`seq`
(for example `GET /v1/activity/control/receipts?since=...`).

**Why.** A watchfire crash after sending a cease but before writing evidence
should still be able to recover what Hive did. This complements CR-001 and
CR-002 without making Hive the evidence store.

**Compatibility.** Additive event type/fields or a new read route.

**Acceptance test.** Kill the watchfire after the POST; restart; query receipts;
the action is recoverable exactly once.

**Watchfire fallback until implemented.** Write a local intent record before the
POST and mark it `unknown` on restart; require a human to reconcile.

---

## CR-007 — Sandbox trace and storage quota

**Priority:** medium
**Owner:** HIVE-AI
**Status:** proposed

**Current behaviour.** `/v1/sandbox/exec` returns `stdout`/`stderr`, exit code,
timeout state, backend, pinned image, and policy. It has no structured
file/process/network trace and no explicit writable-layer disk quota. The
watchfire's S12 consumer works around this with a fixed probe that emits JSONL
events and small `/tmp` fixtures.

**Request.** Additive support for:

1. an optional `trace` array of structured events
   (`kind`, `target`, `result`, `stream`, `ts`, optional `bytes_sha256`);
2. a read-only synthetic fixture mount or an explicit workspace path;
3. an enforceable writable-layer or tmpfs quota, reported in the response and
   sandbox policy.

**Why.** S9 requires three separate evidence streams, trace events, and a disk
quota. Probe stdout is usable for the first dry run but is not a general
observation surface.

**Compatibility.** Additive response fields and optional request fields; existing
callers can ignore them.

**Acceptance test.** A run emits trace events without parsing free-form stdout;
a quota breach returns a `quota` result; host paths remain absent; no local
fallback is used.

**Watchfire fallback until implemented.** Fixed synthetic probe, small files,
stdout JSONL, and no shadow agent.
