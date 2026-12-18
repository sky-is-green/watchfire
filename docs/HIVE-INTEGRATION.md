# Hive Integration Contract

**Status:** consumer-side contract · 2026-10-26
**Hive branch read:** `hive_activity_control` at `2676089`
**Hive contract read:** `docs/ACTIVITY-CONTROL.md`.
**Referenced context (not modified):** `docs/AI-USER.md`,
`docs/TOOL-GATEWAY.md`.
**Rule:** this lane does not import Hive and does not modify Hive production
code. Missing Hive capabilities are recorded as requests in
[`HIVE-CONTRACT-REQUESTS.md`](HIVE-CONTRACT-REQUESTS.md).

## 1. What exists today

### Activity ledger

```text
$HIVE_STATE_DIR/audit/activity-YYYYMM.jsonl
```

Each line is an append-only JSON object. The common fields are:

```text
ts, seq, type, conversation_id, session_id, source
```

Event types used by the watchfire:

| Type | Payload the watchfire cares about |
| --- | --- |
| `user` | exact text sent to DSH, original user message |
| `assistant` | committed assistant text per step |
| `tool` | `phase: call` with `args`; `phase: result` with `result` |
| `model` | tier/model/task/duration/output |
| `lifecycle` | turn/step boundaries |
| `tripwire` | rule id, action, matched event |
| `cease` / `resume` | reason and actions attempted |
| `error` | runtime/stream failure |

Payloads are recursively redacted by key (`token`, `api_key`, `password`,
`cookie`, …) and long strings are truncated. Redaction is key-based, not a
guarantee that no secret is ever in a value. The ledger is sensitive.

### Control API

```text
POST /v1/activity/control
Content-Type: application/json
x-splinter-token: <HARNESS_TOKEN>
```

Cease body used by the watchfire:

```json
{
  "action": "cease",
  "conversation_id": "c1",
  "session_id": "s1",
  "reason": "interop peer peer:injector: repeated prompt injection",
  "source": "watchfire",
  "rule": "sequence.injection-repeat",
  "revoke_grants": true,
  "revoke_all": false
}
```

Documented cease semantics:

1. durable block in `settings/activity-cease.json`;
2. force-stop the runtime and its child process tree;
3. kill Docker containers labelled `hive.session=<session-id>`;
4. revoke in-memory session grants;
5. optionally revoke all global grants;
6. emit a `cease` event and record the action result.

`action: resume` clears the durable block; it does not restart the runtime.
The next user message rebuilds it.

The watchfire also uses:

```text
POST /v1/tools/revoke
{"session_id": "s1", "session_only": true}
```

and optionally the live feed:

```text
GET /v1/activity?conversation_id=...
GET /v1/activity/stream?conversation_id=...
```

## 2. How the interop relay uses Hive

```text
peer message ──> relay ──> local inbox (inert data)
                    │
                    ├── evidence bundle (envelopes, events, policy digest)
                    │
                    └── if a cease rule fires:
                          local mapping (dialogue → session/conversation)
                          POST /v1/activity/control {action: cease}
```

The relay does **not**:

- import `harness` or any Hive module;
- read Hive's settings files directly;
- write the ledger, the approval audit, or Hive state;
- resume automatically;
- forward peer content into a Hive tool, prompt, or URL;
- treat Hive's `cease` response as proof that a kernel/network boundary exists.

The mapping from a peer dialogue to a Hive session is local configuration, not
peer-supplied data. A peer cannot choose which Hive session to stop.

## 3. Contract surface: available vs missing

| Need | Status | Current source | Watchfire fallback |
| --- | --- | --- | --- |
| Read activity ledger | available | `activity-YYYYMM.jsonl` | tail/cursor watcher |
| Read tool call/result | available | `tool` events with `args`/`result` | regex/sequence rules |
| Read cease/tripwire records | available | `tripwire`, `cease`, `resume` events | evidence timeline |
| Request cease | available | `POST /v1/activity/control` | local freeze; record HTTP result |
| Revoke session grants | available | `POST /v1/tools/revoke` | local freeze |
| Live events | available | `GET /v1/activity/stream` | poll ledger |
| Auth | available | `x-splinter-token` from `HARNESS_TOKEN` | no token if Hive has none |
| Session mapping (dialogue → session) | **manual** | local relay config | operator config; no discovery |
| Structured cease receipt | **missing** | response body not specified | record opaque JSON/HTTP status |
| Idempotency key | **missing** | no documented field | dedupe locally per dialogue |
| Query current cease state | **missing** | no documented GET | rely on durable block + local state |
| Interop/peer attribution in ledger | **missing** | ledger has conversation/session, not peer id | watchfire keeps separate evidence bundle |
| Stable parent/root session attribution | partial | `parent` ids mentioned in research notes | local tree from events; request CR-004 |
| Scoped control token | **missing** | one `HARNESS_TOKEN` | store token root-owned; separate user |
| Signed policy pack | **missing** | rules are JSON; no detached signature | digest recorded; request future work |

## 4. Authentication and process boundary

Recommended deployment, matching Hive's documented model:

- run the relay as a separate Unix user, not `hive-ai` and not GUARD's `hive`;
- give it **read-only** access to the ledger (ACL) and loopback access to the
  control API;
- never give it the Docker socket, the Hive app tree, or write access to Hive
  state;
- store the Hive token in a root-owned `0600` environment file;
- bind HTTP transports to `127.0.0.1`/`::1` only;
- keep the relay's policy, key registry, and evidence directory root-owned or
  otherwise outside the AI user's write scope.

The relay is an independent control plane, not a second copy of Hive. It owns
interop envelopes, peer trust, detection, and evidence. Hive owns the session,
runtime, tool gateway, ledger, and cease implementation.

## 5. Failure handling

| Failure | Relay behaviour | Operator action |
| --- | --- | --- |
| Hive unreachable | local freeze + `control.result` error; message still quarantined | check Hive, cease manually if needed |
| No session mapping | `status: not_mapped`; local freeze | configure mapping; investigate dialogue |
| Cease HTTP 401/403 | record error; local freeze | fix token/permissions |
| Duplicate cease | deduped locally; Hive should also be idempotent (CR-001) | none |
| Hive restart | relay does not assume resume; next message is frozen | confirm durable block |
| Ledger unreadable | watchdog has no events; relay evidence still works | fix ACL; do not widen permissions |

## 6. What this lane will not do

- Edit `hivebench` production code.
- Add a second ledger or a second tool gateway inside Hive.
- Read guard data, GUARD's `hive` account, or `guard.service`.
- Claim a cease was verified when only a recorder was called.
- Treat Hive's ledger as a complete record of host effects.

## 7. Validation in this lane

The lab uses `HiveClient` against a loopback mock that returns
`{"ok": true}`. It verifies the exact cease body and token header. The lab's
`RecordingControl` verifies the relay's control-call shape without a live Hive.
No live Hive deployment was available in this lane.

See [`HIVE-CONTRACT-REQUESTS.md`](HIVE-CONTRACT-REQUESTS.md) for the precise
changes requested from the HIVE-AI lane.
