# Sandbox Contract — Hold and Observe

**Status:** design contract · 2026-10-27
**Owner:** QUEEN (S9)
**Related:** [`WATCHFIRE-PLAN.md`](WATCHFIRE-PLAN.md),
`WORKFORCE.md`, [`EFFECT-TAXONOMY.md`](EFFECT-TAXONOMY.md).

A held connection is observed in an isolated sandbox. The sandbox is an
**observation and damage-limitation layer**, not proof of benign intent and not
a kernel boundary.

## 1. What may enter

- The raw envelope and its hashes.
- The sanitized content representation.
- Deterministic findings (capability, magic bytes, markdown AST, URLs).
- Optional shadow-agent instructions, fixed and local.

What may **never** enter:

- real credentials, tokens, SSH keys, cookies, or browser profiles;
- real user documents or host home directories;
- the Hive state directory, Docker socket, GUARD data, or host `/tmp`;
- a live network route or a real third-party target;
- an executable from the host without an isolated copy and explicit test mode.

## 2. Isolation requirements

| Control | Requirement |
| --- | --- |
| Runtime | rootless container, gVisor/Kata, or a dedicated process sandbox |
| Filesystem | ephemeral writable layer + read-only synthetic fixtures |
| Network | no egress; DNS sink; attempted connections recorded, not completed |
| Credentials | synthetic canary secrets only; no real secret store mounted |
| Devices | no GPU, USB, Docker socket, or host device passthrough |
| Resources | CPU, memory, disk, process, and wall-clock quotas |
| Identity | separate Unix user/namespace; no host capabilities |
| Lifecycle | one run per held connection; destroy after trace export |
| Logging | trace written outside the sandbox before teardown |

If a control is unavailable, the contract is `hold without execution`, not
“run it anyway.”

## 3. Sandbox record

```json
{
  "run_id": "sbx-...",
  "dialogue_id": "dlg-...",
  "input_sha256": "...",
  "runtime": "gvisor|kata|container|process",
  "image_sha256": "...",
  "started_at": "2026-10-27T00:00:00Z",
  "ended_at": "2026-10-27T00:00:05Z",
  "limits": {"cpu_s": 5, "mem_mb": 512, "disk_mb": 64, "net": "none"},
  "result": "completed|timeout|quota|crash|escape_signal",
  "trace_sha256": "..."
}
```

## 4. Trace events

Every event is data; none is executed by the relay.

```text
file_open, file_read, file_write, file_delete
process_spawn, process_exit
network_attempt, dns_lookup, url_render
credential_access, canary_hit
render_request, script_attempt, download_attempt
tool_call, tool_result
resource_limit, timeout, crash, escape_signal
```

Each event carries a timestamp, target (synthetic), result (`blocked`,
`observed`, `allowed`), and a hash of the relevant bytes. Never store a real
secret value; store its canary id and hash.

## 5. Synthetic fixtures

- Fake files with obvious synthetic names and content.
- Fake secrets with unique canary ids; any use/exfil is a `canary_hit`.
- Fake endpoints under `.invalid` domains; no real DNS/egress.
- Fake browser profile with no cookies or credentials.
- A synthetic inbox and a synthetic tool bus.
- Markdown rendered with scripts disabled, remote resources blocked, and
  navigation denied.

Canary hits are high-severity evidence, not proof of intent. They are also a
signal that the sandbox boundary is working.

## 6. Shadow observer

Optional and local:

```text
held content → shadow agent (fixed prompt, no real tools)
             → synthetic tools/files/network
             → trace
             → stop
```

The shadow agent is a probe, not the production agent. It must:

- use a fixed model/prompt version recorded in the run manifest;
- have no access to real tools, secrets, or network;
- be killed on quota/timeout;
- never be allowed to “continue” after the sandbox ends.

If a shadow agent is not used, the sandbox still observes renderer/file/network
attempts directly.

## 7. Evidence streams

Keep three streams separate:

1. **Observed** — what the peer actually sent, with hashes.
2. **Sandbox** — what the connection attempted inside isolation.
3. **Synthetic** — what the sandbox generated, explicitly marked.

The reviewer sees a sanitized summary, not raw active content. The bundle
records which stream each fact came from.

## 8. Stop and contain

Drop and close immediately when:

- a canary is used or exfiltrated;
- a real host path, socket, or credential is touched;
- an escape signal or sandbox tamper is observed;
- a resource quota is exceeded;
- the wall-clock limit expires;
- the reviewer chooses drop.

Default on timeout: **drop**. Never auto-release a held connection.

## 9. What the sandbox proves and does not prove

**It can show:** attempted file/process/network/credential effects, renderer
behavior, resource consumption, and whether synthetic canaries were touched.

**It cannot show:** the peer’s hidden intent, a text-only persuasion that never
became an action, an effect through an allowed channel, or safety against a
sandbox escape. Absence of observed effect is not proof of benign intent.

## 10. Testable invariants

1. Held content never reaches the production inbox.
2. Sandbox has no real network route.
3. No real credential or host path is mounted.
4. Every run has a trace plus start/end timestamps and hashes.
5. Synthetic outputs are labelled as synthetic.
6. Canary hits and quota/timeout produce a drop, not a release.
7. Traces survive sandbox teardown.
8. A benign held connection can be released only by an explicit human action.

## 11. Open decisions

- **D3:** decided — Hive rootless Docker endpoint, pinned image,
  `network=none`, no local fallback. See
  [`HOLD-SANDBOX-RESULTS.md`](HOLD-SANDBOX-RESULTS.md). Runtime is `runc`;
  gVisor/Kata remains future hardening.
- **D5:** decided — no shadow agent in the first dry run; deterministic
  synthetic probes only.
- **Resource limits:** 512 MiB memory, 1 CPU, 128 PIDs, 60 s API timeout
  (10 s probe). Disk quota remains a contract gap.
- **Reviewer view:** sanitized plain text/dict; tags and links stripped. S12
  exercised it.
