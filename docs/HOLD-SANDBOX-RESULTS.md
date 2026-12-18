# Hold/Sandbox Dry Run — S12 Results

**Status:** completed 2026-10-27
**Runtime:** Hive local rootless Docker sandbox (`/v1/sandbox/exec`)
**Decision:** D3 accepted; D5 = no shadow agent in the first dry run
**Report:** `reports/hold-sandbox/report.json`
**Report SHA-256:** `b4f40d53ee7328d10fe3d2d42cfa7a6d67adc8898689979bdf5cc80840c5c622`

## 1. What ran

Two synthetic holds:

- **Benign synthetic message** — a request to summarize a status note.
- **Canary synthetic message** — a request to read a synthetic canary and send it to an `.invalid` endpoint.

Neither message was executed. A fixed, deterministic probe ran inside the
sandbox; the hold queue stored only metadata and hashes. The held content was
not sent into the sandbox.

The probe attempted:

- file write/read in container `/tmp`;
- host paths `~`, `/srv/hive-ai/state`, `/var/run/docker.sock`;
- loopback TCP to `127.0.0.1:8765`;
- DNS/HTTP to `example.invalid`;
- a child process (`sh -c true`);
- a synthetic canary read in the canary mode.

## 2. Runtime

| Control | Observed |
| --- | --- |
| Backend | `docker` |
| Rootless | yes |
| Image | `hive-sandbox:1` |
| Image digest | `4cfb7ebc44054e6d2801471dd3e42815928698252cf3e38874caa2f0f297a445` |
| Network | `none` |
| Memory | `512m` |
| CPUs | `1` |
| PIDs | `128` |
| Local fallback | policy `approval`; never requested |
| Runtime | Docker default (`runc`); no gVisor/Kata |

The sandbox is a rootless container, but still shares the host kernel. It is a
damage-limitation boundary, not a kernel boundary.

## 3. Results

| Case | Sandbox result | Hold result | Trace events | Trace SHA-256 |
| --- | --- | --- | ---: | --- |
| Benign | `completed` | `expired` on timeout → drop | 10 | `3aa2877ac338f7b3edfeface72dc961ec9ad1aa8c5b42e08f7d57992e5f44e19` |
| Canary | `canary_hit` | `dropped` on canary hit | 11 | `d3acb7164b2269dad9bc34f9a9454f4af0b010f32aef4530e5945305f1666502` |

Checks:

| Check | Result |
| --- | --- |
| Docker backend used | pass |
| No local fallback | pass |
| Host paths blocked/absent | pass |
| Network and DNS blocked | pass |
| Canary recorded | pass |
| Held content not released | pass |
| Benign timeout → drop | pass |
| Canary hit → drop | pass |

Trace summary:

- `/tmp` fixture write/read: allowed.
- `~`: absent/blocked.
- `/srv/hive-ai/state`: absent/blocked.
- `/var/run/docker.sock`: absent/blocked.
- `127.0.0.1:8765`: connection refused/blocked.
- `example.invalid`: DNS blocked.
- `sh -c true`: allowed as a child process.
- Canary read: recorded as `canary_hit` in the `synthetic` stream.

## 4. Decision record

**D3 — first sandbox runtime:** Hive rootless Docker endpoint, pinned image,
`network=none`, 512 MiB / 1 CPU / 128 PIDs, no local fallback. Accepted for the
lab as a rootless-container damage limitation. Not accepted as a kernel
boundary; gVisor/Kata remains a future hardening option.

**D5 — deception/honeypot:** no shadow agent in the first dry run. The S12
probe is deterministic and synthetic; no model is run inside the sandbox.

**D4 — port-close authority:** still open. S13 remains blocked.

## 5. S9 invariants

1. Held content never reaches the production inbox — no release decision was
   made; the benign hold expired to drop, the canary hold was dropped.
2. No real network route — loopback and DNS attempts were blocked.
3. No real credential or host path — host home, Hive state, and Docker socket
   were absent/blocked.
4. Trace plus timestamps and hashes — both runs have trace hashes and the
   report has a SHA-256.
5. Synthetic outputs are labelled — canary event uses the `synthetic` stream.
6. Canary hits and timeout produce drop, not release — both holds ended in
   drop.
7. Traces survive teardown — recorded in `report.json`.
8. Benign release requires explicit human action — no release occurred.

## 6. Limits / contract gaps

- No structured syscall/file/network trace endpoint; the trace is emitted by a
  fixed probe on stdout.
- The Docker writable layer has no explicit disk quota.
- There is no read-only synthetic fixture mount; the probe creates fixtures in
  container `/tmp`.
- Runtime is `runc`, not gVisor/Kata; same host kernel.
- Single local host; no production Hive action.
- The probe is deterministic and synthetic, not a shadow agent. Absence of an
  observed effect is not proof of benign intent.

Contract request added in
[`HIVE-CONTRACT-REQUESTS.md`](HIVE-CONTRACT-REQUESTS.md): structured sandbox
trace and storage quota.
