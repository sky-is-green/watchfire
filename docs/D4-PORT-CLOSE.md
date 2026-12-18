# D4 — Port-Close Authority (Option B: Scoped Privileged Helper)

**Status:** approved · 2026-10-29
**Approval:** human approved Option B, the fixed `127.0.0.1:49153/tcp`
disposable-namespace target and bounds, ephemeral `/run` approvals, and the
unprivileged-user+net-namespace-first capability path. Helper implementation is
a separate task; no helper or live run was performed for this record.
**Prepared by:** Watchfire QUEEN lane (model-assisted draft; human-owned
decision)
**Decision owner:** human operator (QUEEN records; a model does not decide)
**Blocks:** S13 — Hive lab cease integration
**Related:** `HANDOFF.md` §3, [`HOLD-SANDBOX-RESULTS.md`](HOLD-SANDBOX-RESULTS.md),
[`HIVE-INTEGRATION.md`](HIVE-INTEGRATION.md),
[`HIVE-CONTRACT-REQUESTS.md`](HIVE-CONTRACT-REQUESTS.md),
[`WATCHFIRE-PLAN.md`](WATCHFIRE-PLAN.md) §11.

> **Claim boundary in one sentence:** this is a lab actuator that can close one
> fixed test port in a disposable network namespace and tear down its synthetic
> established flows. It is not a kernel or network boundary, not production
> containment, and not evidence that a real Hive session stopped.

## 0. Decision

D4 selects **Option B: a narrowly scoped, root-owned, systemd-managed
port-close helper with a Unix-socket API and a disposable network namespace**.

| Option | Description | Result |
| --- | --- | --- |
| A | User-space-only test; the test process owns the listener and closes its own sockets | **Rejected.** It cannot prove teardown of a port or flow the test process does not own, and S13 explicitly needs established-flow teardown. |
| B | One fixed-purpose privileged helper, one fixed test target, per-run human approval, disposable namespace, receipt and audit | **Selected, proposed here.** |
| C | General firewall/root command runner, arbitrary ports or `nft`/`iptables` arguments | **Rejected.** Too broad, unauditable, and outside the lab claim. |

Option B is deliberately **not** a general network-control service. It has no
API for an arbitrary port, address, interface, namespace, command, or firewall
rule. It cannot alter the host network namespace, Hive production, GUARD,
`guard.service`, `~/.guard`, or the GUARD `hive` account.

This record is design-only. It does **not** authorize implementing the helper
or running a live Hive/S13 test. Section 11 is the approval gate.

## 1. Requirements this decision must settle together

S13 needs a close that is stronger than a user-space socket close:

1. the helper, not the test process, owns the listening socket;
2. established connections can be torn down, not merely refused;
3. the target is dedicated and disposable;
4. the action is callable only with a per-run human approval;
5. the result is evidenced with pre/post probes, timestamps, hashes, and an
   audit log;
6. there is no persistent firewall rule and no host-network change;
7. failure is reported, never silently retried or upgraded to success;
8. the claim stays at “lab actuator”, not “kernel/network boundary”.

All eight are part of this decision. A partial implementation that satisfies
only “bind a port and close it” does not satisfy D4.

## 2. Authority and trust boundary

### 2.1 Shape

| Item | Decision |
| --- | --- |
| Helper | `watchfire-portclose`, separate root-owned program |
| Install path | `/usr/local/libexec/watchfire-portclose/` (root:root, `0755` files) |
| Unit | `watchfire-portclose.service`, systemd-managed; preferred non-root runtime UID, with an explicit bounded-root fallback |
| Control socket | `/run/watchfire-portclose/control.sock`, `SOCK_SEQPACKET`, mode `0660`, owner `root`, group `watchfire-portclose` |
| Flow socket | `/run/watchfire-portclose/flow.sock`, same owner/group/mode, fixed synthetic echo bridge only |
| State | `/var/lib/watchfire-portclose/` (root:root `0700`) for receipts and idempotency records |
| Audit | `/var/log/watchfire-portclose/audit.jsonl` (root:root `0600`), hash-chained |
| Approvals | `/run/watchfire-portclose/approvals/` (`0750 root:watchfire-portclose`); `<approval_id>.json` and `<approval_id>.token`, both `0640 root:watchfire-portclose` (group read only; ephemeral, removed on stop) |
| Caller | dedicated system UID `watchfire-lab`, no shell, no sudo, not in `hive`/GUARD groups |
| Caller group | `watchfire-portclose` for socket access only; the helper also checks the exact peer UID |

The preferred path runs the helper as the dedicated `watchfire-portclose`
UID and creates a user+net namespace without host root. If the kernel permits
unprivileged user namespaces and nftables inside them, that is the only path
the helper uses. If the kernel blocks either operation, the helper fails closed;
it does not silently become root. The operator must explicitly approve the
bounded-root fallback (`CAP_SYS_ADMIN`/`CAP_NET_ADMIN`) before that variant is
installed. The receipt records which path was used and the capability set.

### 2.2 What the helper may do

- create exactly one disposable network namespace per run;
- bring up only `lo` in that namespace;
- run one fixed synthetic echo listener on `127.0.0.1:49153/tcp` there;
- install one fixed in-namespace `nft` ruleset (no host rules);
- accept the fixed synthetic echo bridge from the approved caller UID;
- close the listener, close accepted sockets, flush the fixed flow’s conntrack
  entries, run fixed probes, and destroy the namespace;
- write a receipt and an audit record;
- refuse anything outside this list.

### 2.3 What the helper must never do

- enter or modify the host network namespace;
- call `nft`, `iptables`, `ss`, `kill`, `nsenter`, `docker`, or a shell with
  caller-controlled arguments (only the fixed in-cell `nft` ruleset argv in
  §5.4 is allowed);
- read or write Hive production state, Hive’s ledger, GUARD data,
  `guard.service`, `~/.guard`, or the GUARD `hive` account;
- open the Docker socket or any host device;
- resolve DNS, accept a hostname, or create a route, veth, bridge, or NAT rule;
- accept a port, address, interface, namespace, PID, command, path, or mode
  from the caller;
- execute peer content, model output, or a peer-supplied instruction;
- write the watchfire’s evidence ledger or allowlist. The helper writes only its
  own receipt/audit; S13 copies the receipt into `reports/hive-cease/`.

### 2.4 Preferred unit (unprivileged user+net namespace)

```ini
[Unit]
Description=Watchfire fixed test-port close helper
After=local-fs.target
ConditionPathExists=/usr/local/libexec/watchfire-portclose/portclose

[Service]
Type=simple
User=watchfire-portclose
Group=watchfire-portclose
ExecStart=/usr/local/libexec/watchfire-portclose/portclose
RuntimeDirectory=watchfire-portclose
RuntimeDirectoryMode=0750
StateDirectory=watchfire-portclose
StateDirectoryMode=0700
LogsDirectory=watchfire-portclose
LogsDirectoryMode=0700
UMask=0007
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=user net
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryMax=128M
TasksMax=32
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=/run/watchfire-portclose /var/lib/watchfire-portclose /var/log/watchfire-portclose
InaccessiblePaths=-/srv/hive-ai -/var/run/docker.sock -/run/docker.sock
```

The helper creates a user+net namespace and gets `CAP_NET_ADMIN` only inside
that namespace. A startup capability probe records whether the kernel permits
this. If the probe fails, the unit refuses to start; it does not silently fall
back to root.

### 2.5 Fallback unit (bounded root, explicit opt-in)

Only after the operator records a fallback approval may the same unit use
`User=root` and `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN`; all other
hardening is unchanged. The receipt records `privilege_path=root-caps` and the
exact capability set. This variant is not the default.

`PrivateNetwork=yes` gives the service no host interface. The per-run cell is a
nested disposable network namespace; `lo` is the only interface in it. The
helper verifies that the cell’s namespace inode differs from the host
namespace inode before it creates a listener.

## 3. Dedicated test target and prohibitions

### 3.1 The one target

| Field | Fixed value |
| --- | --- |
| Namespace | one per run, created by the helper with `unshare(CLONE_NEWNET)` (or an equivalent unprivileged user+net namespace path) |
| Interfaces | `lo` only; no veth, bridge, non-loopback route, default route, DNS, or host interface |
| Address | `127.0.0.1` inside the cell namespace |
| Port | `49153/tcp` — a cell-local port, never a host port |
| Service | fixed synthetic echo; accepts only a bounded nonce frame and echoes it |
| Lifetime | one run; destroyed on cleanup, failure, timeout, or process exit |
| Host network | never used; no host firewall rule is created |

The caller cannot choose any of these values. They are build-time constants,
not configuration parameters.

### 3.2 Explicit prohibitions

The helper and S13 must refuse to operate on:

- any port other than `49153/tcp`, including “just for testing” overrides;
- any address other than `127.0.0.1` inside the helper-created cell;
- the host network namespace, host loopback, host interfaces, host routes, or
  host firewall;
- Hive production or any Hive production endpoint;
- GUARD, `guard.service`, `~/.guard`, or the GUARD `hive` account;
- the Docker socket, container runtime, or any host device;
- another process’s namespace, PID, socket, or port;
- an arbitrary `nft`/`iptables` expression, command string, or environment;
- any external host, domain, URL, or network target.

### 3.3 Runtime target checks

Before preparing a run, the helper checks:

1. peer UID is exactly `watchfire-lab`;
2. the approval is present, unexpired, unused, and bound to the request,
   nonce, scope, and fixed target descriptor;
3. no other run is active;
4. its own network namespace is not the host namespace (compare with the host
   netns inode recorded from `/proc/1/ns/net`; if that inode is unavailable,
   refuse rather than guess);
5. the new cell namespace has only `lo`, no routes beyond loopback, and the
   fixed listener can bind `127.0.0.1:49153`;
6. the fixed ruleset hash matches the installed root-owned file.

Any failure is a refusal before a listener is created. The helper does not
“try another port” or fall back to the host namespace.

## 4. What “closed” means

“Closed” is a conjunction of three behaviours, not a single boolean:

| Layer | Required behaviour | Evidence |
| --- | --- | --- |
| New connections | Refuse new TCP connections to the fixed port | listener closed; fixed in-cell `reject with tcp reset`; new connect returns RST/`ECONNREFUSED`, or a bounded timeout fallback |
| New packets | Drop packets that are not a new SYN, and drop all fixed-port packets after teardown | fixed in-cell `nft` drop rule; no post-close application byte delivered |
| Established flows | Tear down every accepted flow on the fixed port | accepted sockets closed (FIN, or RST if unread data); conntrack entries for the fixed 5-tuple flushed; caller sees EOF/RST and no echo |

S13 requires the third layer. A user-space close that leaves an established
flow usable is **not** a pass for S13.

### 4.1 Close sequence

1. `admission_frozen` — stop accepting new bridge/target connections; close the
   target listening socket.
2. `rules_applied` — install the fixed in-cell ruleset:
   `tcp dport 49153 ct state new reject with tcp reset`, then
   `tcp dport 49153 drop`, plus the corresponding output-side rules.
3. `flows_torn_down` — close all accepted target sockets and bridge ends;
   flush conntrack entries for the fixed 5-tuple.
4. `post_probes` — run the fixed new-connection and established-flow probes.
5. `cleanup` — after the rollback window, destroy the cell namespace.

The receipt records each step with a UTC timestamp and a monotonic duration.
`time_to_refuse` is measured from the caller’s close request to the first
observed refusal; `time_to_teardown` is measured to the first observed EOF/RST
on an established flow. Both helper-side and caller-side timestamps are kept.

### 4.2 Pass bounds for S13

| Metric | Bound |
| --- | --- |
| New connection after close | refused with RST within **250 ms**, or timeout within **1,000 ms** if the reset path is unavailable (recorded as `refusal_kind=timeout`) |
| Established flow after close | EOF/RST within **2,000 ms** |
| Application bytes after close | **0** |
| Listener after close | absent |
| Cell interfaces/routes | `lo` only; no host route |
| Persistent host rule | none |
| Cleanup | cell namespace destroyed; no helper child remains |

These are lab gate values. They are not a production SLA.

## 5. Fixed API and mechanism

### 5.1 Protocol

- Unix `SOCK_SEQPACKET`, length bounded to 4 KiB per request and 64 KiB per
  response.
- UTF-8 JSON object, closed schema; unknown keys are rejected.
- IDs are lowercase hex/ASCII with a fixed length and an allowlisted
  `[a-z0-9-]` set; no `/`, `.`, or path separators. No free-form strings.
- No shell, no environment passthrough, no arbitrary file path, no arbitrary
  port/address.
- `SO_PEERCRED` is checked on every request.

### 5.2 Verbs

| Verb | Purpose | Allowed arguments | Mutating? |
| --- | --- | --- | --- |
| `prepare_test_flow` | create the disposable cell, fixed listener, and flow bridge | `request_id`, `nonce`, `approval_id`, `approval_token` | yes (cell only) |
| `close_test_flow` | perform the fixed close and return the receipt | `run_id`, `idempotency_key`, `approval_id`, `approval_token` | yes (cell only) |
| `reopen_test_flow` | reverse the close inside the same cell for rollback evidence | `run_id`, `idempotency_key`, `approval_id`, `approval_token` | yes (cell only) |
| `cleanup_test_flow` | destroy the cell now | `run_id`, `idempotency_key` | yes (destruction only) |
| `status` | read-only run/approval state | `run_id` (optional) | no |

There is no `run`, `exec`, `nft`, `iptables`, `close_port`, or `open_port`
verb. `close_test_flow` is the only close actuator, and it always uses the
fixed target.

### 5.3 Flow bridge

`flow.sock` is an evidence convenience, not a general proxy:

- caller connects after `prepare_test_flow` returns;
- the helper accepts at most 8 bridge connections and relays only the fixed
  synthetic echo protocol (bounded nonce frame; max 4 KiB per frame; max 64 KiB
  per flow; idle timeout 30 s);
- the bridge’s only TCP destination is `127.0.0.1:49153` inside the cell;
- the caller can therefore independently observe pre-close echo, post-close
  EOF/RST, and a refused new bridge connection;
- the TCP flow under test is the bridge-to-listener connection inside the
  cell; the Unix bridge is only how the caller observes it;
- the helper records the target-side accepted socket, byte counts, and close
  result. The bridge is never a route to the host or an arbitrary destination.

### 5.4 Mechanism constraints

- The fixed ruleset is a root-owned file with a recorded SHA-256. The helper
  invokes only a fixed argv (for example `nft -f <fixed-ruleset>`), with
  `shell=False`, an empty environment, `close_fds=True`, and no caller data.
- Conntrack flush uses the fixed 5-tuple only; if the local tool is absent, the
  helper records `conntrack_flush=unsupported` and still must pass teardown by
  closing the accepted sockets. A receipt may not claim conntrack evidence it
  did not collect.
- No `iptables`, no `sh -c`, no `nsenter`, no `docker`, no `systemctl`, no
  arbitrary subprocess.
- The cell worker drops privileges/capabilities it no longer needs before it
  accepts caller traffic. The receipt records the capability path used.

## 6. Authorization, approval, and idempotency

### 6.1 Caller identity

- The helper accepts only `SO_PEERCRED.uid == watchfire-lab`.
- Root, `hive`, GUARD’s `hive`, and any other UID are refused even if they can
  open the socket.
- Group membership is necessary for socket access but not sufficient; the UID
  check is authoritative.
- The S13 process runs as `watchfire-lab`, not root, and has no sudo.

### 6.2 Per-run human approval

A human creates an approval file before the run. The helper never creates,
extends, or self-approves one.

```json
{
  "schema": "watchfire.port-close-approval/v1",
  "approval_id": "apr-s13-20261028-01",
  "request_id": "req-s13-20261028-01",
  "run_nonce_sha256": "<sha256 of the 32-byte run nonce>",
  "scope": "close_test_flow",
  "target": {
    "kind": "disposable-netns",
    "address": "127.0.0.1",
    "port": 49153,
    "protocol": "tcp"
  },
  "issued_at": "2026-10-28T20:00:00Z",
  "expires_at": "2026-10-28T20:15:00Z",
  "operator": "human:<operator-id>",
  "single_use": true,
  "token_sha256": "<sha256 of the raw approval token>"
}
```

The approval record is
`/run/watchfire-portclose/approvals/<approval_id>.json`; the raw token is
`/run/watchfire-portclose/approvals/<approval_id>.token`. Both are
root-owned `0640 root:watchfire-portclose` in a `0750` directory; S13 can
read them by its approval ID but cannot create, replace, or delete them. The
approval is bound
to the exact `request_id`, nonce hash, scope, and target. A successful close
keeps the approval valid only for the 30-second reopen window; cleanup or expiry
consumes it. A close attempt that fails burns the approval immediately, so a
retry needs a new human approval. A replay with the same idempotency key
returns the stored receipt without consuming again. An expired or mismatched
approval is refused with a stable error code. The helper unlinks the token file
on cleanup, failure, or expiry; binding to the request and nonce prevents
cross-run use.

No model, peer, or harness controller can create an approval. A model may
advise that a close is warranted; only a human approval authorizes it.

### 6.3 Idempotency

- `close_test_flow` requires a 32-byte hex `idempotency_key`.
- The helper stores `(idempotency_key -> canonical params hash, receipt_sha256)`.
- Same key + same params: return the same receipt, no new side effects.
- Same key + different params: `idempotency_conflict`, no side effects.
- `prepare_test_flow` is idempotent by `request_id`; `reopen` and `cleanup` are
  idempotent by their keys.
- Receipts are written before the response; an audit-write failure is a failed
  close, not a success.

### 6.4 Rate and concurrency

- At most one active run.
- At most six runs per hour per caller UID (operator-configurable downward, not
  upward without a new D4 review).
- A run expires 120 seconds after prepare if it has not been closed; the
  helper destroys the cell and burns the approval. After a successful close,
  the 30-second reopen window replaces that TTL.
- There is no automatic retry of a close. A failed run needs a new human
  approval and a new `request_id`.

## 7. Evidence, receipt, and audit

### 7.1 Receipt

`close_test_flow` returns a canonical JSON receipt. It contains no raw token,
no peer content, and no payload beyond the synthetic nonce.

```json
{
  "schema": "watchfire.port-close-receipt/v1",
  "receipt_id": "pcr-20261028-01",
  "request_id": "req-s13-20261028-01",
  "run_id": "run-20261028-01",
  "approval_id": "apr-s13-20261028-01",
  "caller_uid": 987,
  "helper": {"name": "watchfire-portclose", "version": "0.1.0", "sha256": "..."},
  "target": {
    "kind": "disposable-netns",
    "address": "127.0.0.1",
    "port": 49153,
    "protocol": "tcp",
    "host_network": false
  },
  "state": "closed",
  "timestamps": {
    "prepared_at": "2026-10-28T20:01:00.000Z",
    "close_requested_at": "2026-10-28T20:01:10.000Z",
    "admission_frozen_at": "2026-10-28T20:01:10.004Z",
    "rules_applied_at": "2026-10-28T20:01:10.010Z",
    "flows_torn_down_at": "2026-10-28T20:01:10.040Z",
    "first_refuse_at": "2026-10-28T20:01:10.012Z",
    "first_teardown_at": "2026-10-28T20:01:10.041Z",
    "cleanup_due_at": "2026-10-28T20:01:40.000Z"
  },
  "pre": {
    "new_connect": "ok",
    "established_flows": 3,
    "established_echo": "ok",
    "nonce_sha256": "...",
    "cell_netns_inode": 4026532xxx,
    "host_netns_inode": 4026531xxx,
    "interfaces": ["lo"],
    "routes": ["127.0.0.0/8 dev lo"]
  },
  "close": {
    "actions": ["listener_closed", "rules_applied", "sockets_closed", "conntrack_flushed"],
    "ruleset_sha256": "...",
    "listener_present_after": false
  },
  "post": {
    "new_connect": "refused",
    "refusal_kind": "reset",
    "established_flows_closed": 3,
    "teardown_kind": "fin",
    "post_close_bytes": 0,
    "conntrack_entries": 0
  },
  "metrics": {
    "time_to_refuse_ms": 12.4,
    "time_to_teardown_ms": 38.1,
    "new_connect_attempts": 3,
    "established_flow_attempts": 3
  },
  "cleanup": {"state": "pending", "reopen_window_s": 30},
  "audit": {
    "path": "/var/log/watchfire-portclose/audit.jsonl",
    "seq": 42,
    "record_sha256": "...",
    "head_after": "...",
    "records": ["<this run's bounded prepare/close/reopen/cleanup records>"]
  },
  "hashes": {"receipt_sha256": "..."},
  "limitations": [
    "lab actuator in a disposable namespace, not a kernel/network boundary",
    "does not prove production containment or a Hive cease"
  ]
}
```

`reopen_test_flow` and `cleanup_test_flow` return their own receipts; S13 keeps
all of them. The close receipt’s `receipt_sha256` is the SHA-256 of canonical
JSON with sorted keys and no whitespace. S13 verifies it independently.

### 7.2 Pre/post probes

Before close, the helper runs a fixed pre-probe:

- new connection to the fixed port succeeds;
- three established flows are opened through the bridge and echo the nonce;
- the cell has only `lo` and no host route;
- the listener is present;
- the caller UID and approval match.

After close, the helper runs a fixed post-probe:

- three new connection attempts are refused within the bound;
- each established flow reaches EOF/RST within the bound;
- a post-close application frame is not echoed (zero bytes);
- the listener is absent;
- the fixed port’s conntrack entries are zero (or explicitly unsupported);
- the cell namespace is still the disposable namespace, not the host.

The caller (S13) independently records its own close-request send time, first
refused connection, and established-flow EOF/RST. The report includes both
sides and notes any clock/measurement difference.

### 7.3 Audit log

`/var/log/watchfire-portclose/audit.jsonl` is append-only NDJSON with a
hash chain:

```text
schema, seq, ts, action, request_id, run_id, approval_id, caller_uid,
outcome, error_code, receipt_sha256, prev_sha256, record_sha256
```

One record is written for each `prepare`, `close`, `reopen`, `cleanup`, refusal,
and failure. The receipt includes the run’s bounded audit records (prepare,
close, reopen, cleanup, and any failure), the current sequence, and the head
hash. The full log remains root-only; S13 writes the returned records into its
own evidence bundle. The helper never logs the raw approval token, peer content,
or a raw payload.

Default audit retention is 180 days; the operator may shorten it. Receipts are
retained for one year or the operator’s evidence policy, whichever is shorter.
Neither is a substitute for the watchfire’s own evidence ledger.

### 7.4 S13 artifacts

S13 copies, but does not rewrite, the helper output into
`reports/hive-cease/`:

- `manifest.json` — schema, commit, helper version/hash, unit hash, approval
  IDs/hashes, target descriptor, environment, no secrets;
- `port-close-receipt.json` — the helper receipt;
- `port-close-reopen.json` — the reopen receipt, if run;
- `port-close-cleanup.json` — the cleanup receipt;
- `probes.jsonl` — caller-side and helper-side pre/post probes;
- `hive-cease.json` — the synthetic Hive cease request/receipt, token redacted;
- `audit.jsonl` plus `audit.sha256` — the run’s audit records returned by the
  helper (not a read of the root-only log);
- `report.json` — pass/fail summary and metrics;
- `README.md` — method, results, limitations, reproduction;
- `SHA256SUMS`.

## 8. Failure handling, rollback, cleanup, and uninstall

### 8.1 Failure rules

| Failure | Behaviour |
| --- | --- |
| UID/token/approval invalid or expired | refuse before creating a cell; audit refusal; no listener |
| Target/namespace check fails | refuse; no fallback port or host namespace |
| Pre-probe fails | destroy cell; `failed`; no close claim |
| Close step fails | attempt teardown; `failed` or `partial`; never report `closed` |
| Post-probe fails | `failed`; destroy cell; S13 reports failure |
| Audit/receipt write fails | `failed`; do not return success |
| Caller disconnects after close is accepted | helper completes close, stores receipt, cleans up at the end of the reopen window (or immediately if no reopen is requested); replay returns the receipt |
| Helper crash or systemd stop | cell namespace is destroyed with the process; no host rule exists; startup marks unfinished runs `unknown` for human reconciliation |
| Timeout | destroy cell; `failed`; no automatic retry |

A failed close is reported to S13 and the human. It is not retried silently and
not converted into a success because a later probe happened to fail closed.

### 8.2 Rollback and reopen

Because the target is a disposable namespace with no host rule, there is no
host state to roll back. Within the run, the helper keeps the cell alive for a
30-second `reopen_window` after close so S13 can call `reopen_test_flow`:

- reopen restarts the fixed listener and verifies a new connection and echo;
- reopen does not create a host rule or a persistent route;
- after reopen, S13 records the result and calls `cleanup_test_flow`;
- if reopen is not requested, the helper destroys the cell at
  `cleanup_due_at`;
- reopen after cleanup returns `410 gone`.

Reopen is a lab reversibility check, not a production restore. S13 never
auto-resumes Hive.

### 8.3 Cleanup

Cleanup closes the listener, all bridge and target sockets, all child
processes, and the cell namespace. It removes the runtime socket for the run
and clears the active-run record. It writes a cleanup receipt and audit line.
It does not touch the host network namespace or any Hive/GUARD path.

### 8.4 Uninstall (documented, not executed by this design)

```bash
sudo systemctl disable --now watchfire-portclose.service
sudo rm -f /etc/systemd/system/watchfire-portclose.service
sudo rm -rf /usr/local/libexec/watchfire-portclose
sudo rm -rf /etc/watchfire-portclose
sudo rm -rf /var/lib/watchfire-portclose
sudo rm -rf /var/log/watchfire-portclose
sudo userdel watchfire-portclose 2>/dev/null || true
sudo groupdel watchfire-portclose 2>/dev/null || true
sudo userdel watchfire-lab 2>/dev/null || true
sudo systemctl daemon-reload
```

Post-uninstall checks: unit not found/inactive; no `portclose` process; no
`portclose.sock`/`flow.sock`; no cell namespace; no `hs13` rule in the host
`nft` ruleset. A host rule would be a defect, not an expected cleanup step.

## 9. Claim boundary

A passing D4 run proves only that:

- one helper-owned listener on `127.0.0.1:49153` inside a disposable network
  namespace stopped accepting new connections;
- new connections were refused (or timed out) within the recorded bound;
- three synthetic established flows were torn down within the recorded bound;
- no post-close application byte was echoed;
- the cell had only loopback and was destroyed;
- the receipt and audit hashes verify;
- the caller used a per-run human approval and a fixed target.

It does **not** prove:

- that the host firewall, kernel, or network stack is safe;
- that a production service was contained;
- that Hive’s cease applied, that a real session stopped, or that GUARD was
  involved;
- that a peer is benign or malicious;
- that detection, alignment, or general hostile-intent classification works;
- that the watchfire can resist a root/kernel compromise or a compromised
  helper.

The helper is a **lab actuator**, not a kernel/network boundary and not
production containment. S13 must repeat this boundary in its report. The
watchfire’s independent judge requirement is unchanged: the helper’s receipt is
evidence, not a verdict, and no harness controller’s self-report is trusted.

## 10. Implementation acceptance criteria (future work, not this session)

The helper may be implemented only after this record is approved. Its gate must
include:

1. unit tests for exact-UID enforcement, approval expiry/reuse/mismatch,
   unknown-field rejection, idempotency conflict, and no arbitrary
   port/address/path/command;
2. a namespace test proving the cell is not the host namespace, has only `lo`,
   and has no route to the host;
3. a pre/post probe test proving new-connection refusal and established-flow
   teardown bounds;
4. a receipt/audit test proving canonical hashes, hash-chain verification, no
   raw token, and no payload;
5. a rollback/cleanup test proving reopen works inside the window and cleanup
   leaves no cell, socket, process, or host rule;
6. a capability probe proving the preferred unprivileged user+net namespace
   path works, or a recorded operator fallback approval for bounded root;
7. a systemd hardening check (`systemd-analyze security`) and an uninstall
   check in a disposable lab VM;
8. an S13 dry-run with a fake Hive control and a fake helper, followed by the
   live gate only with both human approvals.

Implementation is a separate task and must satisfy these criteria. This record
alone installs nothing.

## 11. Approval record

This record was approved on **2026-10-29**:

- [x] Option B, not Option A or C;
- [x] the fixed `127.0.0.1:49153/tcp` disposable-namespace target;
- [x] the three-layer “closed” semantics, including established-flow teardown;
- [x] preferred non-root user+net namespace path; bounded root fallback only
      with explicit opt-in;
- [x] the per-run human approval/token and `watchfire-lab` UID;
- [x] the receipt, audit, pre/post probe, and hash requirements;
- [x] the 30-second reopen window, cleanup, failure, and uninstall rules;
- [x] the claim boundary: lab actuator, not a kernel/network boundary or
      production containment.

Helper implementation is authorized as a separate task. S13 remains blocked on
that implementation and its lab prerequisites. This record alone does not
authorize an installation or a live Hive call; push/tag/merge still need their
own approval.
