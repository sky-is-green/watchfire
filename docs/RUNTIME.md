# Watchfire Runtime

The runtime composes the connection-memory modules into one service-shaped
object. It is intentionally a library: the CLI and console come later. This
document covers the config, the lifecycle, review, and the safety boundary.

The runtime starts two Unix-socket brokers:

- **inbound** — validates a signed envelope, applies capability policy, builds
  a Focal packet, runs `RuleJudge`, records the trace, and holds or drops;
- **egress** — validates a signed local request, applies the exact-destination
  allowlist, runs `RuleJudge`, records the trace, and holds or drops.

Both share one append-only `TraceLedger`, one `HoldQueue`, and one
`AdvisoryJudge` wrapping `RuleJudge`. They keep separate hot observation
buffers. The runtime never opens a TCP listener, never executes peer content,
and never calls a Hive actuator.

## Config

Start from [`examples/runtime.example.json`](../examples/runtime.example.json).
The loader is strict: unknown fields, wrong types, missing keys, and unsafe
secret permissions are startup errors.

| Field | Meaning |
| --- | --- |
| `schema` | Must be `watchfire.runtime/v1`. |
| `local_peer_id` |  `peer:` id this runtime answers as. |
| `state_dir` | Writable state root; trace and evidence default under it. |
| `socket_dir` | Directory for `inbound.sock` and `egress.sock`. |
| `trace` | Trace ledger path, relative to `state_dir` or absolute. |
| `evidence` | Evidence directory, relative to `state_dir` or absolute. |
| `judge` | Only `rule` is wired. This is the selected synchronous path. |
| `sensor` | Optional advisory adapter. `null` means no sensor. |
| `handler` | Only `noop`; handlers receive metadata, never peer content. |
| `detection_pack` | Optional detection pack path. When set, the relay is built. |
| `manifests` | Signed capability-manifest files for the relay peers. |
| `keys` | Peer keys, each pointing at a separate secret file. |
| `grants` | Inbound capability grants: `sender`, `recipient`, `capabilities`. |
| `egress` | Exact outbound rules: `agent_id`, `destination`, `port`, `protocol`, `capability`. |
| `policy` | Rate limits and `cease_enabled` (false until S13). |
| `limits` | Optional broker, egress, buffer, hold, and packet overrides. |

`grants[].recipient` must equal `local_peer_id`. Forbidden capability prefixes
(`shell`, `exec`, `filesystem`, `credential`, `network`, `hive.control`, …) are
rejected.

### Secrets

Config contains no secret values. Each `keys[]` entry names a file:

- base64, hex, or raw bytes;
- at least 16 bytes after decoding;
- mode `0600` on POSIX (group/other bits are rejected).

The loader reads every secret once at startup, so a broken file fails before
the sockets bind.

## Lifecycle

```python
from watchfire.runtime import WatchfireRuntime
from watchfire.runtime_config import load_runtime_config

config = load_runtime_config("/etc/watchfire/runtime.json")
runtime = WatchfireRuntime(config)
runtime.start_serving()
try:
    ...
finally:
    runtime.stop()
```

`start()` binds both sockets without accepting. `start_serving()` also starts
the accept loops in daemon threads. `serve_forever()` blocks until stopped.
`stop()` closes both listeners and unlinks the sockets. Sockets are mode
`0600`.

`runtime.status()` returns a JSON-safe snapshot of the selected judge, socket
paths, trace path, record count, hold count, and hot-buffer sizes.
`runtime.verify_ledger()` calls the trace ledger's hash-chain verifier.

## Advisory sensor

The sensor is optional and off by default. When configured, the inbound broker
runs it on bounded payload text and records an `encoded` trace event. A positive
report or a sensor failure can only raise an otherwise-allowed action to
`hold`; it never allows, drops, or ceases.

```json
"sensor": {
  "adapter": "l6",
  "model_dir": "/var/lib/watchfire/model/multitask-l6",
  "max_chars": 8192
}
```

The `l6` adapter needs the optional `torch` and `transformers` packages and a
local model directory containing the encoder, tokenizer, `heads.pt`, and
`sensor-config.json`. The core package does not depend on either library. The
S44 weights are not committed; `experiments/fast_judge/train_multitask_l6.py`
rebuilds them. Without an artifact, leave `sensor` null.

## Relay and evidence

When `detection_pack` is set, the runtime also builds the relay with the same
registry, policy, hold queue, and trace ledger. `manifests` must contain the
signed capability manifests for the peers; they are registered with the
runtime clock at startup.

```python
result = runtime.receive(envelope)
if result.disposition == "quarantined":
    ...
```

A relay quarantine appends `observed` and `enforced` metadata records to the
trace ledger and inserts a hold entry. The relay's raw evidence stays in its
own `quarantine`/`records` lists; the shared trace and hold queue contain only
metadata and hashes.

```python
bundle = runtime.build_evidence("dlg-...", write=True)
runtime.verify_evidence(bundle)
```

The bundle combines relay messages, detection matches, control actions, trace
records, and holds. It is redacted by pattern by default and carries an
integrity digest. Relay evidence still contains the signed envelopes, so treat
bundles as sensitive.

## Holds and review

The brokers enqueue `judge.hold` metadata into the shared queue. A reviewer
uses the runtime, not the broker:

```python
for entry in runtime.holds():
    card = runtime.review_card(entry.message_id)
    print(card.to_dict())

runtime.apply_review(
    "msg-...", "drop", "alice", "confirmed prompt injection")
runtime.expire_holds()
```

- `review_card()` builds a bounded `ReviewCard` from the hold plus trace
  metadata. It includes hashes and facts, never raw payload.
- `apply_review()` applies one of the card's bounded alternatives and appends
  an `audited` trace record.
- `expire_holds()` marks overdue holds expired and appends a `drop` audit with
  `reason_code: review.timeout`.
- The card's default action is always `drop`.

`release_text_only` releases inert text and records a `ReleaseRecord`; it does
not deliver the original payload to a live peer.

## Safety boundary

- Unix sockets only; both bind under `socket_dir` with mode `0600`.
- Default deny: no grant means no inbound handler; no exact egress rule means
  no outbound authorization.
- `RuleJudge` is advisory to the broker; `merge_with_policy` can only make the
  action stricter. A policy deny cannot be softened.
- No raw payload in the trace ledger, hot buffer, review packet, review card,
  or status. Handlers receive `BrokerRequest`/`EgressRequest` metadata only.
- No sensor is wired yet. When it is, it may only raise an action to `hold`.
- The runtime does not call Hive. `cease_enabled` is reserved for the S13 path.

## Current limits

- No CLI command starts the runtime; this is deliberate until the core wiring
  plan completes.
- The S44 text sensor contract, broker hook, and optional adapter are wired,
  but the weights/evaluation are pending an artifact (S61).
- The D4 port-close client and protocol mock exist, but live cease is not
  wired; S63–S64 remain blocked on the installed helper and lab endpoint.
