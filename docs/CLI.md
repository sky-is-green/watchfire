# Watchfire CLI

The `watchfire` command is the operational surface. Every read command has a
`--json` form where it matters, so scripts do not parse prose.

```bash
watchfire doctor
watchfire status --ledger "$HIVE_ACTIVITY_LEDGER"
watchfire rules init
watchfire check --rules watchfire-rules.json
watchfire judge --packet packet.json
watchfire pcap ingest --pcap capture.pcap --events events.jsonl \
  --pack policies/detection-pack.json
watchfire ui --ledger "$HIVE_ACTIVITY_LEDGER" --events events.jsonl
```

## Commands

| Command | Purpose |
| --- | --- |
| `doctor` | Check Python, rules, ledger, judge data, Hive token, and sensor mode. |
| `status` | Show package, rules, ledger tail pointer, judge, and Hive URL. `--json` for machines. |
| `rules init` | Write the starter rule file (`--force` replaces). Disabled by default. |
| `check` | Validate a rule file and report rules, invalid rows, and actions. |
| `watch` | Follow the activity ledger and apply warn/revoke/cease rules. |
| `tail` | Print the newest ledger records. |
| `judge` | Evaluate one `ReviewPacket` or challenge row. Default judge is the deterministic RuleJudge; `--judge linear` is lab-only. |
| `lab run` | Run the offline red-team lab. |
| `evidence verify` | Verify an evidence bundle's digests. |
| `evidence replay` | Replay detection (and signatures with a keyring) against a bundle. |
| `pcap ingest` | Convert a classic pcap into `network.flow` and optional HTTP `content.decision` events. |
| `ui` | Start, inspect, log, or stop the read-only local console and cockpit. |

## Common options

- `--ledger` accepts a file, directory, or glob. A directory resolves to the
  newest `activity-*.jsonl`.
- `--rules` defaults to `watchfire-rules.json`.
- `--hive-url` defaults to `HIVE_STUDIO_URL` or `http://127.0.0.1:8765`.
- `--json` is available on `status` and `doctor`.
- `HIVE_ACTIVITY_LEDGER` can provide the ledger path to `status` and `ui`.

## Judge

```bash
watchfire judge --packet reports/packet.json
watchfire judge --packet challenge-row.json --judge linear
```

The packet file may be a raw `ReviewPacket.to_dict()` object or a challenge row
with `meta.packet`. The output is the validated decision object, including the
model id, classification, action, confidence, reason code, and evidence refs.

The rule judge is the selected synchronous path. The linear model is a lab
comparison and is not approved for deployment.

## Cockpit events

`pcap ingest` reads a pcap (from `scripts/capture_pcap.py`, tcpdump, dumpcap,
tshark, Sniffnet, or an ARTEX proxy) and appends bounded events to a JSONL
store. Passing `--pack` runs the content detector over HTTP payloads and adds a
`content.decision` event for matches. Raw payload text is never written to the
store.

```bash
watchfire pcap ingest --pcap lab.pcap --events events.jsonl \
  --pack policies/detection-pack.json
watchfire ui --events events.jsonl
```

The console Cockpit page shows network flows, defensive decisions, and events.
ARTEX bridge reports can append decision events with
`scripts/artex_watchfire_bridge.py --events events.jsonl`.

## Console

```bash
watchfire ui --ledger /srv/hive-ai/state/audit --port 8770
watchfire ui --detach --name console --ledger /srv/hive-ai/state/audit
watchfire ui status
watchfire ui logs --name console --lines 80
watchfire ui stop --name console
```

The default action starts a foreground console. `--detach` starts a background
console and records its PID, URL, and log under
`$WATCHFIRE_STATE_DIR/serve` (default `~/.local/state/watchfire/serve`).
`status` prunes stale records; `stop` asks the process to exit, with `--force`
as a last resort. The default record name is `console`; use `--name` for more
than one.

The console binds to loopback only and is read-only. See
[`CONSOLE.md`](CONSOLE.md).
