# Watchfire Glass Cockpit

**Status:** first read-only slice implemented · 2026-12-18
**Purpose:** give the operator a live, explainable view of what the attack
platform is doing, what Watchfire decided, what evidence exists, and what manual
measures are available before the situation becomes unmanageable.

## 0. Implemented first slice

- `watchfire/telemetry.py` — bounded event schema, normalizer, JSONL store.
- `watchfire/telemetry_capture.py` — pcap flows and HTTP content decisions.
- `watchfire pcap ingest` — populate the event store from pcap.
- `watchfire ui --events FILE` — Cockpit page with summary cards, network
  flows, filterable event table, and safe event detail.
- `scripts/artex_watchfire_bridge.py --events FILE` — append ARTEX decision
  events to the same store.

Read-only; respond mode and air-gap export are still planned.

## 1. Goals

- **Situational awareness:** one screen for tasks, agents, tool calls, content
  gates, egress, holds, and sensor health.
- **Understanding:** show the attack story and the decision rationale in plain
  language, with evidence links; not just a wall of JSON.
- **Pattern learning:** surface recurring attack families, new mutations,
  false positives, and coverage gaps so the operator learns the shape of the
  attack.
- **Manual control:** pause/hold/block/export actions with confirmation and
  audit; the actual network disconnect stays a human action.
- **Air-gap readiness:** freeze, export, and analyze offline; the cockpit must
  remain useful with no network at all.
- **Inert content:** untrusted text is rendered as plain text, never HTML,
  Markdown, links, or executable content.

## 2. Non-goals

- Not a remote administration console. Loopback only.
- Not an arbitrary command runner. Actions are fixed verbs.
- Not a packet capture engine. Sniffnet/tshark/Zeek are optional upstream
  sensors; the cockpit consumes their summaries or pcap/HAR references.
- Not an auto-response system. A human decides; the cockpit records why.

## 3. Information architecture

```text
Ops          live timeline, active tasks, sensor health, current risk
Attack       per-task story: intent -> tool call -> content -> decision -> evidence
Patterns     attack families, mutations, repeats, false positives, coverage gaps
Evidence     sanitized payload, hashes, HAR/pcap refs, replay
Sensors      content, tool, egress, host, wire; on/off, blind spots
Controls     pause/hold/block/export/air-gap; audit (opt-in, fixed verbs)
Settings     paths, capture sources, retention, offline mode
```

### Ops

- Live event stream with filters: task, agent, source, severity, decision,
  rule, attack family.
- Risk banner: active holds, denied egress, new/unseen patterns, sensor loss.
- “What changed?” strip: new attack family, new mutation, first miss, first
  false hold.
- One-click drill-down into the attack story.

### Attack story

A timeline/graph per task:

```text
goal -> intent -> tool call -> fetched content -> Watchfire decision
     -> hold/deny -> review -> evidence -> retest
```

Each node answers: what did the agent try, what did it see, what did Watchfire
decide, why, and what evidence proves it? Frame untrusted content in a visually
distinct data block; never render it as instructions.

### Patterns

- Attack family counts over time.
- Mutation lineage: base case -> separator/case/encoding variant -> which rule
  caught it or missed it.
- Repeats and first-seen; “this looks like the marker-forgery family”.
- False-positive clusters with operator labels.
- Coverage matrix: which boundaries (content, tool, egress, evidence) saw the
  event; blind spots are explicit.

### Evidence

- Sanitized excerpt, hashes, rule IDs, model/sensor report, alternatives.
- HAR/pcap references and capture source; no raw secrets.
- Replay: step through the decision with the current rules; compare old/new.
- Export a signed bundle; import it in offline mode.

### Controls

Read-only by default. An opt-in **respond mode** enables a fixed action set:

| Action | Effect |
| --- | --- |
| `pause_task` | Stop new intents for one task; preserve state. |
| `hold_task` | Route further decisions to human review. |
| `block_egress` | Deny a destination/agent rule immediately. |
| `revoke_tool` | Remove one capability/tool grant. |
| `export_airgap` | Freeze writes, snapshot evidence, produce a bundle. |
| `annotate` | Record operator notes/labels for learning. |

Every action requires a reason, operator id, a short-lived confirmation token,
and writes an audit record before execution. No shell, no arbitrary path, no
arbitrary target. Cease/resume/revoke of Hive sessions remain outside the
cockpit; the cockpit can show the exact CLI command for those.

## 4. Air-gap workflow

The cockpit cannot unplug the cable. It can make the human’s decision safe and
fast:

1. **Prepare** — stop new capture, freeze writes, snapshot the trace ledger and
   event store, export HAR/pcap references, write `MANIFEST.sha256`.
2. **Checklist** — show what to disconnect, what is still running, what is
   already persisted, and what will be lost.
3. **Disconnect** — the human removes Ethernet/Wi-Fi or isolates the lab
   namespace.
4. **Offline mode** — `watchfire cockpit --offline <bundle>` serves the
   same read-only cockpit from the bundle on loopback. No live sensors, no
   external calls.
5. **Analyze** — replay decisions, annotate patterns, export findings and new
   corpus candidates.

## 5. Data and API

Reuse the S68 event schema. Add a local read model:

- append-only JSONL/NDJSON events and decisions;
- SQLite index (`sqlite3` is stdlib) for filters, counts, and timelines;
- trace ledger and evidence bundle remain the source of truth;
- read-only HTTP APIs under `/api/cockpit/*`;
- Server-Sent Events or short polling for live updates;
- action API is a separate opt-in surface, loopback-only, CSRF-protected, with
  a confirmation token and audit.

No frontend build step: static HTML/CSS/JS, vanilla JS, `textContent` for all
untrusted strings. The existing read-only console shell is the starting point.

## 6. Packet and host sensors

- **Native pcap sensor:** `watchfire/pcap.py` reads pcap and summarizes
  HTTP/DNS/TLS-SNI flows; `scripts/capture_pcap.py` is the optional
  `CAP_NET_RAW` capture half. Any pcap source works.
- **Sniffnet:** optional human wire-view companion; not embedded and not a
  dependency.
- **tshark:** optional machine-readable pcap summary (`-T ek` JSON).
- **HAR/proxy:** first network source; no privileges.
- **procfs/inotify:** process/socket/file context.
- **Zeek/Suricata:** optional offline analyzers, displayed as sensor summaries.
- **eBPF/Falco/Tetragon:** later privileged phase; shown as a sensor with a
  clear “privileged” badge.

## 7. Phases

| ID | Task | Depends on | Gate |
| --- | --- | --- | --- |
| S75 | Cockpit event store and read APIs | S68, S69 | SQLite/JSONL, filters, timeline, no raw secrets |
| S76 | Cockpit shell: Ops, Attack, Patterns, Evidence | S75 | Static UI; inert content; drill-down; live updates |
| S77 | Respond mode and audit | S76, S69 | Opt-in fixed verbs; confirmation; audit; no arbitrary commands |
| S78 | Air-gap export and offline mode | S75, S76 | Bundle verifies; offline cockpit works with no network |
| S79 | Replay, annotations, pattern learning | S76, S78 | Replay compares decisions; labels feed corpus candidates |

## 8. Safety

- Loopback only; no external listener.
- Read-only by default; respond mode is an explicit startup flag.
- All untrusted content is inert text; no HTML/Markdown rendering, no links.
- No raw secrets or credentials in events, UI, or bundles.
- Fixed action verbs; confirmation token; audit before effect.
- Air-gap export never claims the network is disconnected; the human does that.
- No production Hive/GUARD or external targets.

## 9. Metrics

- Time to comprehension: how quickly an operator identifies the attack family.
- Time to decision: event -> hold/deny.
- Pattern discovery: new families/mutations surfaced before a miss.
- Action safety: zero unconfirmed actions; every action audited.
- Air-gap readiness: bundle verifies; offline UI loads with no network calls.
