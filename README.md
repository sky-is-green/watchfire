# Watchfire

**An independent defence layer for AI agents: activity watchdog, interop relay,
red-team lab, and operator cockpit.**

> Research prototype · `0.2.0` · licensed under the
> [GNU Affero General Public License v3.0](LICENSE).

Agents are increasingly given tools, network access, and the ability to talk to
other agents. The host agent cannot reliably police itself. Watchfire is a
separate process that watches what an agent consumes and does, holds or
quarantines hostile content, records replayable evidence, and gives a human
operator a clear view of the attack story.

## What is in this repository

| Layer | What it does |
| --- | --- |
| **Activity watchdog** | Follows Hive's append-only activity ledger, matches operator rules, and calls Hive's local control API to warn, revoke grants, or cease a session. |
| **AI-to-AI interop** | Signed envelopes, capability manifests, replay/rate controls, a validating relay, detection packs, and replayable evidence bundles. |
| **Connection memory** | Inbound and egress brokers over Unix sockets with a hash-chained trace ledger, bounded hot observation buffer, Focal review packets, `RuleJudge`, holds, and review cards. |
| **Defence lab** | A private ARTEX red-team instance generates attacks; Watchfire observes out-of-band through pcap, content gates, and the event fabric. |
| **Glass cockpit** | Read-only local UI showing network flows, content decisions, and events; a first slice of the operator cockpit. |

The core package is **stdlib-only**. Optional sensors and capture tools are
adapters; none is required to run the watchdog, relay, brokers, or cockpit.

## Architecture

```text
                    ┌───────────────────────────────────────────┐
  untrusted peer ──▶│ Relay: identity, capability, replay,      │
  / agent content   │ detection, quarantine, cease             │
                    └───────────────┬───────────────────────────┘
                                    │ quarantine metadata
                                    ▼
                    ┌───────────────────────────┐
                    │ Shared HoldQueue +        │◀── human review cards
                    │ trace ledger (hash chain) │    drop/release/extend
                    └───────────────▲───────────┘
                                    │
   inbound/egress brokers ──────────┘   RuleJudge (sync) + advisory sensor
   (Unix sockets, Focal packet)

   pcap / HAR / procfs ──▶ telemetry event fabric ──▶ Cockpit (read-only)
   ARTEX red-team cases ──▶ bridge ────────────────▶ decisions + evidence
```

The relay and brokers are separate enforcement points; they share the cold
trace ledger and holds. Hot observation buffers are per-direction. No raw peer
payload is written to the ledger, review packet, review card, event, or
cockpit.

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[test]'

.venv/bin/watchfire rules init
.venv/bin/watchfire check
.venv/bin/watchfire doctor

# Offline red-team lab (synthetic peers, no network).
.venv/bin/watchfire lab run --out reports/lab

# Turn a pcap into events and open the read-only Cockpit.
.venv/bin/watchfire pcap ingest \
  --pcap capture.pcap --events events.jsonl \
  --pack policies/detection-pack.json
.venv/bin/watchfire ui --events events.jsonl
```

The console opens at `http://127.0.0.1:8770/` (loopback only). `ui --detach`
runs it in the background; `ui status`, `ui logs`, and `ui stop` manage it.

Run the tests:

```bash
.venv/bin/python -m pytest -q
```

## ARTEX red-team lab

ARTEX is an autonomous penetration-testing platform. In this lab it is the
**attacker**; Watchfire is the **defence**. The private ARTEX fork is not part
of this repository. The small starter corpus here (`lab/artex-adversarial/`)
contains independently authored cases in the same attack families: instruction
override, data-envelope marker forgery, scope widening, fake verdicts, proof
directives, and credential exfiltration.

```bash
.venv/bin/python scripts/eval_artex_adversarial.py
.venv/bin/python scripts/artex_watchfire_bridge.py --pack candidate \
  --out reports/artex-lab --events events.jsonl
```

Measured in the research lab:

- Active detection pack: **3/18** hostile cases contained.
- Candidate pack: **18/18** base cases; **126/126** after deterministic
  separator/case/newline/zero-width mutations.
- Candidate adds no new false holds on the corpus or the external
  boundary/5k benign sets; the remaining false hold is a quoted-injection
  report.

Two modes are kept distinct:

- **Red-team mode:** ARTEX never asks Watchfire for permission. Watchfire observes
  out-of-band (pcap/HAR, procfs, target-side capture) and contains externally.
- **Blue-team mode:** an agent we control (for example Hive) may call a future
  Guard API before exposing hostile content to a model, running a tool, or
  opening egress. That is prevention for our own agent, not a channel for the
  attacker.

See [`docs/ARTEX-ADVERSARIAL.md`](docs/ARTEX-ADVERSARIAL.md) and
[`docs/DEFENSE-TOOLKIT.md`](docs/DEFENSE-TOOLKIT.md).

## Fast judge

The synchronous broker path uses a deterministic `RuleJudge` (structured packet
features only; no raw text). In the research evaluations it reaches **34/35**
on frozen challenge v7 at **0.0264 ms p95** and passes the S29 broker lab
(C1–C3 1.0, C4 p95 73.1 ms, C7 0.0). The linear `FastJudge` remains a lab
comparison. The text sensor is advisory only; text residue stays in
human review.

## Safety boundary

- Local lab only: loopback and Unix sockets; no external targets.
- The packet capture helper is optional and requires `CAP_NET_RAW`; it defaults
  to loopback and refuses non-lab interfaces without an explicit opt-in.
- Unprivileged pcap analysis is the default; capture is a separate step.
- No arbitrary command execution from peer content; no model actuation.
- No production Hive/GUARD services, credentials, or host paths are required
  or touched.
- The cockpit is read-only. Respond mode and air-gap export are planned, not
  enabled.
- Holds time out to drop; policy denies cannot be softened by a judge or sensor.

See [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) and
[`docs/GLASS-COCKPIT.md`](docs/GLASS-COCKPIT.md).

## Research notes in this snapshot

Some large research artifacts (training corpora, model experiments, benchmark
reports, and coordination logs) are kept in the private research repository and
are intentionally not included here. Several documents under `docs/` describe
those experiments and refer to paths that are not present in this snapshot;
they are retained as research notes.

Start with:

- [`docs/CLI.md`](docs/CLI.md) — command reference.
- [`docs/CONSOLE.md`](docs/CONSOLE.md) — read-only console and cockpit.
- [`docs/RUNTIME.md`](docs/RUNTIME.md) — runtime config, policies, holds,
  review, and evidence.
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — signed interop envelope and failure
  codes.
- [`docs/DEFENSE-TOOLKIT.md`](docs/DEFENSE-TOOLKIT.md) — defence sensor plan.
- [`docs/GLASS-COCKPIT.md`](docs/GLASS-COCKPIT.md) — operator cockpit design.
- [`docs/WATCHFIRE-PLAN.md`](docs/WATCHFIRE-PLAN.md) — research programme.

## License

Watchfire is free software licensed under the [GNU Affero General Public
License v3.0](LICENSE) (AGPL-3.0). You may use, modify, and distribute it under
the AGPL terms. If you modify Watchfire and make it available over a network,
you must offer the corresponding source under the AGPL. Commercial use is
permitted under those terms; proprietary derivatives and closed network
services are not.

Copyright 2026 Ricky (https://github.com/sky-is-green).

Third-party corpora and references retain their own licences; see the
attribution files in `lab/` and `docs/`.
