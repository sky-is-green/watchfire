# Watchfire Console

A local, read-only view of the watchdog. It reuses the Hive console shape:
static HTML/CSS/JS, a dark rail, cards, and tables, served by the Python
standard library.

```bash
watchfire ui --ledger /srv/hive-ai/state/audit --rules watchfire-rules.json
```

The default is `http://127.0.0.1:8770/`. The server refuses non-loopback binds.

## Lifecycle

```bash
watchfire ui --detach --name console
watchfire ui status
watchfire ui logs --name console
watchfire ui stop --name console
```

`--detach` starts the same server in a background process and writes a JSON
record plus a log under `$WATCHFIRE_STATE_DIR/serve/` (default
`~/.local/state/watchfire/serve/`). The record is advisory: `status`
re-checks the PID and command line and prunes a stale record. `stop` sends
SIGTERM and removes the record; `--force` escalates only after the timeout.
Use `--port 0` to let the OS choose a port, or `--name` to keep more than one
console record.

The console still has no action endpoints; the lifecycle commands only manage
the viewer process.

## Pages

| Page | Shows |
| --- | --- |
| Overview | Package, rules, ledger state, judge, sensor mode, last event. |
| Cockpit | Network flows, content decisions, events, and event detail. |
| Activity | Newest activity ledger records. |
| Rules | Loaded rules, actions, matches, and invalid rows. |
| Judge | Selected judge, linear lab status, text-sensor mode. |
| Holds | Hold-queue state; the current queue is in-memory. |
| Evidence | Evidence bundle entry point; verify/replay stay in the CLI. |
| Sensor | Advisory text-sensor mode and the human-review fallback. |
| Settings | Resolved rules, ledger, Hive URL, and console root. |

## API

The console uses the same data as the CLI:

- `/api/health`
- `/api/status`
- `/api/ledger?limit=100`
- `/api/rules`
- `/api/judge`
- `/api/holds`
- `/api/evidence`
- `/api/sensor`
- `/api/config`
- `/api/cockpit/events?limit=200&source=&kind=&severity=&decision=`
- `/api/cockpit/summary`

Point the console at an event store with `--events FILE` (or
`WATCHFIRE_EVENTS`). The Cockpit page renders untrusted fields with
`textContent`; it never injects HTML.

There are no action endpoints. Cease, resume, revoke, judge evaluation, and
evidence replay stay in the CLI so the console cannot become an actuator.

## Security

- Binds to `127.0.0.1`, `::1`, or `localhost`; other hosts are rejected.
- Serves local static files only; no external assets or CDN.
- Read-only JSON; no mutation verbs.
- Does not start Hive, a broker listener, or a model.
- Activity records are local and may be sensitive; do not expose the port.
