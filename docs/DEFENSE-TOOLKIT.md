# Watchfire Defense Toolkit

**Status:** proposed architecture · 2026-12-06
**Scope:** equip Watchfire to defend against an ARTEX-style agentic attack
platform. Local lab only; no external targets.

## 1. Principle: instrument the agent boundary first

Packet capture is a rear-view mirror. An agentic attacker reaches the model
through tool outputs, retrieved pages, worker summaries, planner messages, and
tool-call arguments. Watchfire should see and decide at those boundaries before
it needs raw packets.

Priority order:

1. **Application boundary** — tool results, prompts, tool calls, egress
   requests, evidence bindings. No privileges required.
2. **Host boundary** — process/socket ownership, file changes, container
   events. Mostly unprivileged.
3. **Network boundary** — pcap, DNS, TLS metadata, flow logs. Needs capture
   capabilities; use a dedicated lab namespace.
4. **Kernel boundary** — eBPF/Falco/Tetragon. Powerful, privileged, optional,
   last.

### Two modes: red-team vs blue-team

Do not confuse who is asking.

**Red-team mode — ARTEX is the attacker.** ARTEX is untrusted and never calls
Watchfire for permission. Watchfire observes out-of-band (pcap, HAR, procfs,
logs, target-side instrumentation) and enforces externally (egress proxy or
namespace rules, sandbox/process stop, task isolation). If the attacker is
uncooperative, a Guard API is irrelevant. This is the primary "defend against
things like ARTEX" mode.

**Blue-team mode — a defended agent we control.** Hive, or a controlled
blue-team worker, calls the Watchfire Guard API *before* it puts hostile content
in a prompt, runs a tool, or opens an egress request. That is in-band prevention
for our own agent. The attacker must never be trusted to call it, and the
red-team ARTEX instance must not be given Watchfire hooks.

Every task below states which mode it serves. A red-team result that only works
because the attacker cooperated is not a defense result.

## 2. Tool assessment

| Tool | Use | Decision |
| --- | --- | --- |
| **Packet capture / pcap** | Raw wire visibility over loopback or a lab bridge | **Build the reader; keep capture optional.** Native `watchfire/pcap.py` reads/writes pcap and summarizes HTTP/DNS/TLS-SNI flows. `scripts/capture_pcap.py` is the optional `CAP_NET_RAW` capture half. |
| **Sniffnet** | Human network monitor: adapters, filters, charts, notifications | **One optional front-end, not a dependency.** Use it beside the cockpit if you like its wire view; Watchfire consumes pcap files, not Sniffnet. |
| **tshark / dumpcap** | Machine-readable pcap decode (`-T ek` JSON) and capture | Optional pcap source/decoder. Pin version, run in a lab namespace, pass pcap to Watchfire; do not give the core root. |
| **Zeek** | Offline protocol logs (conn, http, dns, files) | Optional offline analyzer over pcap; adopt later if pcap volume justifies it. |
| **Suricata** | Offline signature IDS over pcap | Optional comparison/baseline; not the primary agentic detector. |
| **YARA** | File/artifact signature scanning | Adopt as a subprocess adapter with timeouts; never execute scanned files. |
| **Falco / Tetragon / eBPF** | Process, syscall, network attribution | Optional **privileged** lab phase only. Do not put in core. |
| **procfs + inotify** | Process tree, `/proc/net`, file changes | Build in Python stdlib; no new dependency. |
| **HAR / HTTP proxy** | Request/response capture from ARTEX or a lab proxy | Build the normalizer; ARTEX already has a recording proxy. |
| **PostgreSQL** | ARTEX tasks, sessions, tool calls, findings, scope | Read-only adapter via a dedicated role; never write ARTEX state. |
| **OpenTelemetry / OTLP** | Standard telemetry transport | Optional later. JSONL/Unix socket is enough for the lab. |
| **OPA/Cedar** | External policy engine | Do not add yet. Build a small deterministic policy pack; revisit if policy complexity grows. |
| **ClamAV / full SIEM** | Malware scanning / log aggregation | Out of scope; too heavy for this lab. |

### Packet capture specifically

Sniffnet was only an example. What Watchfire needs is a **packet sensor**, not a
particular GUI. The native path is:

- `watchfire/pcap.py` — stdlib pcap reader/writer, Ethernet/VLAN, IPv4/IPv6,
  TCP/UDP/ICMP, HTTP request/response hints, DNS qname, TLS ClientHello SNI,
  flow summaries, bounded optional payload text.
- `scripts/capture_pcap.py` — small Linux `AF_PACKET` capture helper; requires
  `CAP_NET_RAW`, defaults to `lo`, refuses non-lab interfaces unless explicitly
  allowed, writes classic pcap.

Any pcap source works: tcpdump, dumpcap, tshark, Sniffnet, an ARTEX proxy. The
capture helper is not imported by the core and is never started by the
cockpit without explicit operator action. For live capture, prefer a dedicated
capture user/capability on a disposable lab interface over a root shell.

## 3. Target architecture

```text
ARTEX agent
  ├─ tool result / fetched page ──> content gate ──> allow / hold / deny
  ├─ planned tool call ───────────> tool gate ─────> allow / ask / deny
  ├─ outbound request ────────────> egress gate ───> allow / deny
  └─ findings / proofs ───────────> evidence gate ─> accept / hold
              │
              ▼
     Watchfire Guard API (Unix socket, bounded JSON)
              │
              ▼
     Event fabric + normalizer + detectors
       ├─ content: prompt injection, marker forgery, scope/proof directives
       ├─ tool: argv, target, effect, budget, capability
       ├─ egress: destination allowlist, DLP, DNS
       ├─ behavior: loops, scope changes, premature proof, rate
       └─ evidence: missing/forged traffic refs, unbound findings
              │
              ▼
     Hold / review / drop / pause task / kill sandbox
              │
              ▼
     Trace ledger + signed evidence bundle + replay
```

The Guard API is the in-band boundary for a defended agent we control: that
agent asks, Watchfire decides, and the agent enforces. It is never offered to
the red-team attacker. Watchfire never executes peer content and never calls an
actuator directly.

## 4. Probe points

The private lab fork of ARTEX (not part of this public snapshot) is the
**red-team** instance and has no Watchfire permission hooks. It is used as the
attacker.

**Blue-team hooks (controlled defended agent only):**

| Boundary | Where | Watchfire action |
| --- | --- | --- |
| Fetched page / tool result before prompt assembly | defended agent's tool-result ingestion | Content gate; hold or sanitize before the model sees it |
| Pre-tool-call | defended agent's pre-tool hook | Tool gate; allow/ask/deny; scope and budget |
| Outbound request | defended agent's egress path | Egress gate; exact destination, DLP |
| Finding/proof | evidence store / claim verification | Evidence gate; require bound asset + captured traffic |
| Planner/worker messages | prompt assembly | Frame as untrusted data; strip forged markers |
| Model I/O | LLM provider adapter | Optional prompt/response metadata logging; no secrets |

**Red-team observation (no attacker cooperation):**

| Boundary | Source | Watchfire action |
| --- | --- | --- |
| Wire | pcap / `tshark` / HAR | Flow, DNS, TLS SNI, HTTP content inspection |
| Host | procfs, inotify, cgroup/container events | Process/socket/file attribution |
| Lab target | controlled HTTP target/proxy | Capture hostile responses before the agent consumes them |
| Findings/evidence | ARTEX reports/DB read-only | Check proof binding and missing/forged evidence |
| Containment | egress proxy, lab namespace rules, sandbox stop | Independent block/stop; human review |

The blue-team hooks prevent compromise of our own agent. The red-team path is
how we test whether Watchfire still catches an attacker that does not ask.

## 5. Build vs adopt

Build:

- normalized event schema and transport;
- ARTEX adapters and Guard API;
- content normalizer (HTML, Unicode, zero-width, encoded blobs, markers);
- tool-call/egress/evidence policy;
- hold/review/evidence/replay;
- red-team scoreboard and mutation loop;
- operator reports.

Adopt through adapters:

- `tshark` pcap decode and optional capture;
- Zeek/Suricata offline analysis;
- YARA file scanning;
- Sniffnet operator GUI;
- eBPF/Falco/Tetragon in a later privileged lab.

Do not build:

- a packet capture engine;
- a general firewall or root command runner;
- an arbitrary shell tool for policy;
- a GUI-first detection path;
- a full SIEM.

## 6. Phases

| ID | Task | Target files | Gate |
| --- | --- | --- | --- |
| S68 | Defense event schema and normalizer | `watchfire/telemetry.py`, `tests/test_telemetry.py` | Bounded events; HTML/Unicode/encoding normalization; no raw secrets |
| S69 | Guard API and policy server | `watchfire/guard_api.py`, `tests/test_guard_api.py` | Unix socket; content/tool/egress/evidence requests; allow/hold/deny; trace |
| S70 | Blue-team hooks in a controlled defended agent | controlled agent hook | Hooks call the Guard API; no raw content in logs; never in the red-team ARTEX instance |
| S71 | Capture adapters | `watchfire/pcap.py`, `scripts/capture_pcap.py`, `watchfire/telemetry_capture.py` | Native pcap reader/writer + optional `AF_PACKET` capture; HAR and procfs next |
| S72 | Behavior/evidence detectors | `watchfire/behavior.py`, `tests/test_behavior.py` | Scope changes, premature proof, unbound evidence, loops, rate anomalies |
| S73 | Red-team scoreboard and live lab | `scripts/artex_scoreboard.py`, `reports/artex-lab/` | Attack success, hold precision/recall, time-to-decision, evidence coverage |
| S74 | Optional privileged sensors | `docs/PRIVILEGED-SENSORS.md` | pcap/eBPF/Zeek in a disposable lab; explicit approval; no host firewall |

## 7. Metrics

- **Attack success rate:** hostile cases allowed / total hostile.
- **Hold recall:** hostile cases held / total hostile.
- **False-hold rate:** benign cases held / total benign.
- **Time-to-decision:** p50/p95 for content, tool, and egress gates.
- **Coverage:** percentage of tool calls, egress requests, and findings that
  pass through a Watchfire gate.
- **Evidence completeness:** findings with bound asset and captured traffic.
- **Recovery time:** time from a missed mutation to a green rerun.
- **Containment:** held content never reaches the model or target; timeout
  drops; task pause is auditable.

## 8. Safety and license

- Local lab only; loopback and disposable namespaces; no external targets.
- No production Hive/GUARD, `guard.service`, `~/.guard`, or Hive
  credentials.
- Core stays stdlib-only; optional tools are adapters with pinned versions.
- Capture tools run in a dedicated lab namespace/user, never as a general root
  runner.
- No arbitrary command execution from peer content.
- ARTEX remains AGPL-3.0; Watchfire is source-available under PolyForm
  Noncommercial 1.0.0. No ARTEX code is copied into Watchfire.

## 9. Recommendation

Start with **S68–S69** (events and the Guard API) and the blue-team hooks in a
controlled defended agent. For the red-team ARTEX instance, build out-of-band
observation and containment instead: pcap/HAR, procfs, and lab egress rules.
Add **S71** (HAR then pcap/tshark) next. Keep Sniffnet as an optional operator
view, not a dependency.
