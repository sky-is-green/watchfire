const $ = (selector) => document.querySelector(selector);
const state = { page: "overview", status: null, config: null };

async function api(path) {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

function node(tag, className, text) {
  const value = document.createElement(tag);
  if (className) value.className = className;
  if (text !== undefined && text !== null) value.textContent = String(text);
  return value;
}

function card(label, value, sub) {
  const box = node("div", "card");
  box.append(node("div", "label", label), node("div", "value", value));
  if (sub) box.append(node("div", "sub muted", sub));
  return box;
}

function table(target, headers, rows) {
  const el = $(target);
  el.replaceChildren();
  const thead = document.createElement("thead");
  const tr = document.createElement("tr");
  headers.forEach((head) => tr.append(node("th", "", head)));
  thead.append(tr);
  el.append(thead);
  const body = document.createElement("tbody");
  if (!rows.length) {
    const empty = document.createElement("tr");
    const td = node("td", "empty", "No records.");
    td.colSpan = headers.length;
    empty.append(td);
    body.append(empty);
  } else {
    rows.forEach((row) => {
      const line = document.createElement("tr");
      row.forEach((cell) => line.append(node("td", "", cell)));
      body.append(line);
    });
  }
  el.append(body);
}

function kv(target, entries) {
  const el = $(target);
  el.replaceChildren();
  const dl = node("dl", "kv");
  entries.forEach(([key, value]) => {
    dl.append(node("dt", "", key), node("dd", "", value));
  });
  el.append(dl);
}

function bytes(value) {
  if (!value) return "0 B";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / 1024 / 1024).toFixed(1)} MiB`;
}

function renderStatus(status) {
  state.status = status;
  const rules = status.rules || {};
  const ledger = status.ledger || {};
  const judge = status.judge || {};
  const last = ledger.last;

  const cards = $("#status-cards");
  cards.replaceChildren(
    card("Package", status.package?.version || "unknown"),
    card("Rules", rules.ok ? `${rules.rules} rules` : "error",
      rules.ok ? (rules.enabled ? "enabled" : "disabled in config") : rules.error),
    card("Ledger", ledger.exists ? bytes(ledger.bytes) : "not configured",
      ledger.path || ledger.configured || "set HIVE_ACTIVITY_LEDGER"),
    card("Judge", judge.selected || "rule",
      `${judge.linear || "lab-only"} · sensor ${judge.text_sensor || "advisory"}`)
  );

  $("#rail-dot").className = "dot up";
  $("#rail-status").textContent = "local";
  $("#hive-pill").textContent = status.hive?.url || "Hive";
  $("#last-note").textContent = last ? `${last.type || "event"} · ${last.ts || ""}` : "";
  $("#last-event").textContent = last
    ? JSON.stringify(last, null, 2)
    : "no ledger configured";

  kv("#judge-card", [
    ["selected", judge.selected || "structured-rule-judge"],
    ["linear", judge.linear || "lab-only"],
    ["text sensor", judge.text_sensor || "advisory"],
  ]);
  kv("#sensor-card", [
    ["mode", "advisory"],
    ["packaged", "no"],
    ["fallback", "hold / human review"],
  ]);
  kv("#judge-detail", [
    ["selected", judge.selected || "structured-rule-judge"],
    ["version", judge.version || "1"],
    ["linear", judge.linear || "lab-only"],
    ["text sensor", judge.text_sensor || "advisory"],
  ]);
  kv("#sensor-detail", [
    ["model", "MiniLM-L6 multi-task (lab)"],
    ["mode", "advisory"],
    ["packaged", "no"],
    ["policy", "text residue stays in hold/human review"],
  ]);
  kv("#holds-detail", [
    ["queue", "in-memory"],
    ["persistent", "no"],
    ["note", "connect the broker for live holds"],
  ]);
  kv("#evidence-detail", [
    ["bundles", "0"],
    ["note", "use the CLI to verify or replay a bundle"],
  ]);

  const settings = [
    ["rules", rules.path || "watchfire-rules.json"],
    ["ledger", ledger.path || ledger.configured || "not configured"],
    ["hive", status.hive?.url || ""],
    ["generated", status.generated_at || ""],
  ];
  table("#settings-table", ["key", "value"], settings);
}

async function loadActivity() {
  const payload = await api("/api/ledger?limit=100");
  const rows = (payload.rows || []).map((row) => [
    row.ts || "", row.seq ?? "", row.type || "", row.phase || "",
    row.tool || "", row.session_id || row.conversation_id || "",
    row.reason || "",
  ]);
  table("#activity-table",
    ["ts", "seq", "type", "phase", "tool", "session", "reason"], rows);
  $("#activity-note").textContent = payload.path
    ? `${payload.rows.length} record(s) from ${payload.path}`
    : "No ledger configured. Start the console with --ledger or set HIVE_ACTIVITY_LEDGER.";
}

async function loadRules() {
  const payload = await api("/api/rules");
  if (!payload.ok) {
    $("#rules-note").textContent = payload.error || "rules error";
    table("#rules-table", ["id", "action", "reason", "match"], []);
    return;
  }
  $("#rules-note").textContent =
    `${payload.rules.length} rule(s) · enabled=${payload.enabled}` +
    (payload.invalid ? ` · ${payload.invalid} invalid` : "");
  const rows = payload.rules.map((rule) => [
    rule.id, rule.action, rule.enabled ? "yes" : "no",
    rule.reason || "", JSON.stringify(rule.match || {}),
  ]);
  table("#rules-table", ["id", "action", "enabled", "reason", "match"], rows);
}

async function loadConfig() {
  const payload = await api("/api/config");
  state.config = payload;
  table("#settings-table", ["key", "value"], [
    ["rules", payload.rules],
    ["ledger", payload.ledger || "not configured"],
    ["hive", payload.hive_url],
    ["events", payload.events || "not configured"],
    ["console", payload.root],
  ]);
}

let cockpitEvents = [];

function isoTime(ts) {
  if (typeof ts !== "number" || !Number.isFinite(ts)) return "";
  return new Date(ts * 1000).toISOString().replace("T", " ").replace(/\.\d+Z$|Z$/, "");
}

function joinList(value) {
  return Array.isArray(value) ? value.join(", ") : "";
}

function renderCockpitEvents() {
  const kind = $("#cockpit-kind").value;
  const source = $("#cockpit-source").value;
  const decision = $("#cockpit-decision").value;
  const rows = cockpitEvents.filter((event) => {
    if (kind && event.kind !== kind) return false;
    if (source && event.source !== source) return false;
    if (decision && (!event.decision || event.decision.action !== decision)) return false;
    return true;
  });
  const el = $("#cockpit-events");
  el.replaceChildren();
  const thead = document.createElement("thead");
  const head = document.createElement("tr");
  ["time", "source", "kind", "severity", "subject", "summary", "decision"].forEach(
    (label) => head.append(node("th", "", label)));
  thead.append(head);
  el.append(thead);
  const body = document.createElement("tbody");
  if (!rows.length) {
    const line = document.createElement("tr");
    const cell = node("td", "empty", "No events. Run `watchfire pcap ingest` or connect a sensor.");
    cell.colSpan = 7;
    line.append(cell);
    body.append(line);
  } else {
    rows.forEach((event) => {
      const line = document.createElement("tr");
      line.className = "clickable";
      [
        isoTime(event.ts), event.source, event.kind, event.severity,
        event.subject || "", event.summary || "",
        event.decision ? event.decision.action : "",
      ].forEach((value) => line.append(node("td", "", value)));
      line.addEventListener("click", () => {
        $("#cockpit-detail").textContent = JSON.stringify(event, null, 2);
      });
      body.append(line);
    });
  }
  el.append(body);
  $("#cockpit-events-note").textContent = `${rows.length} of ${cockpitEvents.length} event(s)`;
}

function renderCockpitFlows(events) {
  const flows = events.filter((event) => event.kind === "network.flow");
  const rows = flows.map((event) => {
    const d = event.data || {};
    const names = [...(d.hosts || []), ...(d.dns_names || []), ...(d.tls_snis || [])];
    return [
      isoTime(event.ts),
      `${d.src || ""}:${d.src_port ?? ""}`,
      `${d.dst || ""}:${d.dst_port ?? ""}`,
      joinList(d.apps),
      names.join(", "),
      d.packets ?? "",
      d.bytes ?? "",
    ];
  });
  table("#cockpit-flows",
    ["time", "source", "destination", "apps", "hosts / dns / sni", "packets", "bytes"],
    rows);
  $("#cockpit-flow-note").textContent = `${flows.length} flow(s)`;
}

async function loadCockpit() {
  try {
    const [summary, payload] = await Promise.all([
      api("/api/cockpit/summary"),
      api("/api/cockpit/events?limit=1000"),
    ]);
    cockpitEvents = payload.events || [];
    const decisions = summary.by_decision || {};
    const held = (decisions.hold || 0) + (decisions.deny || 0) +
      (decisions.quarantine || 0) + (decisions.drop || 0);
    $("#cockpit-cards").replaceChildren(
      card("Events", summary.total ?? 0, summary.configured || "no event store configured"),
      card("Network flows", (summary.by_kind || {})["network.flow"] ?? 0, "pcap / wire sensor"),
      card("Defensive decisions", held, "hold / deny / quarantine / drop"),
      card("Latest event", summary.latest_ts ? isoTime(summary.latest_ts) : "none",
        summary.configured ? "event store" : "configured path")
    );
    renderCockpitFlows(cockpitEvents);
    renderCockpitEvents();
  } catch (error) {
    $("#cockpit-events-note").textContent = String(error);
  }
}

const pages = {
  overview: ["Overview", "Independent watchdog state."],
  cockpit: ["Cockpit", "Network flows, content decisions, and defense events."],
  activity: ["Activity", "Hive activity ledger tail."],
  rules: ["Rules", "Rules are data; actions stay with the watcher."],
  judge: ["Judge", "Advisory decision surface."],
  holds: ["Holds", "Review and containment state."],
  evidence: ["Evidence", "Replayable evidence bundles."],
  sensor: ["Sensor", "Text residue is advisory."],
  settings: ["Settings", "Resolved paths and service URLs."],
};

async function showPage(name) {
  state.page = name;
  document.querySelectorAll("#nav button").forEach((button) => {
    button.classList.toggle("active", button.dataset.page === name);
  });
  document.querySelectorAll(".page").forEach((page) => {
    page.classList.toggle("active", page.id === `page-${name}`);
  });
  const [title, sub] = pages[name] || pages.overview;
  $("#page-title").textContent = title;
  $("#page-sub").textContent = sub;
  if (name === "cockpit") await loadCockpit();
  if (name === "activity") await loadActivity();
  if (name === "rules") await loadRules();
  if (name === "settings") await loadConfig();
}

async function refresh() {
  try {
    renderStatus(await api("/api/status"));
    if (state.page === "cockpit") await loadCockpit();
    if (state.page === "activity") await loadActivity();
    if (state.page === "rules") await loadRules();
    if (state.page === "settings") await loadConfig();
  } catch (error) {
    $("#rail-dot").className = "dot";
    $("#rail-status").textContent = "disconnected";
    $("#last-event").textContent = String(error);
  }
}

document.querySelectorAll("#nav button").forEach((button) => {
  button.addEventListener("click", () => showPage(button.dataset.page));
});
$("#refresh").addEventListener("click", refresh);
["#cockpit-kind", "#cockpit-source", "#cockpit-decision"].forEach((selector) => {
  $(selector).addEventListener("change", renderCockpitEvents);
});
$("#cockpit-reload").addEventListener("click", loadCockpit);

refresh();
setInterval(refresh, 5000);
