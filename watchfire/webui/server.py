"""Local read-only console for Watchfire.

The frontend is static HTML/CSS/JS, served by the standard library.  It is
bound to loopback and has no action endpoints: the console is a viewer, not an
actuator.
"""

from __future__ import annotations

import json
import signal
import threading
import urllib.request
import webbrowser
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from ..rules import RuleError, load_rules
from ..status import collect_status
from ..tail import read_ledger, resolve_ledger
from ..telemetry import EventStore, TelemetryError

WEBUI = Path(__file__).resolve().parent
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _rules_payload(path: str) -> dict[str, Any]:
    try:
        ruleset = load_rules(path)
    except (OSError, ValueError, RuleError) as exc:
        return {"ok": False, "error": str(exc), "rules": []}
    return {
        "ok": True,
        "enabled": ruleset.enabled,
        "invalid": ruleset.invalid,
        "rules": [
            {"id": rule.id, "action": rule.action, "reason": rule.reason,
             "enabled": rule.enabled, "match": dict(rule.match)}
            for rule in ruleset.rules
        ],
    }


class Handler(SimpleHTTPRequestHandler):
    config: dict[str, Any] = {}

    def __init__(self, *args: Any, directory: str | None = None,
                 config: dict[str, Any] | None = None, **kwargs: Any) -> None:
        self.config = config or {}
        super().__init__(*args, directory=directory or str(WEBUI), **kwargs)

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, value: Any, status: int = 200) -> None:
        body = json.dumps(value, indent=2, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            return super().do_GET()
        query = parse_qs(parsed.query)
        rules = self.config.get("rules") or "watchfire-rules.json"
        ledger = self.config.get("ledger")
        hive_url = self.config.get("hive_url")
        events_path = self.config.get("events")

        if path == "/api/health":
            self._send_json({"ok": True})
        elif path == "/api/status":
            self._send_json(collect_status(rules_path=rules, ledger_path=ledger,
                                           hive_url=hive_url))
        elif path == "/api/ledger":
            if not ledger:
                self._send_json({"configured": None, "rows": []})
                return
            try:
                limit = min(200, max(1, int(query.get("limit", ["50"])[0])))
            except ValueError:
                limit = 50
            rows = read_ledger(ledger, limit=limit)
            resolved = resolve_ledger(ledger)
            self._send_json({"configured": str(ledger),
                             "path": str(resolved) if resolved else None,
                             "rows": rows})
        elif path == "/api/rules":
            self._send_json(_rules_payload(rules))
        elif path == "/api/judge":
            self._send_json({
                "selected": "structured-rule-judge",
                "version": "1",
                "linear": "lab-only",
                "text_sensor": "advisory-lab-only",
                "note": "Use `watchfire judge --packet FILE` for the CLI.",
            })
        elif path == "/api/holds":
            self._send_json({"items": [], "persistent": False,
                             "note": "Hold queue is in-memory; connect the broker for live holds."})
        elif path == "/api/evidence":
            self._send_json({"bundles": [],
                             "note": "Use `watchfire evidence verify|replay` for bundles."})
        elif path == "/api/sensor":
            self._send_json({
                "mode": "advisory", "packaged": False,
                "model": "MiniLM-L6 multi-task (lab)",
                "note": "Text residue stays in hold/human review.",
            })
        elif path in ("/api/cockpit/events", "/api/cockpit/summary"):
            if not events_path:
                if path == "/api/cockpit/summary":
                    self._send_json({"schema": "watchfire.cockpit-summary/v1",
                                     "configured": None, "total": 0,
                                     "latest_ts": None, "by_source": {},
                                     "by_kind": {}, "by_decision": {}})
                else:
                    self._send_json({"schema": "watchfire.cockpit-events/v1",
                                     "configured": None, "events": []})
                return
            store = EventStore(events_path)
            if path == "/api/cockpit/summary":
                summary = store.summary()
                summary["configured"] = str(events_path)
                self._send_json(summary)
                return
            try:
                limit = min(1000, max(1, int(query.get("limit", ["200"])[0])))
            except ValueError:
                limit = 200
            try:
                since = float(query["since"][0]) if "since" in query else None
                until = float(query["until"][0]) if "until" in query else None
            except (ValueError, TypeError):
                self._send_json({"error": "since/until must be numbers"},
                                status=400)
                return
            try:
                rows = store.query(
                    limit=limit,
                    source=query.get("source", [None])[0],
                    kind=query.get("kind", [None])[0],
                    severity=query.get("severity", [None])[0],
                    decision=query.get("decision", [None])[0],
                    since=since, until=until,
                )
            except TelemetryError as exc:
                self._send_json({"error": str(exc)}, status=400)
                return
            self._send_json({"schema": "watchfire.cockpit-events/v1",
                             "configured": str(events_path),
                             "events": [event.to_dict() for event in rows]})
        elif path == "/api/config":
            self._send_json({"rules": str(rules), "ledger": ledger,
                             "hive_url": hive_url or "http://127.0.0.1:8765",
                             "events": events_path,
                             "root": str(WEBUI)})
        else:
            self._send_json({"error": "not found"}, status=404)


def make_server(host: str, port: int, *, rules: str, ledger: str | None,
                hive_url: str | None,
                events: str | None = None) -> tuple[ThreadingHTTPServer, str]:
    if host not in LOOPBACK:
        raise ValueError("the console only binds to loopback")
    handler = partial(Handler, directory=str(WEBUI),
                      config={"rules": rules, "ledger": ledger,
                              "hive_url": hive_url, "events": events})
    httpd = ThreadingHTTPServer((host, port), handler)
    actual_host, actual_port = httpd.server_address[:2]
    display_host = f"[{actual_host}]" if ":" in str(actual_host) else actual_host
    url = f"http://{display_host}:{actual_port}/"
    return httpd, url


def health_ok(url: str, timeout: float = 0.5) -> bool:
    """Whether a console answers its read-only health endpoint."""
    target = url.rstrip("/") + "/api/health"
    try:
        with urllib.request.urlopen(target, timeout=timeout) as response:
            return response.status == 200
    except OSError:
        return False


def serve(host: str, port: int, *, rules: str, ledger: str | None,
          hive_url: str | None, events: str | None = None,
          open_browser: bool = True,
          on_ready: Callable[[str], None] | None = None,
          handle_sigterm: bool = False) -> int:
    try:
        httpd, url = make_server(host, port, rules=rules, ledger=ledger,
                                 hive_url=hive_url, events=events)
    except (OSError, ValueError) as exc:
        print(f"watchfire: cannot start console: {exc}")
        return 1
    print(f"watchfire: console at {url}")
    print("watchfire: read-only; Ctrl-C to stop")
    previous = None
    if handle_sigterm:
        def stop(signum: int, frame: Any) -> None:
            raise KeyboardInterrupt
        previous = signal.signal(signal.SIGTERM, stop)
    try:
        if on_ready is not None:
            on_ready(url)
        if open_browser:
            threading.Timer(0.4, webbrowser.open, args=(url,)).start()
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
        httpd.server_close()
    return 0
