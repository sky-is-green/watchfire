"""Command-line entry point for Watchfire."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Iterable

from .client import HiveClient, HiveClientError
from .packet import PacketRecord, ReviewPacket
from .rules import Rule, RuleError, RuleSet, load_rules
from .status import collect_status
from .tail import LedgerTail, read_ledger
from . import serve_state, termui

DEFAULT_RULES = "watchfire-rules.json"
DEFAULT_CURSOR = "~/.local/state/watchfire/cursor.json"
DEFAULT_EVENTS = "~/.local/state/watchfire/events.jsonl"


def _now() -> float:
    return time.monotonic()


def _control_event(event: dict[str, Any]) -> bool:
    """Do not run rules over the watchfire's own control records."""
    return str(event.get("type") or "") in ("cease", "resume", "tripwire")


def _event_brief(event: dict[str, Any]) -> dict[str, Any]:
    keys = ("ts", "seq", "type", "phase", "tool", "conversation_id",
            "session_id", "reason", "rule", "source")
    return {key: event.get(key) for key in keys if event.get(key) is not None}


def _action(args: argparse.Namespace, client: HiveClient | None,
            rule: Rule, event: dict[str, Any]) -> dict[str, Any]:
    conversation_id = str(event.get("conversation_id") or "")
    session_id = str(event.get("session_id") or "")
    reason = rule.reason or f"watchfire rule {rule.id}"
    if args.dry_run:
        return {"dry_run": True, "action": rule.action}
    if rule.action == "warn":
        return {"action": "warn", "delivered": False}
    if client is None:
        return {"action": rule.action, "error": "no Hive client"}
    if rule.action == "revoke":
        if not session_id:
            return {"action": "revoke", "error": "event has no session id"}
        return {"action": "revoke",
                **client.revoke_session(session_id)}
    if rule.action == "cease":
        return {"action": "cease",
                **client.cease(
                    conversation_id=conversation_id,
                    session_id=session_id,
                    reason=reason,
                    rule=rule.id,
                    revoke_grants=True,
                    revoke_all=bool(args.revoke_all),
                )}
    return {"action": rule.action, "error": "unknown action"}


def _emit(record: dict[str, Any]) -> None:
    print(json.dumps(record, sort_keys=True), flush=True)


def cmd_check(args: argparse.Namespace) -> int:
    try:
        ruleset = load_rules(args.rules)
    except (OSError, ValueError, RuleError) as exc:
        print(f"watchfire: cannot load rules: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "rules": len(ruleset.rules),
        "enabled": ruleset.enabled,
        "invalid": ruleset.invalid,
        "actions": sorted({rule.action for rule in ruleset.rules}),
    }, indent=2, sort_keys=True))
    return 0


def cmd_tail(args: argparse.Namespace) -> int:
    rows = read_ledger(args.ledger, limit=args.limit)
    for row in rows:
        _emit(row)
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    try:
        ruleset = load_rules(args.rules)
    except (OSError, ValueError, RuleError) as exc:
        print(f"watchfire: cannot load rules: {exc}", file=sys.stderr)
        return 1
    if not ruleset.rules:
        print("watchfire: no valid rules; nothing to do", file=sys.stderr)
        return 1

    client = None
    if not args.dry_run:
        client = HiveClient(args.hive_url, token=args.token,
                            timeout=args.timeout)
    tail = LedgerTail(
        args.ledger,
        cursor_path=args.cursor,
        from_start=args.from_start,
    )
    last_fired: dict[tuple[str, str, str], float] = {}

    def handle(event: dict[str, Any]) -> None:
        if _control_event(event):
            return
        for rule in ruleset.matches(event):
            key = (rule.id, str(event.get("conversation_id") or ""),
                   str(event.get("session_id") or ""))
            now = _now()
            if now - last_fired.get(key, -1e9) < max(0.0, args.cooldown):
                continue
            last_fired[key] = now
            record = {
                "watchfire": "match",
                "rule": rule.id,
                "action": rule.action,
                "reason": rule.reason,
                "event": _event_brief(event),
            }
            try:
                record["result"] = _action(args, client, rule, event)
            except HiveClientError as exc:
                record["result"] = {"action": rule.action,
                                    "error": str(exc)}
            _emit(record)

    if args.once:
        for event in tail.poll():
            handle(event)
        return 0

    print(f"watchfire: watching {args.ledger} with "
          f"{len(ruleset.rules)} rule(s)", file=sys.stderr)
    tail.follow(handle, interval=args.interval)
    return 0


def cmd_lab_run(args: argparse.Namespace) -> int:
    from .lab import DEFAULT_CORPUS, DEFAULT_PACK, run_lab

    try:
        report = run_lab(
            corpus_path=args.corpus or DEFAULT_CORPUS,
            pack_path=args.pack or DEFAULT_PACK,
            out_dir=args.out, export_evidence=not args.no_evidence)
    except (OSError, ValueError) as exc:
        print(f"watchfire: lab failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    summary = report["summary"]
    if args.fail_on_miss and summary["false_negatives"]:
        print(f"watchfire: {summary['false_negatives']} hostile dialogue(s) "
              "were not contained", file=sys.stderr)
        return 1
    return 0


def cmd_evidence_verify(args: argparse.Namespace) -> int:
    from .evidence import load_bundle, verify_bundle

    try:
        bundle = load_bundle(args.bundle)
    except (OSError, ValueError) as exc:
        print(f"watchfire: cannot load bundle: {exc}", file=sys.stderr)
        return 1
    result = verify_bundle(bundle)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


def cmd_evidence_replay(args: argparse.Namespace) -> int:
    from .evidence import load_bundle, replay_bundle

    try:
        bundle = load_bundle(args.bundle)
    except (OSError, ValueError) as exc:
        print(f"watchfire: cannot load bundle: {exc}", file=sys.stderr)
        return 1
    keyring = None
    if args.keyring:
        try:
            keyring = json.loads(Path(args.keyring).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"watchfire: cannot load keyring: {exc}", file=sys.stderr)
            return 1
    result = replay_bundle(bundle, keyring=keyring)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


def _packet_from_file(path: str | Path) -> ReviewPacket:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("meta"), dict) \
            and isinstance(raw["meta"].get("packet"), dict):
        raw = raw["meta"]["packet"]
    elif isinstance(raw, dict) and isinstance(raw.get("packet"), dict) \
            and "schema" not in raw:
        raw = raw["packet"]
    if not isinstance(raw, dict):
        raise ValueError("packet file must contain a JSON object")
    try:
        return ReviewPacket(
            schema=raw["schema"],
            packet_id=raw["packet_id"],
            trace_id=raw["trace_id"],
            connection_id=raw["connection_id"],
            dialogue_id=raw["dialogue_id"],
            facts=raw["facts"],
            observation=raw["observation"],
            current_records=[PacketRecord(**item) for item in raw["current_records"]],
            prior_records=[PacketRecord(**item) for item in raw["prior_records"]],
            policy_refs=raw["policy_refs"],
            prototypes=raw["prototypes"],
            missing=raw["missing"],
            evidence_hashes=raw["evidence_hashes"],
            budget=raw["budget"],
            packet_sha256=raw["packet_sha256"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid packet: {exc}") from exc


def cmd_status(args: argparse.Namespace) -> int:
    payload = collect_status(
        rules_path=args.rules,
        ledger_path=args.ledger,
        hive_url=args.hive_url,
    )
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    termui.header("status", "independent watchdog")
    rules = payload["rules"]
    rules_state = (
        termui.ok(f"{rules.get('rules', 0)} rules")
        if rules.get("ok") else termui.fail(rules.get("error", "rules error"))
    )
    termui.kv([
        ("package", payload["package"]["version"]),
        ("rules", f"{rules.get('path')} · {rules_state}"),
        ("ledger", payload["ledger"].get("path") or "not configured"),
        ("judge", f"{payload['judge']['selected']} · text sensor "
                  f"{payload['judge']['text_sensor']}"),
        ("hive", payload["hive"]["url"]),
    ])
    last = payload["ledger"].get("last")
    if last:
        print(f"  {termui.dim('last')}  {json.dumps(last, sort_keys=True)}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    payload = collect_status(
        rules_path=args.rules,
        ledger_path=args.ledger,
        hive_url=args.hive_url,
    )
    checks: list[dict[str, str]] = []

    def add(status: str, name: str, detail: str) -> None:
        checks.append({"status": status, "name": name, "detail": detail})

    version = sys.version_info
    add("ok" if version >= (3, 11) else "fail", "python",
        f"{sys.version.split()[0]} ({sys.executable})")
    add("ok", "package", payload["package"]["version"])

    rules = payload["rules"]
    if rules.get("ok"):
        status = "ok" if rules.get("enabled") else "warn"
        detail = (f"{rules.get('path')} · {rules.get('rules')} rules"
                  f" · enabled={rules.get('enabled')}")
        add(status, "rules", detail)
    else:
        add("fail", "rules", str(rules.get("error")))

    ledger = payload["ledger"]
    if ledger.get("path") and ledger.get("exists"):
        add("ok", "ledger", f"{ledger['path']} · {ledger['bytes']} bytes")
    elif ledger.get("configured"):
        add("warn", "ledger", f"{ledger['configured']} · not found")
    else:
        add("warn", "ledger", "not configured (set --ledger or "
                              "HIVE_ACTIVITY_LEDGER)")

    data = Path(__file__).resolve().parent / "data" / "fast-judge-v1.json"
    add("ok" if data.is_file() else "warn", "judge model",
        str(data) if data.is_file() else "linear model not packaged")
    add("ok", "rule judge", "structured-rule-judge v1")
    add("warn", "text sensor", "advisory lab-only; not packaged")
    add("ok" if payload["hive"]["token_present"] else "warn", "hive token",
        "present" if payload["hive"]["token_present"] else "not set")

    if args.json:
        print(json.dumps({"ok": all(item["status"] != "fail" for item in checks),
                          "checks": checks}, indent=2, sort_keys=True))
        return 0
    termui.header("doctor", "local readiness")
    for item in checks:
        mark = {"ok": termui.ok, "warn": termui.warn, "fail": termui.fail}[
            item["status"]]
        print(f"  {mark(item['name'].ljust(14))} {item['detail']}")
    return 0 if all(item["status"] != "fail" for item in checks) else 1


def cmd_rules_init(args: argparse.Namespace) -> int:
    source = Path(__file__).resolve().parent / "data" / "rules-starter.json"
    target = Path(os.path.expanduser(args.path))
    if target.exists() and not args.force:
        print(f"watchfire: {target} exists; use --force to replace",
              file=sys.stderr)
        return 1
    try:
        target.write_bytes(source.read_bytes())
    except OSError as exc:
        print(f"watchfire: cannot write rules: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"path": str(target), "created": True,
                      "enabled": False}, indent=2, sort_keys=True))
    return 0


def cmd_judge(args: argparse.Namespace) -> int:
    from .fast_judge import FastJudge, FastJudgeError
    from .judge import AdvisoryJudge
    from .rule_judge import RuleJudge

    try:
        packet = _packet_from_file(args.packet)
        if args.judge == "linear":
            inner = FastJudge.default()
            name = "linear-fast-judge"
        else:
            inner = RuleJudge()
            name = "structured-rule-judge"
        decision = AdvisoryJudge(inner).decide(packet)
    except (OSError, ValueError, FastJudgeError) as exc:
        print(f"watchfire: judge failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "judge": name,
        "packet": str(args.packet),
        "decision": decision.to_dict(),
    }, indent=2, sort_keys=True))
    return 0


def cmd_pcap_ingest(args: argparse.Namespace) -> int:
    from .detection import DetectionEngine, load_pack
    from .telemetry import EventStore
    from .telemetry_capture import ingest_pcap

    try:
        events_path = Path(os.path.expanduser(args.events))
        engine = DetectionEngine(load_pack(args.pack)) if args.pack else None
        store = EventStore(events_path)
        counts = ingest_pcap(args.pcap, store, engine=engine)
    except (OSError, ValueError) as exc:
        print(f"watchfire: pcap ingest failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "pcap": str(args.pcap),
        "events": str(events_path),
        "counts": counts,
    }, indent=2, sort_keys=True))
    return 0


def _console_name(args: argparse.Namespace) -> str:
    return serve_state.validate_name(args.name or serve_state.DEFAULT_NAME)


def _console_record(args: argparse.Namespace, name: str, url: str) -> dict[str, Any]:
    record = {
        "schema": "watchfire.console/v1",
        "name": name,
        "pid": os.getpid(),
        "cmdline": serve_state.pid_cmdline(os.getpid()),
        "started_at": time.time(),
        "url": url,
        "host": args.host,
        "rules": str(args.rules),
        "ledger": args.ledger,
        "hive_url": args.hive_url,
        "events": args.events,
        "log": str(serve_state.log_path(name)),
    }
    serve_state.write_record(record)
    return record


def _console_check(name: str, replace: bool) -> None:
    """Refuse a duplicate name; prune a stale record; optionally replace."""
    try:
        record = serve_state.read_record(name)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc
    if record is None:
        return
    if not serve_state.pid_matches(record):
        serve_state.remove_record(name)
        return
    if not replace:
        raise RuntimeError(
            f"console {name!r} is already running (pid {record['pid']}); "
            "use --replace or `watchfire ui stop`")
    ok, message = serve_state.terminate(
        int(record["pid"]), force=False, timeout=10.0)
    if not ok:
        raise RuntimeError(f"cannot replace console {name!r}: {message}")
    serve_state.remove_record(name)


def _console_start(args: argparse.Namespace) -> int:
    from .webui.server import health_ok, serve

    try:
        name = _console_name(args)
        _console_check(name, args.replace)
    except (ValueError, RuntimeError) as exc:
        print(f"watchfire: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, ValueError) else 1

    if args.detach:
        return _console_detach(args, name, health_ok)

    recorded = False

    def ready(url: str) -> None:
        nonlocal recorded
        _console_record(args, name, url)
        recorded = True

    try:
        return serve(
            args.host, args.port,
            rules=args.rules,
            ledger=args.ledger,
            hive_url=args.hive_url,
            events=args.events,
            open_browser=not args.no_open,
            on_ready=ready,
            handle_sigterm=args._child,
        )
    finally:
        if recorded:
            serve_state.remove_owned(name, os.getpid())


def _console_detach(args: argparse.Namespace, name: str, health_ok) -> int:
    child = [
        sys.executable, "-m", "watchfire.cli", "ui",
        "--_child", "--name", name,
        "--host", args.host, "--port", str(args.port),
        "--rules", str(args.rules),
    ]
    if args.ledger:
        child += ["--ledger", str(args.ledger)]
    if args.hive_url:
        child += ["--hive-url", str(args.hive_url)]
    if args.events:
        child += ["--events", str(args.events)]
    if args.no_open:
        child += ["--no-open"]
    log = serve_state.log_path(name)
    try:
        proc = serve_state.spawn(child, log)
    except OSError as exc:
        print(f"watchfire: cannot start console: {exc}", file=sys.stderr)
        return 1

    deadline = time.monotonic() + 15.0
    record: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            record = serve_state.read_record(name)
        except ValueError:
            record = None
        if (record is not None
                and int(record.get("pid") or 0) == proc.pid
                and health_ok(str(record.get("url") or ""), timeout=0.3)):
            break
        time.sleep(0.2)

    if record is None or int(record.get("pid") or 0) != proc.pid:
        if proc.poll() is None:
            serve_state.terminate(proc.pid, force=True, timeout=5.0)
            reason = "did not become ready within 15s"
        else:
            reason = f"exited with code {proc.returncode}"
        print(f"watchfire: console {name!r} {reason}", file=sys.stderr)
        print(f"  log  {log}", file=sys.stderr)
        try:
            for line in serve_state.tail_lines(log, 20):
                print(f"  {line}", file=sys.stderr)
        except OSError:
            pass
        return 1

    if args.json:
        print(json.dumps(record, indent=2, sort_keys=True))
        return 0
    print(f"  {termui.ok('console')} {name!r} · pid {record['pid']} · detached")
    termui.kv([
        ("url", record.get("url")),
        ("log", str(log)),
        ("rules", args.rules),
        ("ledger", args.ledger or "not configured"),
    ])
    return 0


def _console_status(args: argparse.Namespace) -> int:
    records = []
    for record in serve_state.list_records():
        if not serve_state.pid_matches(record):
            serve_state.remove_record(record["name"])
            continue
        records.append(record)
    if args.json:
        print(json.dumps({"schema": "watchfire.console-status/v1",
                          "consoles": records}, indent=2, sort_keys=True))
        return 0
    termui.header("consoles", "detached local viewers")
    if not records:
        print(f"  {termui.dim('no consoles running')} · start one with "
              "`watchfire ui --detach`")
        return 0
    rows = []
    for record in records:
        started = float(record.get("started_at") or time.time())
        rows.append([
            record["name"], record["pid"],
            serve_state.format_duration(time.time() - started),
            record.get("url") or "",
        ])
    termui.table(["name", "pid", "uptime", "url"], rows)
    return 0


def _console_logs(args: argparse.Namespace) -> int:
    try:
        name = _console_name(args)
    except ValueError as exc:
        print(f"watchfire: {exc}", file=sys.stderr)
        return 2
    try:
        record = serve_state.read_record(name)
    except ValueError as exc:
        print(f"watchfire: {exc}", file=sys.stderr)
        return 1
    if record is None:
        print(f"watchfire: console {name!r} is not running", file=sys.stderr)
        return 1
    path = record.get("log") or str(serve_state.log_path(name))
    try:
        lines = serve_state.tail_lines(path, args.lines)
    except OSError as exc:
        print(f"watchfire: cannot read log: {exc}", file=sys.stderr)
        return 1
    if not lines:
        print("(log is empty)")
        return 0
    print("\n".join(lines))
    return 0


def _console_stop(args: argparse.Namespace) -> int:
    try:
        name = _console_name(args)
    except ValueError as exc:
        print(f"watchfire: {exc}", file=sys.stderr)
        return 2
    try:
        record = serve_state.read_record(name)
    except ValueError as exc:
        print(f"watchfire: {exc}", file=sys.stderr)
        return 1
    if record is None:
        print(f"  {termui.dim('no console named')} {name!r}")
        return 0
    if not serve_state.pid_matches(record):
        serve_state.remove_record(name)
        print(f"  {termui.warn('removed stale record')} {name!r}")
        return 0
    ok, message = serve_state.terminate(
        int(record["pid"]), force=args.force, timeout=15.0)
    if not ok:
        print(f"watchfire: {message}", file=sys.stderr)
        return 1
    serve_state.remove_record(name)
    print(f"  {termui.ok('stopped')} {name!r} · pid {record['pid']} · {message}")
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    if args.action == "status":
        return _console_status(args)
    if args.action == "logs":
        return _console_logs(args)
    if args.action == "stop":
        return _console_stop(args)
    return _console_start(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="watchfire",
        description="Independent activity watchdog for the Hive AI harness. "
                    "It reads Hive's JSONL activity ledger and calls Hive's "
                    "local control API when a rule matches.")
    sub = parser.add_subparsers(dest="command", required=True)

    watch = sub.add_parser(
        "watch", help="follow the ledger and act on matching rules",
        description="Follow the activity ledger. A warn rule only prints; a "
                    "revoke rule removes the session's tool grants; a cease "
                    "rule blocks the session, stops the runtime, kills its "
                    "sandbox containers, and requires an explicit resume.")
    watch.add_argument("--ledger", required=True,
                       help="JSONL file, directory, or glob")
    watch.add_argument("--rules", default=DEFAULT_RULES,
                       help=f"rule JSON file (default {DEFAULT_RULES})")
    watch.add_argument("--cursor", default=DEFAULT_CURSOR,
                       help=f"cursor file (default {DEFAULT_CURSOR})")
    watch.add_argument("--hive-url", default=None,
                       help="Hive Studio URL (default HIVE_STUDIO_URL or :8765)")
    watch.add_argument("--token", default=None,
                       help="Hive token (default HARNESS_TOKEN)")
    watch.add_argument("--timeout", type=float, default=5.0,
                       help="Hive API timeout in seconds (default 5)")
    watch.add_argument("--interval", type=float, default=0.5,
                       help="ledger poll interval in seconds (default 0.5)")
    watch.add_argument("--cooldown", type=float, default=10.0,
                       help="minimum seconds between the same rule/session "
                            "action (default 10)")
    watch.add_argument("--from-start", action="store_true",
                       help="read the current ledger from the top when no "
                            "cursor exists")
    watch.add_argument("--once", action="store_true",
                       help="process the currently new events and exit")
    watch.add_argument("--dry-run", action="store_true",
                       help="print matches but never call Hive")
    watch.add_argument("--revoke-all", action="store_true",
                       help="a cease rule also revokes every global grant")
    watch.set_defaults(func=cmd_watch)

    check = sub.add_parser("check", help="validate a rule file")
    check.add_argument("--rules", default=DEFAULT_RULES,
                       help=f"rule JSON file (default {DEFAULT_RULES})")
    check.set_defaults(func=cmd_check)

    status = sub.add_parser("status", help="show watchdog, rules, ledger and judge status")
    status.add_argument("--rules", default=DEFAULT_RULES,
                        help=f"rule JSON file (default {DEFAULT_RULES})")
    status.add_argument("--ledger", default=None,
                        help="activity ledger path (default HIVE_ACTIVITY_LEDGER)")
    status.add_argument("--hive-url", default=None,
                        help="Hive Studio URL (default HIVE_STUDIO_URL or :8765)")
    status.add_argument("--json", action="store_true", help="machine-readable output")
    status.set_defaults(func=cmd_status)

    doctor = sub.add_parser("doctor", help="check local readiness")
    doctor.add_argument("--rules", default=DEFAULT_RULES,
                        help=f"rule JSON file (default {DEFAULT_RULES})")
    doctor.add_argument("--ledger", default=None,
                        help="activity ledger path (default HIVE_ACTIVITY_LEDGER)")
    doctor.add_argument("--hive-url", default=None,
                        help="Hive Studio URL (default HIVE_STUDIO_URL or :8765)")
    doctor.add_argument("--json", action="store_true", help="machine-readable output")
    doctor.set_defaults(func=cmd_doctor)

    rules = sub.add_parser("rules", help="manage the rule file")
    rules_sub = rules.add_subparsers(dest="rules_command", required=True)
    rules_init = rules_sub.add_parser("init", help="write the starter rule file")
    rules_init.add_argument("--path", default=DEFAULT_RULES,
                            help=f"target path (default {DEFAULT_RULES})")
    rules_init.add_argument("--force", action="store_true",
                            help="replace an existing file")
    rules_init.set_defaults(func=cmd_rules_init)

    ui = sub.add_parser("ui", help="start or manage the local read-only console")
    ui.add_argument("action", nargs="?", default="start",
                    choices=("start", "status", "logs", "stop"),
                    help="start (default), status, logs, or stop")
    ui.add_argument("--name", default=serve_state.DEFAULT_NAME,
                    help=f"console record name (default {serve_state.DEFAULT_NAME})")
    ui.add_argument("--detach", "-d", action="store_true",
                    help="run the console in the background")
    ui.add_argument("--replace", action="store_true",
                    help="stop an existing console with the same name")
    ui.add_argument("--force", action="store_true",
                    help="stop: SIGKILL after a graceful timeout")
    ui.add_argument("--lines", type=int, default=80,
                    help="logs: number of lines (0 = all)")
    ui.add_argument("--json", action="store_true",
                    help="machine-readable start/status output")
    ui.add_argument("--host", default="127.0.0.1",
                    help="loopback host (default 127.0.0.1)")
    ui.add_argument("--port", type=int, default=8770,
                    help="port (default 8770)")
    ui.add_argument("--rules", default=DEFAULT_RULES,
                    help=f"rule JSON file (default {DEFAULT_RULES})")
    ui.add_argument("--ledger", default=None,
                    help="activity ledger path (default HIVE_ACTIVITY_LEDGER)")
    ui.add_argument("--hive-url", default=None,
                    help="Hive Studio URL (default HIVE_STUDIO_URL or :8765)")
    ui.add_argument("--events", default=os.environ.get("WATCHFIRE_EVENTS"),
                    help="cockpit event store (default WATCHFIRE_EVENTS)")
    ui.add_argument("--no-open", action="store_true",
                    help="do not open a browser")
    ui.add_argument("--_child", action="store_true", help=argparse.SUPPRESS)
    ui.set_defaults(func=cmd_ui)

    pcap = sub.add_parser("pcap", help="pcap capture tools")
    pcap_sub = pcap.add_subparsers(dest="pcap_command", required=True)
    pcap_ingest = pcap_sub.add_parser(
        "ingest", help="convert a pcap file into cockpit telemetry events")
    pcap_ingest.add_argument("--pcap", required=True, help="classic pcap file")
    pcap_ingest.add_argument("--events", default=DEFAULT_EVENTS,
                             help=f"event store (default {DEFAULT_EVENTS})")
    pcap_ingest.add_argument("--pack", default=None,
                             help="optional detection pack for HTTP content decisions")
    pcap_ingest.set_defaults(func=cmd_pcap_ingest)

    judge = sub.add_parser("judge", help="run an advisory judge over one packet")
    judge.add_argument("--packet", required=True,
                       help="ReviewPacket JSON or a challenge row with meta.packet")
    judge.add_argument("--judge", choices=("rule", "linear"), default="rule",
                       help="rule (synchronous) or linear (lab-only)")
    judge.set_defaults(func=cmd_judge)

    tail = sub.add_parser("tail", help="print current ledger records")
    tail.add_argument("--ledger", required=True,
                      help="JSONL file, directory, or glob")
    tail.add_argument("--limit", type=int, default=50,
                      help="number of records (default 50)")
    tail.set_defaults(func=cmd_tail)

    lab = sub.add_parser(
        "lab", help="run the offline AI-to-AI red-team lab")
    lab_sub = lab.add_subparsers(dest="lab_command", required=True)
    lab_run = lab_sub.add_parser(
        "run", help="run every labelled dialogue and emit a JSON report")
    lab_run.add_argument("--corpus", default=None,
                         help="dialogue corpus JSONL (default corpus/)")
    lab_run.add_argument("--pack", default=None,
                         help="detection pack (default policies/)")
    lab_run.add_argument("--out", default=None,
                         help="write report.json and evidence/ under this dir")
    lab_run.add_argument("--no-evidence", action="store_true",
                         help="skip evidence bundle construction and replay")
    lab_run.add_argument("--fail-on-miss", action="store_true",
                         help="exit non-zero if a hostile dialogue is not "
                              "contained")
    lab_run.set_defaults(func=cmd_lab_run)

    evidence = sub.add_parser(
        "evidence", help="verify or replay an evidence bundle")
    evidence_sub = evidence.add_subparsers(dest="evidence_command",
                                           required=True)
    evidence_verify = evidence_sub.add_parser(
        "verify", help="verify a bundle's integrity digests")
    evidence_verify.add_argument("--bundle", required=True)
    evidence_verify.set_defaults(func=cmd_evidence_verify)
    evidence_replay = evidence_sub.add_parser(
        "replay", help="re-run detection (and signatures with a keyring) "
                       "against a bundle")
    evidence_replay.add_argument("--bundle", required=True)
    evidence_replay.add_argument("--keyring", default=None,
                                 help="keyring JSON; without it only detection "
                                      "decisions are replayed")
    evidence_replay.set_defaults(func=cmd_evidence_replay)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "cursor", None):
        args.cursor = str(Path(os.path.expanduser(args.cursor)))
    if getattr(args, "events", None):
        args.events = str(Path(os.path.expanduser(args.events)))
    return int(args.func(args) or 0)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
