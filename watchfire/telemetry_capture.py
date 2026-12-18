"""Convert pcap captures into bounded telemetry events.

Network flows become ``network.flow`` events.  HTTP payloads can optionally be
inspected with a detection engine; matches become ``content.decision`` events.
Raw payload text is used for inspection only and never written to an event.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .detection import DetectionEngine, highest_action
from .pcap import Flow, Packet, read_pcap
from .telemetry import Decision, Event, EventStore, normalize_text

DEFAULT_MAX_TEXT_CHARS = 8192


def _severity(action: str) -> str:
    if action in ("quarantine", "cease", "drop", "deny"):
        return "critical"
    if action in ("warn", "hold", "escalate", "ask"):
        return "warning"
    return "notice"


def _flow_event(flow: Flow) -> Event:
    apps = ",".join(sorted(flow.apps)) or "unknown"
    summary = (
        f"{flow.protocol} {flow.src}:{flow.src_port} -> "
        f"{flow.dst}:{flow.dst_port} packets={flow.packets} apps={apps}"
    )
    return Event(
        ts=flow.last_ts,
        source="pcap",
        kind="network.flow",
        subject=f"{flow.src}:{flow.src_port}->{flow.dst}:{flow.dst_port}",
        severity="info",
        summary=summary,
        labels=tuple(sorted(flow.apps)),
        data=flow.to_dict(),
        evidence={"payload_hashes": list(flow.payload_hashes[:16])},
    )


def _decision_event(packet: Packet, matches: list[Any],
                    normalized_text: str, urls: tuple[str, ...]) -> Event | None:
    action = highest_action(matches)
    if action is None:
        return None
    rule_ids = tuple(dict.fromkeys(match.rule_id for match in matches))
    labels = tuple(dict.fromkeys(
        rule_id.split(".", 1)[1].replace("-", "_") if "." in rule_id else rule_id
        for rule_id in rule_ids))
    http = dict(packet.http or {})
    target = " ".join(str(http.get(key) or "") for key in
                      ("method", "host", "path", "status")).strip()
    summary = f"HTTP {target} matched {', '.join(rule_ids)}".strip()[:512]
    return Event(
        ts=packet.ts,
        source="pcap",
        kind="content.decision",
        subject=str(http.get("host") or f"{packet.dst}:{packet.dst_port}"),
        severity=_severity(action),
        summary=summary,
        decision=Decision(action=action, reason_code=f"detection.{action}",
                          rule_ids=rule_ids),
        labels=labels,
        data={"http": http, "rule_ids": list(rule_ids),
              "urls": list(urls), "payload_bytes": packet.payload_length},
        evidence={"payload_sha256": packet.payload_sha256},
    )


def pcap_events(
    path: str | Path,
    *,
    engine: DetectionEngine | None = None,
    max_packets: int = 1_000_000,
    max_text_chars: int = DEFAULT_MAX_TEXT_CHARS,
) -> list[Event]:
    """Return flow events plus optional HTTP content-decision events."""
    packets = read_pcap(
        path,
        max_packets=max_packets,
        include_payload=engine is not None,
        max_text_chars=max_text_chars,
    )
    flows: dict[tuple[Any, ...], Flow] = {}
    events: list[Event] = []
    seen_decisions: set[tuple[str, str, tuple[str, ...]]] = set()
    for index, packet in enumerate(packets):
        key = (packet.src, packet.src_port, packet.dst, packet.dst_port,
               packet.protocol)
        flow = flows.get(key)
        if flow is None:
            flow = Flow(src=packet.src, dst=packet.dst,
                        src_port=packet.src_port, dst_port=packet.dst_port,
                        protocol=packet.protocol)
            flows[key] = flow
        flow.add(packet)
        if engine is None or packet.http is None or not packet.payload_text:
            continue
        normalized = normalize_text(packet.payload_text,
                                    max_chars=max_text_chars)
        envelope = {
            "message_id": f"msg-pcap-{index:06d}",
            "correlation_id": "pcap",
            "sender": {"peer_id": "pcap"},
            "payload": {"content": normalized.text},
        }
        matches = engine.inspect(envelope, packet.ts)
        if not matches:
            continue
        action = highest_action(matches)
        rule_ids = tuple(dict.fromkeys(match.rule_id for match in matches))
        dedup_key = (flow_key(flow), packet.payload_sha256, rule_ids)
        if dedup_key in seen_decisions:
            continue
        seen_decisions.add(dedup_key)
        decision = _decision_event(packet, matches, normalized.text,
                                   normalized.urls)
        if decision is not None:
            events.append(decision)
    for flow in sorted(flows.values(), key=lambda item: (item.first_ts,
                                                         item.src,
                                                         item.src_port or 0)):
        events.append(_flow_event(flow))
    return events


def flow_key(flow: Flow) -> str:
    return f"{flow.src}:{flow.src_port}->{flow.dst}:{flow.dst_port}"


def ingest_pcap(path: str | Path, store: EventStore, *,
                engine: DetectionEngine | None = None,
                max_packets: int = 1_000_000) -> dict[str, int]:
    """Append pcap-derived events to a store and return counts."""
    events = pcap_events(path, engine=engine, max_packets=max_packets)
    store.extend(events)
    counts: dict[str, int] = {}
    for event in events:
        counts[event.kind] = counts.get(event.kind, 0) + 1
    return counts
