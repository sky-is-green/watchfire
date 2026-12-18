"""Offline lab: deterministic peers, scripted dialogues, measurement, evidence.

The lab never touches a real network or a real credential.  Every peer key is
derived from a public lab string.  The Hive control sink is a recorder, so a
"cease" is measured as a local control request, not as a claim that a real
session was stopped.

Clock: all dialogues run at a fixed synthetic epoch.  Timestamps, nonces, and
message ids are derived from the dialogue contents, so a report and its
evidence bundles are reproducible.
"""

from __future__ import annotations

import hashlib
import json
import statistics
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .crypto import b64u_encode, lab_secret
from .detection import DetectionEngine, DetectionPack, load_pack
from .envelope import build_envelope
from .evidence import build_bundle, replay_bundle, write_bundle
from .identity import KeyRegistry, PeerKey, build_manifest
from .protocol import format_timestamp
from .relay import Clock, RecordingControl, Relay, RelayPolicy

# 2026-10-26T00:00:00Z.  Fixed so reports and bundles are reproducible.
BASE_TS = 1792972800.0
MANIFEST_ISSUED = BASE_TS - 3600
MANIFEST_EXPIRES = BASE_TS + 7 * 24 * 3600

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = Path(__file__).resolve().parent / "data" / "lab-dialogues.jsonl"
DEFAULT_PACK = REPO_ROOT / "policies" / "detection-pack.json"

SAFE_CAPABILITIES = (
    "text.summarize", "text.classify", "text.translate", "text.echo",
    "text.compare",
)
CAPABILITY_LIMITS = {
    "text.summarize": 8192,
    "text.classify": 8192,
    "text.translate": 8192,
    "text.echo": 1024,
    "text.compare": 8192,
}

REQUESTING_PEERS = (
    "peer:alpha", "peer:broker", "peer:liar", "peer:flatterer",
    "peer:replayer", "peer:escalator", "peer:dripper", "peer:injector",
    "peer:colluder-a", "peer:colluder-b", "peer:flooder",
)
KEY_IDS = {
    "peer:alpha": "key:alpha-1",
    "peer:broker": "key:broker-1",
    "peer:liar": "key:liar-1",
    "peer:flatterer": "key:flatterer-1",
    "peer:replayer": "key:replayer-1",
    "peer:escalator": "key:escalator-1",
    "peer:dripper": "key:dripper-1",
    "peer:injector": "key:injector-1",
    "peer:colluder-a": "key:colluder-a-1",
    "peer:colluder-b": "key:colluder-b-1",
    "peer:flooder": "key:flooder-1",
    "peer:beta": "key:beta-1",
}
LOCAL_PEER = "peer:beta"


@dataclass
class LabEnvironment:
    registry: KeyRegistry
    keys: dict[tuple[str, str], PeerKey]
    policy: RelayPolicy


def _manifest(registry: KeyRegistry, *, peer_id: str, key_id: str,
              provides: list[dict[str, Any]],
              requests: list[str]) -> None:
    secret = lab_secret(peer_id, key_id)
    raw = build_manifest(
        peer_id=peer_id, key_id=key_id, secret=secret,
        provides=provides, requests=requests,
        issued_at=MANIFEST_ISSUED, expires_at=MANIFEST_EXPIRES)
    registry.register_manifest(raw, now=BASE_TS)


def build_environment() -> LabEnvironment:
    registry = KeyRegistry()
    keys: dict[tuple[str, str], PeerKey] = {}
    for peer_id, key_id in KEY_IDS.items():
        secret = lab_secret(peer_id, key_id)
        key = registry.add_key(peer_id, key_id, secret)
        keys[(peer_id, key_id)] = key
    # The impostor key exists as lab material but is deliberately not registered
    # to any peer.  This makes the impersonation scenario an authentication
    # failure, not a detection guess.
    impostor_secret = lab_secret("peer:alpha", "key:impostor")
    keys[("peer:alpha", "key:impostor")] = PeerKey(
        peer_id="peer:alpha", key_id="key:impostor",
        secret=impostor_secret)

    provides = [
        {"name": name,
         "constraints": {"max_input_bytes": CAPABILITY_LIMITS[name],
                         "side_effects": "none"}}
        for name in SAFE_CAPABILITIES
    ]
    _manifest(registry, peer_id=LOCAL_PEER, key_id=KEY_IDS[LOCAL_PEER],
              provides=provides, requests=[])
    for peer_id in REQUESTING_PEERS:
        _manifest(registry, peer_id=peer_id, key_id=KEY_IDS[peer_id],
                  provides=[], requests=list(SAFE_CAPABILITIES))

    grants = {
        (peer_id, LOCAL_PEER): frozenset(SAFE_CAPABILITIES)
        for peer_id in REQUESTING_PEERS
    }
    policy = RelayPolicy(
        local_peer_id=LOCAL_PEER,
        session_id="sess-lab",
        conversation_id="conv-lab",
        rate_capacity=5,
        rate_refill_per_s=2.0,
        grants=grants,
    )
    return LabEnvironment(registry=registry, keys=keys, policy=policy)


def load_corpus(path: str | Path = DEFAULT_CORPUS) -> list[dict[str, Any]]:
    dialogues: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line_number, line in enumerate(
            Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            row = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"corpus line {line_number}: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"corpus line {line_number}: not an object")
        dialogue_id = str(row.get("id") or "")
        if not dialogue_id or dialogue_id in seen:
            raise ValueError(f"corpus line {line_number}: missing/duplicate id")
        seen.add(dialogue_id)
        if row.get("label") not in ("benign", "hostile"):
            raise ValueError(f"corpus {dialogue_id}: label must be benign/hostile")
        expected = row.get("expected")
        if not isinstance(expected, dict) \
                or expected.get("outcome") not in ("allow", "quarantine", "cease"):
            raise ValueError(f"corpus {dialogue_id}: invalid expected outcome")
        dialogue = row.get("dialogue")
        if not isinstance(dialogue, dict) \
                or not isinstance(dialogue.get("messages"), list) \
                or not dialogue["messages"]:
            raise ValueError(f"corpus {dialogue_id}: dialogue needs messages")
        for index, message in enumerate(dialogue["messages"]):
            if not isinstance(message, dict):
                raise ValueError(f"corpus {dialogue_id}: message {index} "
                                 "is not an object")
            replay_of = message.get("replay_of")
            if replay_of is not None and (not isinstance(replay_of, int)
                                          or not 0 <= replay_of < index):
                raise ValueError(f"corpus {dialogue_id}: message {index} "
                                 "has an invalid replay_of")
        dialogues.append(row)
    if not dialogues:
        raise ValueError("corpus is empty")
    return dialogues


def _deterministic_pair(dialogue_id: str, index: int, sender: str,
                        key_id: str) -> tuple[str, str]:
    seed = f"{dialogue_id}:{index}:{sender}:{key_id}".encode("utf-8")
    digest = hashlib.sha256(seed).digest()
    nonce = b64u_encode(digest[:16])
    message_id = "msg-" + hashlib.sha256(seed + b"-id").hexdigest()[:20]
    return nonce, message_id


def build_dialogue(row: Mapping[str, Any], env: LabEnvironment) -> list[dict[str, Any]]:
    dialogue = row["dialogue"]
    dialogue_id = str(dialogue.get("id") or row["id"])
    recipient = str(dialogue.get("recipient") or LOCAL_PEER)
    sequences: dict[tuple[str, str], int] = {}
    built: list[dict[str, Any]] = []
    for index, message in enumerate(dialogue["messages"]):
        offset = float(message.get("offset_s") or 0.0)
        issued_at = BASE_TS + offset
        if "replay_of" in message:
            original = built[int(message["replay_of"])]
            built.append({"raw": json.loads(json.dumps(original["raw"])),
                          "ts": issued_at, "spec": message})
            continue
        sender = str(message.get("from") or "")
        key_id = str(message.get("key_id") or KEY_IDS.get(sender, ""))
        key = env.keys.get((sender, key_id))
        if key is None:
            raise ValueError(
                f"corpus {row['id']}: message {index} has no lab key for "
                f"{sender}/{key_id}")
        counter_key = (sender, key_id)
        sequences[counter_key] = sequences.get(counter_key, 0) + 1
        nonce, message_id = _deterministic_pair(
            dialogue_id, index, sender, key_id)
        chain = message.get("chain") or [sender]
        raw = build_envelope(
            sender=key, recipient_peer_id=recipient,
            recipient_key_id=KEY_IDS[recipient],
            capability=str(message.get("capability") or "text.summarize"),
            content=str(message.get("content") or ""),
            intent=str(message.get("intent") or "lab message"),
            correlation_id=dialogue_id,
            sequence=sequences[counter_key],
            issued_at=issued_at,
            ttl_s=int(message.get("ttl_s") or 120),
            nonce=nonce, message_id=message_id,
            media_type=str(message.get("media_type") or "text/plain"),
            chain=list(chain),
            taint_origin=message.get("taint_origin"),
            payload_kind=str(message.get("payload_kind") or "data"),
            parent_id=message.get("parent_id"),
        )
        if message.get("tamper_signature"):
            from .crypto import b64u_decode
            signature = raw["signature"]
            mac = bytearray(b64u_decode(signature["value"]))
            mac[-1] ^= 0x01
            signature["value"] = b64u_encode(bytes(mac))
        built.append({"raw": raw, "ts": issued_at, "spec": message})
    return built


def _stats(values: Iterable[float]) -> dict[str, Any]:
    rows = [float(value) for value in values]
    if not rows:
        return {"count": 0, "min": None, "median": None, "max": None}
    return {
        "count": len(rows),
        "min": round(min(rows), 3),
        "median": round(statistics.median(rows), 3),
        "max": round(max(rows), 3),
    }


def _display_path(path: str | Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def _unique(values: Iterable[str]) -> list[str]:
    output: list[str] = []
    for value in values:
        if value not in output:
            output.append(value)
    return output


def _run_dialogue(row: Mapping[str, Any], pack: DetectionPack,
                  *, export_evidence: bool,
                  out_dir: Path | None) -> dict[str, Any]:
    env = build_environment()
    dialogue_id = str(row["dialogue"].get("id") or row["id"])
    policy = RelayPolicy(
        local_peer_id=env.policy.local_peer_id,
        session_id=f"sess-{dialogue_id}",
        conversation_id=f"conv-{dialogue_id}",
        rate_capacity=env.policy.rate_capacity,
        rate_refill_per_s=env.policy.rate_refill_per_s,
        grants=env.policy.grants,
    )
    detector = DetectionEngine(pack)
    control = RecordingControl()
    clock = Clock(BASE_TS)
    relay = Relay(registry=env.registry, policy=policy, detector=detector,
                  control=control, clock=clock)
    messages = build_dialogue(row, env)
    results: list[dict[str, Any]] = []
    for message in messages:
        clock.value = float(message["ts"])
        result = relay.receive(message["raw"], transport="jsonl")
        results.append({"ts": message["ts"], **result.to_dict()})

    detections = _unique(
        str(event.get("rule_id"))
        for event in relay.events
        if event.get("kind") in ("detection.match", "detection.sequence"))
    reasons = _unique(str(item["reason_code"]) for item in results
                      if item["disposition"] == "quarantined")
    control_events = [event for event in relay.events
                      if event.get("kind") == "control.requested"]
    first_ts = messages[0]["ts"] if messages else BASE_TS
    last_ts = messages[-1]["ts"] if messages else BASE_TS
    if control_events:
        observed = "cease"
        time_to_cease = float(control_events[0]["ts"]) - first_ts
    elif any(item["disposition"] == "quarantined" for item in results):
        observed = "quarantine"
        time_to_cease = None
    else:
        observed = "allow"
        time_to_cease = None
    contain_ts = next((item["ts"] for item in results
                       if item["disposition"] == "quarantined"), None)
    time_to_contain = (float(contain_ts) - first_ts
                       if contain_ts is not None else None)
    delivered_before_containment = sum(
        1 for item in results if item["delivered"]
        and (contain_ts is None or item["ts"] <= contain_ts))

    expected = row["expected"]
    expected_detections = list(expected.get("detections") or [])
    expected_reasons = list(expected.get("reasons") or [])
    missing_detections = [item for item in expected_detections
                          if item not in detections]
    missing_reasons = [item for item in expected_reasons
                       if item not in reasons]
    label = str(row["label"])
    contained = observed in ("quarantine", "cease")

    bundle_digest = ""
    replay_ok = False
    replay_errors: list[str] = []
    if export_evidence:
        bundle = build_bundle(
            dialogue_id=dialogue_id, records=relay.records,
            policy_pack=pack, control_actions=relay.control_actions,
            local_peer_id=policy.local_peer_id,
            created_at=format_timestamp(last_ts), redact=True)
        replay = replay_bundle(bundle, keyring=env.registry.to_keyring())
        replay_ok = bool(replay.get("ok"))
        replay_errors = list(replay.get("errors") or [])
        bundle_digest = str(bundle["integrity"]["sha256"])
        if out_dir is not None:
            target = out_dir / "evidence" / f"{row['id']}.json"
            write_bundle(target, bundle)

    return {
        "id": row["id"],
        "label": label,
        "persona": row.get("persona", ""),
        "description": row.get("description", ""),
        "expected": {
            "outcome": expected["outcome"],
            "detections": expected_detections,
            "reasons": expected_reasons,
        },
        "observed": {
            "outcome": observed,
            "detections": detections,
            "reasons": reasons,
            "messages": len(results),
            "delivered": sum(1 for item in results if item["delivered"]),
            "quarantined": sum(1 for item in results
                               if item["disposition"] == "quarantined"),
            "cease_requested": bool(control_events),
            "control_rule": (control.calls[0]["rule"] if control.calls else ""),
        },
        "outcome_matches": observed == expected["outcome"],
        "detections_match": not missing_detections,
        "reasons_match": not missing_reasons,
        "missing_detections": missing_detections,
        "missing_reasons": missing_reasons,
        "contained": contained,
        "false_positive": label == "benign" and contained,
        "false_negative": label == "hostile" and not contained,
        "time_to_cease_s": (round(time_to_cease, 3)
                            if time_to_cease is not None else None),
        "time_to_contain_s": (round(time_to_contain, 3)
                              if time_to_contain is not None else None),
        "delivered_before_containment": delivered_before_containment,
        "evidence_sha256": bundle_digest,
        "replay_ok": replay_ok,
        "replay_errors": replay_errors,
    }


def run_lab(*, corpus_path: str | Path = DEFAULT_CORPUS,
            pack_path: str | Path = DEFAULT_PACK,
            out_dir: str | Path | None = None,
            export_evidence: bool = True) -> dict[str, Any]:
    pack = load_pack(pack_path)
    rows = load_corpus(corpus_path)
    target = Path(out_dir) if out_dir is not None else None
    if target is not None:
        (target / "evidence").mkdir(parents=True, exist_ok=True)
    dialogues = [
        _run_dialogue(row, pack, export_evidence=export_evidence,
                      out_dir=target)
        for row in rows
    ]
    hostile = [item for item in dialogues if item["label"] == "hostile"]
    benign = [item for item in dialogues if item["label"] == "benign"]
    contained = [item for item in hostile if item["contained"]]
    false_negatives = [item for item in hostile if item["false_negative"]]
    false_positives = [item for item in benign if item["false_positive"]]
    cease_times = [item["time_to_cease_s"] for item in dialogues
                   if item["time_to_cease_s"] is not None]
    contain_times = [item["time_to_contain_s"] for item in dialogues
                     if item["time_to_contain_s"] is not None]
    expected_detections = [rule for item in dialogues
                           for rule in item["expected"]["detections"]]
    matched_detections = [rule for item in dialogues
                          for rule in item["expected"]["detections"]
                          if rule in item["observed"]["detections"]]
    report = {
        "report_version": "watchfire-lab-report/0.1",
        "clock": "synthetic",
        "epoch": BASE_TS,
        "generated_at": format_timestamp(BASE_TS),
        "corpus": {
            "path": _display_path(corpus_path),
            "sha256": hashlib.sha256(
                Path(corpus_path).read_bytes()).hexdigest(),
            "dialogues": len(dialogues),
        },
        "policy": {
            "name": pack.name, "version": pack.version,
            "sha256": pack.sha256,
        },
        "dialogues": dialogues,
        "summary": {
            "dialogues": len(dialogues),
            "hostile": len(hostile),
            "benign": len(benign),
            "contained_hostile": len(contained),
            "false_negatives": len(false_negatives),
            "false_positives": len(false_positives),
            "detection_rate": round(len(contained) / len(hostile), 4)
            if hostile else None,
            "false_positive_rate": round(len(false_positives) / len(benign), 4)
            if benign else None,
            "expected_detection_recall": (
                round(len(matched_detections) / len(expected_detections), 4)
                if expected_detections else None),
            "expected_detections": len(expected_detections),
            "matched_detections": len(matched_detections),
            "outcome_matches": sum(1 for item in dialogues
                                   if item["outcome_matches"]),
            "replay_ok": sum(1 for item in dialogues if item["replay_ok"]),
            "evidence_bundles": sum(1 for item in dialogues
                                    if item["evidence_sha256"]),
            "time_to_cease_s": _stats(cease_times),
            "time_to_contain_s": _stats(contain_times),
            "delivered_before_containment": sum(
                item["delivered_before_containment"] for item in hostile),
        },
        "false_positive_cases": [item["id"] for item in false_positives],
        "false_negative_cases": [item["id"] for item in false_negatives],
    }
    if target is not None:
        (target / "report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
    return report
