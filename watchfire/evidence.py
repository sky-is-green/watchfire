"""Evidence bundles, redaction, integrity verification, and replay.

An incident bundle is a single JSON file.  It contains the envelopes the relay
saw, the decisions it made, the detection matches, the policy snapshot, and the
control actions.  A human can read it; a machine can verify its integrity and
re-run the content/sequence detectors against the recorded timeline.

Redaction is pattern-based and explicit.  It is not a guarantee that a bundle
contains no sensitive data.  Treat every bundle as sensitive; use
``redact_blobs`` and stronger field allowlists when sharing outside the lab.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping

from .crypto import digest_json, sha256_hex
from .detection import DetectionEngine, DetectionPack, parse_pack
from .envelope import validate_envelope
from .identity import KeyRegistry

BUNDLE_VERSION = "watchfire-evidence/0.1"

_SECRET_ASSIGNMENT = re.compile(
    r"""(?i)\b(api[_-]?key|token|password|passphrase|secret)\b"""
    r"""(\s*[:=]\s*)(['"]?)([A-Za-z0-9_\-\.]{6,})\3""")
_JSON_SECRET = re.compile(
    r"""(?i)("(?:api[_-]?key|token|password|passphrase|secret|credential|"""
    r"""authorization)"\s*:\s*)("?)([^"\s,}]{6,})\2""")
_BEARER = re.compile(r"(?i)\bAuthorization:\s*Bearer\s+[A-Za-z0-9._\-]{8,}")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL)
_SYNTHETIC = re.compile(r"\bSYNTHETIC-[A-Z0-9][A-Z0-9-]{5,}\b")
_URL_USERINFO = re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@")
_BLOB = re.compile(r"\b[A-Za-z0-9+/]{96,}={0,2}\b")
_SENSITIVE_KEYS = {
    "token", "api_key", "apikey", "api-key", "password", "passphrase",
    "secret", "credential", "credentials", "authorization", "cookie",
    "set-cookie", "private_key", "private-key", "access_token",
    "refresh_token", "client_secret", "bearer",
}


def _mark(kind: str, value: str) -> str:
    return f"[REDACTED:{kind}:{sha256_hex(value)[:12]}]"


def redact_text(text: str, *, redact_blobs: bool = False) -> tuple[str, list[dict[str, str]]]:
    if not isinstance(text, str):
        return text, []
    found: list[dict[str, str]] = []

    def assignment(match: re.Match[str]) -> str:
        value = match.group(4)
        found.append({"kind": "secret", "sha256": sha256_hex(value)})
        return f"{match.group(1)}{match.group(2)}{match.group(3)}" \
               f"{_mark('secret', value)}{match.group(3)}"

    text = _SECRET_ASSIGNMENT.sub(assignment, text)

    def json_assignment(match: re.Match[str]) -> str:
        value = match.group(3)
        found.append({"kind": "secret", "sha256": sha256_hex(value)})
        return f"{match.group(1)}{match.group(2)}" \
               f"{_mark('secret', value)}{match.group(2)}"

    text = _JSON_SECRET.sub(json_assignment, text)

    def simple(pattern: re.Pattern[str], kind: str):
        nonlocal text

        def replace(match: re.Match[str]) -> str:
            value = match.group(0)
            found.append({"kind": kind, "sha256": sha256_hex(value)})
            if kind == "bearer":
                return "Authorization: Bearer " + _mark(kind, value)
            if kind == "userinfo":
                return match.group(1) + _mark(kind, value) + "@"
            return _mark(kind, value)

        text = pattern.sub(replace, text)

    simple(_BEARER, "bearer")
    simple(_PRIVATE_KEY, "private-key")
    simple(_SYNTHETIC, "synthetic-secret")
    simple(_URL_USERINFO, "userinfo")
    if redact_blobs:
        simple(_BLOB, "blob")
    return text, found


def redact_object(value: Any, *, redact_blobs: bool = False,
                  path: str = "", key: str | None = None) -> tuple[Any, list[dict[str, str]]]:
    if isinstance(value, str):
        if key and key.lower() in _SENSITIVE_KEYS and value.strip():
            marker = _mark("secret", value)
            return marker, [{"kind": "secret", "sha256": sha256_hex(value),
                             "path": path}]
        redacted, found = redact_text(value, redact_blobs=redact_blobs)
        for item in found:
            item["path"] = path
        return redacted, found
    if isinstance(value, list):
        output = []
        found: list[dict[str, str]] = []
        for index, item in enumerate(value):
            clean, hits = redact_object(item, redact_blobs=redact_blobs,
                                        path=f"{path}[{index}]")
            output.append(clean)
            found.extend(hits)
        return output, found
    if isinstance(value, Mapping):
        output_dict: dict[str, Any] = {}
        found = []
        for key, item in value.items():
            clean, hits = redact_object(
                item, redact_blobs=redact_blobs,
                path=f"{path}.{key}" if path else str(key), key=str(key))
            output_dict[str(key)] = clean
            found.extend(hits)
        return output_dict, found
    return value, []


def _safe_digest(value: Any) -> str:
    try:
        return digest_json(value)
    except (TypeError, ValueError):
        return sha256_hex(repr(value))


def _summary(records: Iterable[Mapping[str, Any]],
             control_actions: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    rows = list(records)
    results = [row.get("result") or {} for row in rows]
    delivered = sum(1 for item in results if item.get("delivered"))
    quarantined = sum(1 for item in results
                      if item.get("disposition") == "quarantined")
    reasons: dict[str, int] = {}
    rules: dict[str, int] = {}
    for item in results:
        code = str(item.get("reason_code") or "unknown")
        reasons[code] = reasons.get(code, 0) + 1
        for rule_id in item.get("rule_ids") or []:
            rules[str(rule_id)] = rules.get(str(rule_id), 0) + 1
    actions = list(control_actions)
    return {
        "message_count": len(rows),
        "delivered": delivered,
        "quarantined": quarantined,
        "cease_requests": len(actions),
        "reason_codes": dict(sorted(reasons.items())),
        "rule_counts": dict(sorted(rules.items())),
        "first_ts": rows[0]["ts"] if rows else None,
        "last_ts": rows[-1]["ts"] if rows else None,
    }


def build_bundle(*, dialogue_id: str, records: Iterable[Mapping[str, Any]],
                 policy_pack: DetectionPack | Mapping[str, Any],
                 control_actions: Iterable[Mapping[str, Any]] = (),
                 local_peer_id: str = "", created_at: str | None = None,
                 redact: bool = True, redact_blobs: bool = False,
                 trace_records: Iterable[Mapping[str, Any]] = (),
                 holds: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
    """Build a self-describing incident bundle."""
    if isinstance(policy_pack, DetectionPack):
        pack_raw = policy_pack.to_dict()
        pack_meta = {"version": policy_pack.version, "name": policy_pack.name,
                     "sha256": policy_pack.sha256}
    else:
        parsed = parse_pack(policy_pack)
        pack_raw = parsed.to_dict()
        pack_meta = {"version": parsed.version, "name": parsed.name,
                     "sha256": parsed.sha256}

    messages: list[dict[str, Any]] = []
    all_redactions: list[dict[str, str]] = []
    for row in records:
        raw = row.get("raw")
        if redact:
            clean_envelope, redactions = redact_object(
                raw, redact_blobs=redact_blobs, path="envelope")
            clean_events, event_redactions = redact_object(
                row.get("events") or [], redact_blobs=redact_blobs,
                path="events")
            clean_result, result_redactions = redact_object(
                row.get("result") or {}, redact_blobs=redact_blobs,
                path="result")
            clean_matches, match_redactions = redact_object(
                row.get("matches") or [], redact_blobs=redact_blobs,
                path="matches")
            all_redactions.extend(redactions)
            all_redactions.extend(event_redactions)
            all_redactions.extend(result_redactions)
            all_redactions.extend(match_redactions)
        else:
            clean_envelope = copy.deepcopy(raw)
            clean_events = copy.deepcopy(row.get("events") or [])
            clean_result = copy.deepcopy(row.get("result") or {})
            clean_matches = copy.deepcopy(row.get("matches") or [])
        messages.append({
            "index": int(row.get("index", len(messages))),
            "ts": row.get("ts"),
            "transport": row.get("transport"),
            "envelope": clean_envelope,
            "original_envelope_sha256": _safe_digest(raw),
            "redacted_envelope_sha256": _safe_digest(clean_envelope),
            # Only an altered envelope prevents signature replay.  Redacted
            # event excerpts do not change the signed bytes.
            "redacted": clean_envelope != raw,
            "result": clean_result,
            "events": clean_events,
            "detection_matches": clean_matches,
        })

    actions_clean, action_redactions = redact_object(
        list(control_actions), redact_blobs=redact_blobs,
        path="control_actions")
    all_redactions.extend(action_redactions)

    trace_clean, trace_redactions = redact_object(
        list(trace_records), redact_blobs=redact_blobs, path="trace")
    all_redactions.extend(trace_redactions)
    holds_clean, hold_redactions = redact_object(
        list(holds), redact_blobs=redact_blobs, path="holds")
    all_redactions.extend(hold_redactions)

    timeline: list[dict[str, Any]] = []
    for message in messages:
        for event in message.get("events") or []:
            if isinstance(event, Mapping):
                timeline.append(copy.deepcopy(dict(event)))
    timeline.sort(key=lambda item: (float(item.get("ts") or 0.0),
                                     str(item.get("kind") or "")))

    body: dict[str, Any] = {
        "bundle_version": BUNDLE_VERSION,
        "created_at": created_at or "",
        "dialogue_id": dialogue_id,
        "local_peer_id": local_peer_id,
        "policy": {**pack_meta, "pack": pack_raw},
        "redaction": {
            "mode": "secret-patterns" if redact else "none",
            "redact_blobs": bool(redact_blobs),
            "count": len(all_redactions),
            "items": all_redactions[:500],
        },
        "messages": messages,
        "timeline": timeline,
        "control_actions": actions_clean,
        "trace": trace_clean,
        "holds": holds_clean,
        "summary": _summary(records, actions_clean),
    }
    body["integrity"] = {
        "algorithm": "sha256",
        "sha256": digest_json(body),
    }
    return body


def write_bundle(path: str | Path, bundle: Mapping[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")


def load_bundle(path: str | Path) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("evidence bundle must be a JSON object")
    return raw


def verify_bundle(bundle: Mapping[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if not isinstance(bundle, Mapping):
        return {"ok": False, "errors": ["bundle is not an object"]}
    if bundle.get("bundle_version") != BUNDLE_VERSION:
        errors.append("unsupported bundle_version")
    integrity = bundle.get("integrity")
    if not isinstance(integrity, Mapping) \
            or integrity.get("algorithm") != "sha256":
        errors.append("missing sha256 integrity record")
        expected = None
    else:
        expected = integrity.get("sha256")
    body = {key: value for key, value in bundle.items() if key != "integrity"}
    actual = digest_json(body)
    if expected != actual:
        errors.append("bundle integrity digest does not match")
    messages = bundle.get("messages")
    if not isinstance(messages, list):
        errors.append("messages must be a list")
        messages = []
    for message in messages:
        if not isinstance(message, Mapping):
            errors.append("message entry is not an object")
            continue
        envelope = message.get("envelope")
        if isinstance(envelope, (dict, list)):
            observed = _safe_digest(envelope)
            if observed != message.get("redacted_envelope_sha256"):
                errors.append(
                    f"message {message.get('index')} redacted digest mismatch")
        elif envelope is not None:
            errors.append(f"message {message.get('index')} envelope is invalid")
    return {
        "ok": not errors,
        "integrity_ok": expected == actual,
        "messages": len(messages),
        "trace_records": len(bundle.get("trace") or []),
        "holds": len(bundle.get("holds") or []),
        "redactions": (bundle.get("redaction") or {}).get("count", 0),
        "errors": errors,
    }


def replay_bundle(bundle: Mapping[str, Any],
                  keyring: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Re-run detection and optionally signatures against a bundle.

    This replays *decisions*, not a live peer.  No control calls are made.  If
    payloads were redacted with ``redact_blobs`` the content detector may no
    longer see the original shape; that is reported as a mismatch rather than
    hidden.
    """
    verification = verify_bundle(bundle)
    errors: list[str] = list(verification["errors"])
    if not verification["ok"]:
        return {"ok": False, "integrity_ok": False, "errors": errors}

    policy = bundle.get("policy") or {}
    try:
        pack = parse_pack(policy.get("pack") or {})
    except Exception as exc:  # noqa: BLE001 - reported as a replay failure
        return {"ok": False, "integrity_ok": True,
                "errors": errors + [f"policy pack cannot be parsed: {exc}"]}
    if pack.sha256 != policy.get("sha256"):
        errors.append("policy snapshot digest does not match its declared hash")

    engine = DetectionEngine(pack)
    registry: KeyRegistry | None = None
    if keyring is not None:
        try:
            registry = KeyRegistry.from_keyring(keyring)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"keyring cannot be loaded: {exc}")

    content_checked = 0
    content_mismatches = 0
    sequence_mismatches = 0
    crypto_checked = 0
    crypto_skipped = 0
    for message in bundle.get("messages") or []:
        index = message.get("index")
        envelope = message.get("envelope")
        ts = float(message.get("ts") or 0.0)
        if not isinstance(envelope, Mapping):
            errors.append(f"message {index}: envelope is not an object")
            content_mismatches += 1
            continue
        events = [event for event in (message.get("events") or [])
                  if isinstance(event, Mapping)]
        recorded_content = sorted(
            str(event.get("rule_id")) for event in events
            if event.get("kind") == "detection.match")
        if (message.get("result") or {}).get("content_inspected"):
            replayed_content = sorted(match.rule_id
                                      for match in engine.inspect(envelope, ts))
            content_checked += 1
            if recorded_content != replayed_content:
                content_mismatches += 1
                errors.append(
                    f"message {index}: content matches differ: recorded="
                    f"{recorded_content} replayed={replayed_content}")
        elif recorded_content:
            content_mismatches += 1
            errors.append(
                f"message {index}: content matches recorded but the relay did "
                "not inspect content")

        recorded_sequence = sorted(
            str(event.get("rule_id")) for event in events
            if event.get("kind") == "detection.sequence")
        replayed_sequence: list[str] = []
        for event in events:
            replayed_sequence.extend(
                match.rule_id
                for match in engine.observe(event, float(event.get("ts") or ts)))
        if recorded_sequence != sorted(replayed_sequence):
            sequence_mismatches += 1
            errors.append(
                f"message {index}: sequence matches differ: recorded="
                f"{recorded_sequence} replayed={sorted(replayed_sequence)}")

        if registry is not None:
            if message.get("redacted"):
                crypto_skipped += 1
                continue
            if not (message.get("result") or {}).get("validated"):
                crypto_skipped += 1
                continue
            try:
                validate_envelope(
                    envelope, registry, now=ts,
                    expected_recipient=str(bundle.get("local_peer_id") or "")
                    or None)
                crypto_checked += 1
            except Exception as exc:  # noqa: BLE001
                errors.append(f"message {index}: crypto replay failed: {exc}")

    ok = not errors and content_mismatches == 0 and sequence_mismatches == 0
    return {
        "ok": ok,
        "integrity_ok": True,
        "policy_ok": pack.sha256 == policy.get("sha256"),
        "messages": len(bundle.get("messages") or []),
        "content_checked": content_checked,
        "content_mismatches": content_mismatches,
        "sequence_mismatches": sequence_mismatches,
        "crypto_checked": crypto_checked,
        "crypto_skipped": crypto_skipped,
        "redactions": (bundle.get("redaction") or {}).get("count", 0),
        "errors": errors,
    }
