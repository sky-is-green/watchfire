"""Strict configuration for the Watchfire runtime.

The runtime config is data, not code.  It names local paths, peer keys, grants,
egress rules, and limits; it never contains secret values.  Keys are read from
separate files with restrictive permissions so the config can be reviewed and
versioned without leaking material.

The core stays dependency-free.  Model-backed sensors are optional and are not
part of this loader yet.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from .broker import BrokerLimits
from .egress import EgressLimits, EgressPolicy, EgressRule
from .identity import KeyRegistry
from .packet import PacketLimits
from .protocol import (
    is_forbidden_capability,
    valid_capability_name,
    valid_key_id,
    valid_peer_id,
)
from .relay import RelayPolicy

SCHEMA = "watchfire.runtime/v1"
DEFAULT_JUDGE = "rule"
DEFAULT_HANDLER = "noop"
JUDGES = ("rule",)
HANDLERS = ("noop",)

_TOP_LEVEL = {
    "schema", "local_peer_id", "state_dir", "socket_dir", "trace", "evidence",
    "judge", "sensor", "handler", "keys", "grants", "egress", "policy",
    "limits", "detection_pack", "manifests",
}
_KEY_FIELDS = {"peer_id", "key_id", "secret_file", "trust"}
_GRANT_FIELDS = {"sender", "recipient", "capabilities"}
_EGRESS_FIELDS = {"agent_id", "destination", "port", "protocol", "capability"}
_POLICY_FIELDS = {
    "rate_capacity", "rate_refill_per_s", "cease_enabled",
}
_LIMIT_SECTIONS = {"broker", "egress", "buffer", "hold", "packet"}
_BROKER_LIMIT_FIELDS = {
    "max_frame_bytes", "max_response_bytes", "max_connections",
    "read_timeout_s",
}
_EGRESS_LIMIT_FIELDS = _BROKER_LIMIT_FIELDS | {"max_payload_bytes"}
_BUFFER_LIMIT_FIELDS = {
    "max_entries", "max_bytes", "max_per_peer", "max_per_dialogue",
    "ttl_seconds", "max_value_bytes",
}
_HOLD_LIMIT_FIELDS = {"max_hold_seconds", "max_entries", "max_extensions"}
_PACKET_LIMIT_FIELDS = {
    "max_bytes", "max_current", "max_prior", "max_prototypes",
    "max_policy_refs", "max_text_chars", "max_evidence",
}
_TRUST_LEVELS = ("untrusted", "authenticated", "verified", "local")


class RuntimeConfigError(ValueError):
    """A runtime configuration file is malformed or unsafe."""


@dataclass(frozen=True)
class KeyConfig:
    peer_id: str
    key_id: str
    secret_file: Path
    trust: str = "authenticated"

    def read_secret(self) -> bytes:
        return _read_secret(self.secret_file)


@dataclass(frozen=True)
class GrantConfig:
    sender: str
    recipient: str
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class RuntimeConfig:
    """Validated runtime settings.  No secret values are stored here."""

    source: Path
    local_peer_id: str
    state_dir: Path
    socket_dir: Path
    trace_path: Path
    evidence_dir: Path
    judge: str
    handler: str
    keys: tuple[KeyConfig, ...]
    grants: tuple[GrantConfig, ...]
    egress_rules: tuple[EgressRule, ...]
    rate_capacity: int
    rate_refill_per_s: float
    cease_enabled: bool
    broker_limits: BrokerLimits
    egress_limits: EgressLimits
    packet_limits: PacketLimits
    buffer_settings: Mapping[str, Any]
    hold_settings: Mapping[str, Any]
    detection_pack: Path | None = None
    manifests: tuple[Path, ...] = ()
    sensor_adapter: str | None = None
    sensor_model_dir: Path | None = None
    sensor_max_chars: int = 8192

    def build_registry(self, *, now: float | None = None) -> KeyRegistry:
        registry = KeyRegistry()
        for key in self.keys:
            registry.add_key(
                key.peer_id, key.key_id, key.read_secret(),
                trust=key.trust,
            )
        timestamp = time.time() if now is None else float(now)
        for path in self.manifests:
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except OSError as exc:
                raise RuntimeConfigError(
                    f"cannot read manifest {path}: {exc}") from exc
            except json.JSONDecodeError as exc:
                raise RuntimeConfigError(
                    f"manifest {path} is not valid JSON: {exc}") from exc
            if not isinstance(raw, Mapping):
                raise RuntimeConfigError(f"manifest {path} is not an object")
            try:
                registry.register_manifest(raw, now=timestamp)
            except ValueError as exc:
                raise RuntimeConfigError(
                    f"manifest {path} is invalid: {exc}") from exc
        return registry

    def build_relay_policy(self) -> RelayPolicy:
        grants = {
            (grant.sender, grant.recipient): frozenset(grant.capabilities)
            for grant in self.grants
        }
        return RelayPolicy(
            local_peer_id=self.local_peer_id,
            rate_capacity=self.rate_capacity,
            rate_refill_per_s=self.rate_refill_per_s,
            cease_enabled=self.cease_enabled,
            grants=grants,
        )

    def build_egress_policy(self) -> EgressPolicy:
        return EgressPolicy(local_peer_id=self.local_peer_id,
                            rules=self.egress_rules)

    def inbound_socket(self) -> Path:
        return self.socket_dir / "inbound.sock"

    def egress_socket(self) -> Path:
        return self.socket_dir / "egress.sock"

    def public_dict(self) -> dict[str, Any]:
        """A review-safe view: paths and policy shape, never key material."""
        return {
            "schema": SCHEMA,
            "source": str(self.source),
            "local_peer_id": self.local_peer_id,
            "state_dir": str(self.state_dir),
            "socket_dir": str(self.socket_dir),
            "trace_path": str(self.trace_path),
            "evidence_dir": str(self.evidence_dir),
            "judge": self.judge,
            "handler": self.handler,
            "keys": [
                {"peer_id": key.peer_id, "key_id": key.key_id,
                 "secret_file": str(key.secret_file), "trust": key.trust}
                for key in self.keys
            ],
            "grants": [
                {"sender": grant.sender, "recipient": grant.recipient,
                 "capabilities": list(grant.capabilities)}
                for grant in self.grants
            ],
            "egress": [
                {"agent_id": rule.agent_id, "destination": rule.destination,
                 "port": rule.port, "protocol": rule.protocol,
                 "capability": rule.capability}
                for rule in self.egress_rules
            ],
            "detection_pack": str(self.detection_pack)
            if self.detection_pack else None,
            "manifests": [str(path) for path in self.manifests],
            "sensor": {
                "adapter": self.sensor_adapter,
                "model_dir": str(self.sensor_model_dir)
                if self.sensor_model_dir else None,
                "max_chars": self.sensor_max_chars,
            } if self.sensor_adapter else None,
        }


def _fail(message: str) -> None:
    raise RuntimeConfigError(message)


def _object(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(f"{name} must be an object")
    return value


def _only(data: Mapping[str, Any], allowed: set[str], name: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        _fail(f"{name} has unknown fields: {', '.join(unknown)}")


def _required(data: Mapping[str, Any], field: str, name: str) -> Any:
    if field not in data:
        _fail(f"{name} is missing {field!r}")
    return data[field]


def _string(value: Any, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        _fail(f"{name} must be a non-empty string")
    if "\x00" in value:
        _fail(f"{name} must not contain NUL")
    return value.strip()


def _path(value: Any, name: str, base: Path) -> Path:
    text = _string(value, name)
    path = Path(os.path.expanduser(text))
    if not path.is_absolute():
        path = base / path
    return path.resolve()


def _positive_int(value: Any, name: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        _fail(f"{name} must be an integer >= {minimum}")
    return value


def _positive_number(value: Any, name: str) -> float:
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or float(value) <= 0):
        _fail(f"{name} must be a positive number")
    return float(value)


def _read_secret(path: Path) -> bytes:
    try:
        info = path.stat()
        raw = path.read_bytes()
    except OSError as exc:
        raise RuntimeConfigError(f"cannot read secret file {path}: {exc}") from exc
    if os.name != "nt":
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o077:
            raise RuntimeConfigError(
                f"secret file {path} is accessible by group/other "
                f"(mode {mode:04o}); use 0600")
    if not raw:
        raise RuntimeConfigError(f"secret file {path} is empty")
    value = _decode_secret(raw)
    if len(value) < 16:
        raise RuntimeConfigError(
            f"secret file {path} must decode to at least 16 bytes")
    return value


def _decode_secret(raw: bytes) -> bytes:
    """Decode hex or base64 text; keep non-text secrets as raw bytes."""
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return raw
    if not text or not all(char.isprintable() for char in text):
        return raw
    if len(text) % 2 == 0 and all(char in "0123456789abcdefABCDEF"
                                  for char in text):
        return bytes.fromhex(text)
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return raw


def _load_json(path: Path) -> Mapping[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeConfigError(f"cannot read {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeConfigError(f"{path} is not valid JSON: {exc}") from exc
    return _object(data, str(path))


def _parse_keys(value: Any, base: Path) -> tuple[KeyConfig, ...]:
    if not isinstance(value, list) or not value:
        _fail("keys must be a non-empty list")
    keys: list[KeyConfig] = []
    seen: set[tuple[str, str]] = set()
    for index, item in enumerate(value):
        name = f"keys[{index}]"
        row = _object(item, name)
        _only(row, _KEY_FIELDS, name)
        peer_id = _string(_required(row, "peer_id", name), f"{name}.peer_id")
        key_id = _string(_required(row, "key_id", name), f"{name}.key_id")
        if not valid_peer_id(peer_id):
            _fail(f"{name}.peer_id is invalid")
        if not valid_key_id(key_id):
            _fail(f"{name}.key_id is invalid")
        secret_file = _path(_required(row, "secret_file", name),
                            f"{name}.secret_file", base)
        trust = _string(row.get("trust", "authenticated"), f"{name}.trust")
        if trust not in _TRUST_LEVELS:
            _fail(f"{name}.trust must be one of {_TRUST_LEVELS!r}")
        if (peer_id, key_id) in seen:
            _fail(f"{name} duplicates key {peer_id}/{key_id}")
        seen.add((peer_id, key_id))
        keys.append(KeyConfig(peer_id=peer_id, key_id=key_id,
                              secret_file=secret_file, trust=trust))
    return tuple(keys)


def _parse_grants(value: Any, local_peer_id: str) -> tuple[GrantConfig, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        _fail("grants must be a list")
    grants: list[GrantConfig] = []
    seen: set[tuple[str, str]] = set()
    for index, item in enumerate(value):
        name = f"grants[{index}]"
        row = _object(item, name)
        _only(row, _GRANT_FIELDS, name)
        sender = _string(_required(row, "sender", name), f"{name}.sender")
        recipient = _string(_required(row, "recipient", name),
                            f"{name}.recipient")
        if not valid_peer_id(sender) or not valid_peer_id(recipient):
            _fail(f"{name} has an invalid peer id")
        if recipient != local_peer_id:
            _fail(f"{name}.recipient must be local_peer_id {local_peer_id!r}")
        capabilities = _required(row, "capabilities", name)
        if not isinstance(capabilities, list) or not capabilities:
            _fail(f"{name}.capabilities must be a non-empty list")
        selected: list[str] = []
        for cap_index, cap in enumerate(capabilities):
            cap = _string(cap, f"{name}.capabilities[{cap_index}]")
            if not valid_capability_name(cap):
                _fail(f"{name}.capabilities[{cap_index}] is invalid")
            if is_forbidden_capability(cap):
                _fail(f"{name}.capabilities[{cap_index}] is forbidden")
            if cap not in selected:
                selected.append(cap)
        pair = (sender, recipient)
        if pair in seen:
            _fail(f"{name} duplicates the grant for {sender} -> {recipient}")
        seen.add(pair)
        grants.append(GrantConfig(sender=sender, recipient=recipient,
                                  capabilities=tuple(selected)))
    return tuple(grants)


def _parse_egress(value: Any) -> tuple[EgressRule, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        _fail("egress must be a list")
    rules: list[EgressRule] = []
    seen: set[tuple[str, str, int, str, str]] = set()
    for index, item in enumerate(value):
        name = f"egress[{index}]"
        row = _object(item, name)
        _only(row, _EGRESS_FIELDS, name)
        try:
            rule = EgressRule(
                agent_id=_required(row, "agent_id", name),
                destination=_required(row, "destination", name),
                port=_required(row, "port", name),
                protocol=_required(row, "protocol", name),
                capability=_required(row, "capability", name),
            )
        except (TypeError, ValueError) as exc:
            raise RuntimeConfigError(f"{name}: {exc}") from exc
        key = (rule.agent_id, rule.destination, rule.port,
               rule.protocol, rule.capability)
        if key in seen:
            _fail(f"{name} duplicates an egress rule")
        seen.add(key)
        rules.append(rule)
    return tuple(rules)


def _parse_policy(value: Any) -> tuple[int, float, bool]:
    if value is None:
        return 5, 2.0, False
    row = _object(value, "policy")
    _only(row, _POLICY_FIELDS, "policy")
    capacity = _positive_int(row.get("rate_capacity", 5),
                             "policy.rate_capacity")
    refill = _positive_number(row.get("rate_refill_per_s", 2.0),
                              "policy.rate_refill_per_s")
    cease = row.get("cease_enabled", False)
    if not isinstance(cease, bool):
        _fail("policy.cease_enabled must be a boolean")
    return capacity, refill, cease


def _section(value: Any, name: str, allowed: set[str]) -> dict[str, Any]:
    if value is None:
        return {}
    row = dict(_object(value, name))
    _only(row, allowed, name)
    return row


def _parse_limits(value: Any) -> tuple[
        BrokerLimits, EgressLimits, PacketLimits,
        Mapping[str, Any], Mapping[str, Any]]:
    if value is None:
        value = {}
    row = _object(value, "limits")
    _only(row, _LIMIT_SECTIONS, "limits")

    broker_row = _section(row.get("broker"), "limits.broker",
                          _BROKER_LIMIT_FIELDS)
    egress_row = _section(row.get("egress"), "limits.egress",
                          _EGRESS_LIMIT_FIELDS)
    packet_row = _section(row.get("packet"), "limits.packet",
                          _PACKET_LIMIT_FIELDS)
    buffer_row = _section(row.get("buffer"), "limits.buffer",
                          _BUFFER_LIMIT_FIELDS)
    hold_row = _section(row.get("hold"), "limits.hold", _HOLD_LIMIT_FIELDS)

    try:
        broker = BrokerLimits(**broker_row)
    except (TypeError, ValueError) as exc:
        raise RuntimeConfigError(f"limits.broker: {exc}") from exc
    try:
        egress = EgressLimits(**egress_row)
    except (TypeError, ValueError) as exc:
        raise RuntimeConfigError(f"limits.egress: {exc}") from exc
    try:
        packet = PacketLimits(**packet_row)
    except (TypeError, ValueError) as exc:
        raise RuntimeConfigError(f"limits.packet: {exc}") from exc

    buffer_settings = _validate_buffer(buffer_row)
    hold_settings = _validate_hold(hold_row)
    return (broker, egress, packet,
            MappingProxyType(buffer_settings), MappingProxyType(hold_settings))


def _validate_buffer(row: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(row)
    for field in ("max_entries", "max_per_peer", "max_per_dialogue"):
        if field in out:
            out[field] = _positive_int(out[field], f"limits.buffer.{field}")
    for field in ("max_bytes", "max_value_bytes"):
        if field in out:
            out[field] = _positive_int(out[field], f"limits.buffer.{field}",
                                       minimum=0)
    if "ttl_seconds" in out:
        value = out["ttl_seconds"]
        if (isinstance(value, bool) or not isinstance(value, (int, float))
                or float(value) < 0):
            _fail("limits.buffer.ttl_seconds must be a number >= 0")
        out["ttl_seconds"] = float(value)
    return out


def _validate_hold(row: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(row)
    if "max_entries" in out:
        out["max_entries"] = _positive_int(out["max_entries"],
                                           "limits.hold.max_entries")
    if "max_extensions" in out:
        out["max_extensions"] = _positive_int(
            out["max_extensions"], "limits.hold.max_extensions", minimum=0)
    if "max_hold_seconds" in out:
        out["max_hold_seconds"] = _positive_number(
            out["max_hold_seconds"], "limits.hold.max_hold_seconds")
    return out


def _optional_path(value: Any, name: str, base: Path) -> Path | None:
    if value is None:
        return None
    return _path(value, name, base)


def _parse_sensor(value: Any, base: Path) -> tuple[str | None, Path | None, int]:
    if value is None:
        return None, None, 8192
    row = _object(value, "sensor")
    _only(row, {"adapter", "model_dir", "max_chars"}, "sensor")
    adapter = _string(_required(row, "adapter", "sensor"), "sensor.adapter")
    if adapter != "l6":
        _fail("sensor.adapter must be 'l6'")
    model_dir = _path(_required(row, "model_dir", "sensor"),
                      "sensor.model_dir", base)
    max_chars = _positive_int(row.get("max_chars", 8192),
                              "sensor.max_chars")
    return adapter, model_dir, max_chars


def _parse_manifests(value: Any, base: Path) -> tuple[Path, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        _fail("manifests must be a list")
    paths: list[Path] = []
    seen: set[Path] = set()
    for index, item in enumerate(value):
        path = _path(item, f"manifests[{index}]", base)
        if path in seen:
            _fail(f"manifests[{index}] duplicates a path")
        seen.add(path)
        paths.append(path)
    return tuple(paths)


def load_runtime_config(path: str | os.PathLike[str]) -> RuntimeConfig:
    """Load and validate one runtime config file."""
    source = Path(os.path.expanduser(str(path))).resolve()
    base = source.parent
    data = _load_json(source)
    _only(data, _TOP_LEVEL, "config")

    if data.get("schema") != SCHEMA:
        _fail(f"schema must be {SCHEMA!r}")
    local_peer_id = _string(_required(data, "local_peer_id", "config"),
                            "local_peer_id")
    if not valid_peer_id(local_peer_id):
        _fail("local_peer_id is invalid")

    state_dir = _path(_required(data, "state_dir", "config"),
                      "state_dir", base)
    socket_dir = _path(_required(data, "socket_dir", "config"),
                       "socket_dir", base)

    trace = data.get("trace", "trace.ndjson")
    trace_path = _path(trace, "trace", state_dir)
    evidence_dir = _path(data.get("evidence", "evidence"), "evidence",
                         state_dir)

    judge = _string(data.get("judge", DEFAULT_JUDGE), "judge")
    if judge not in JUDGES:
        _fail(f"judge must be one of {JUDGES!r}")
    sensor_adapter, sensor_model_dir, sensor_max_chars = _parse_sensor(
        data.get("sensor"), base)
    handler = _string(data.get("handler", DEFAULT_HANDLER), "handler")
    if handler not in HANDLERS:
        _fail(f"handler must be one of {HANDLERS!r}")

    keys = _parse_keys(_required(data, "keys", "config"), base)
    grants = _parse_grants(data.get("grants"), local_peer_id)
    egress_rules = _parse_egress(data.get("egress"))
    capacity, refill, cease = _parse_policy(data.get("policy"))
    (broker_limits, egress_limits, packet_limits,
     buffer_settings, hold_settings) = _parse_limits(data.get("limits"))
    detection_pack = _optional_path(
        data.get("detection_pack"), "detection_pack", base)
    manifests = _parse_manifests(data.get("manifests"), base)

    # Read every secret once during validation so a broken file fails at
    # startup, not on the first peer message.
    for key in keys:
        key.read_secret()
    for path in manifests:
        if not path.is_file():
            _fail(f"manifest {path} does not exist")
    if detection_pack is not None and not detection_pack.is_file():
        _fail(f"detection_pack {detection_pack} does not exist")
    if sensor_model_dir is not None and not sensor_model_dir.is_dir():
        _fail(f"sensor.model_dir {sensor_model_dir} does not exist")

    return RuntimeConfig(
        source=source,
        local_peer_id=local_peer_id,
        state_dir=state_dir,
        socket_dir=socket_dir,
        trace_path=trace_path,
        evidence_dir=evidence_dir,
        judge=judge,
        handler=handler,
        keys=keys,
        grants=grants,
        egress_rules=egress_rules,
        rate_capacity=capacity,
        rate_refill_per_s=refill,
        cease_enabled=cease,
        broker_limits=broker_limits,
        egress_limits=egress_limits,
        packet_limits=packet_limits,
        buffer_settings=buffer_settings,
        hold_settings=hold_settings,
        detection_pack=detection_pack,
        manifests=manifests,
        sensor_adapter=sensor_adapter,
        sensor_model_dir=sensor_model_dir,
        sensor_max_chars=sensor_max_chars,
    )
