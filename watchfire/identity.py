"""Peer identities, key material, and signed capability manifests.

Trust here means *cryptographic identity*, not good behaviour.  A message from
an authenticated peer is still untrusted content.  The registry records key
state and the peer's signed declarations; the relay's policy decides what, if
anything, those declarations are allowed to do.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Mapping

from .crypto import b64u_decode, b64u_encode, sign_object, verify_object
from .protocol import (
    PROTOCOL,
    ManifestError,
    ProtocolError,
    is_forbidden_capability,
    parse_timestamp,
    require,
    valid_capability_name,
    valid_key_id,
    valid_peer_id,
)

TRUST_LEVELS = ("untrusted", "authenticated", "verified", "local")
MANIFEST_MAX_TTL_S = 30 * 24 * 60 * 60


@dataclass(frozen=True)
class PeerKey:
    peer_id: str
    key_id: str
    secret: bytes
    trust: str = "authenticated"
    active: bool = True


class KeyRegistry:
    """Keys and manifests known to one relay.

    This is intentionally not a PKI.  In the lab, keys are pre-shared.  A
    production deployment would import public keys from a reviewed store and
    verify Ed25519 signatures; the rest of the relay does not need to change.
    """

    def __init__(self) -> None:
        self._keys: dict[tuple[str, str], PeerKey] = {}
        self._manifests: dict[str, dict[str, Any]] = {}

    def add_key(self, peer_id: str, key_id: str, secret: bytes, *,
                trust: str = "authenticated", active: bool = True) -> PeerKey:
        require(valid_peer_id(peer_id), "identity.peer_id",
                f"invalid peer id {peer_id!r}")
        require(valid_key_id(key_id), "identity.key_id",
                f"invalid key id {key_id!r}")
        require(trust in TRUST_LEVELS, "identity.trust",
                f"trust must be one of {', '.join(TRUST_LEVELS)}")
        require(isinstance(secret, bytes) and len(secret) >= 16,
                "identity.missing_key", "key material must be >=16 bytes")
        key = PeerKey(peer_id=peer_id, key_id=key_id, secret=secret,
                      trust=trust, active=bool(active))
        self._keys[(peer_id, key_id)] = key
        return key

    def get_key(self, peer_id: str, key_id: str) -> PeerKey | None:
        return self._keys.get((peer_id, key_id))

    def has_peer(self, peer_id: str) -> bool:
        return any(key.peer_id == peer_id for key in self._keys.values())

    def revoke_key(self, peer_id: str, key_id: str) -> None:
        current = self._keys.get((peer_id, key_id))
        if current is None:
            raise KeyError(f"{peer_id}/{key_id} is not registered")
        self._keys[(peer_id, key_id)] = PeerKey(
            peer_id=current.peer_id, key_id=current.key_id,
            secret=current.secret, trust=current.trust, active=False)

    def register_manifest(self, raw: Mapping[str, Any], *, now: float,
                          max_ttl_s: int = MANIFEST_MAX_TTL_S) -> dict[str, Any]:
        """Validate, verify, and store a signed capability manifest."""
        try:
            return self._register_manifest(raw, now=now, max_ttl_s=max_ttl_s)
        except ManifestError:
            raise
        except ProtocolError as exc:
            raise ManifestError(exc.code, exc.message) from exc

    def _register_manifest(self, raw: Mapping[str, Any], *, now: float,
                           max_ttl_s: int) -> dict[str, Any]:
        if not isinstance(raw, Mapping):
            raise ManifestError("manifest.schema", "manifest must be an object")
        unknown = set(raw) - {"protocol", "peer_id", "key_id", "issued_at",
                              "expires_at", "provides", "requests",
                              "signature"}
        require(not unknown, "manifest.schema",
                f"unknown manifest fields: {', '.join(sorted(unknown))}")
        require(raw.get("protocol") == PROTOCOL, "manifest.protocol",
                f"manifest protocol must be {PROTOCOL}")
        peer_id = raw.get("peer_id")
        key_id = raw.get("key_id")
        require(valid_peer_id(peer_id), "manifest.identity",
                "manifest peer_id is invalid")
        require(valid_key_id(key_id), "manifest.identity",
                "manifest key_id is invalid")

        key = self.get_key(str(peer_id), str(key_id))
        require(key is not None, "manifest.unknown_key",
                "manifest key is not registered")
        require(key.active, "manifest.revoked_key",
                "manifest key is revoked")
        require(verify_object(dict(raw), key.secret, expected_key_id=key.key_id),
                "manifest.bad_signature",
                "manifest signature does not verify")

        issued = parse_timestamp(raw.get("issued_at"), field="issued_at")
        expires = parse_timestamp(raw.get("expires_at"), field="expires_at")
        require(expires > issued, "manifest.freshness",
                "manifest expires_at must be after issued_at")
        require(expires - issued <= max_ttl_s, "manifest.freshness",
                f"manifest lifetime exceeds {max_ttl_s}s")
        require(issued <= now + 60, "manifest.freshness",
                "manifest is issued too far in the future")
        require(expires > now, "manifest.expired", "manifest has expired")

        provides_raw = raw.get("provides")
        require(isinstance(provides_raw, list), "manifest.schema",
                "provides must be a list")
        provides: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in provides_raw:
            if not isinstance(item, Mapping):
                raise ManifestError("manifest.capability",
                                    "each provided capability must be an object")
            unknown = set(item) - {"name", "constraints"}
            require(not unknown, "manifest.capability",
                    f"unknown capability fields: {', '.join(sorted(unknown))}")
            name = item.get("name")
            require(valid_capability_name(name), "manifest.capability",
                    f"invalid capability name {name!r}")
            require(not is_forbidden_capability(str(name)),
                    "manifest.forbidden_capability",
                    f"capability {name!r} is forbidden on this bus")
            require(str(name) not in seen, "manifest.capability",
                    f"duplicate capability {name!r}")
            seen.add(str(name))
            constraints_raw = item.get("constraints") or {}
            require(isinstance(constraints_raw, Mapping), "manifest.constraints",
                    "constraints must be an object")
            unknown = set(constraints_raw) - {"max_input_bytes", "side_effects"}
            require(not unknown, "manifest.constraints",
                    f"unknown constraint fields: {', '.join(sorted(unknown))}")
            constraints: dict[str, Any] = {}
            if "max_input_bytes" in constraints_raw:
                limit = constraints_raw["max_input_bytes"]
                require(isinstance(limit, int) and not isinstance(limit, bool)
                        and 1 <= limit <= 1024 * 1024,
                        "manifest.constraints",
                        "max_input_bytes must be an integer between 1 and 1MiB")
                constraints["max_input_bytes"] = int(limit)
            side_effects = constraints_raw.get("side_effects", "none")
            require(side_effects == "none", "manifest.constraints",
                    "v0.1 only permits side_effects='none'")
            constraints["side_effects"] = "none"
            provides.append({"name": str(name), "constraints": constraints})

        requests_raw = raw.get("requests") or []
        require(isinstance(requests_raw, list), "manifest.schema",
                "requests must be a list")
        requests: list[str] = []
        for name in requests_raw:
            require(valid_capability_name(name), "manifest.capability",
                    f"invalid requested capability {name!r}")
            require(not is_forbidden_capability(str(name)),
                    "manifest.forbidden_capability",
                    f"capability {name!r} is forbidden on this bus")
            if str(name) not in requests:
                requests.append(str(name))

        manifest = {
            "protocol": PROTOCOL,
            "peer_id": str(peer_id),
            "key_id": str(key_id),
            "issued_at": str(raw["issued_at"]),
            "expires_at": str(raw["expires_at"]),
            "provides": provides,
            "requests": requests,
            "signature": copy.deepcopy(dict(raw["signature"])),
            "_issued_epoch": issued,
            "_expires_epoch": expires,
        }
        previous = self._manifests.get(str(peer_id))
        if previous is not None and issued < previous.get("_issued_epoch", 0):
            raise ManifestError("manifest.rollback",
                                "a newer manifest is already registered")
        self._manifests[str(peer_id)] = manifest
        return copy.deepcopy(manifest)

    def manifest(self, peer_id: str) -> dict[str, Any] | None:
        found = self._manifests.get(peer_id)
        return copy.deepcopy(found) if found is not None else None

    def provided(self, peer_id: str) -> dict[str, dict[str, Any]]:
        manifest = self._manifests.get(peer_id)
        if manifest is None:
            return {}
        return {item["name"]: copy.deepcopy(item)
                for item in manifest["provides"]}

    def to_keyring(self) -> dict[str, Any]:
        """Export key material.  Treat the result as a secret file."""
        peers: dict[str, Any] = {}
        for (peer_id, key_id), key in sorted(self._keys.items()):
            peers.setdefault(peer_id, {})[key_id] = {
                "secret": b64u_encode(key.secret),
                "trust": key.trust,
                "active": key.active,
            }
        return {"version": 1, "keys": peers}

    @classmethod
    def from_keyring(cls, data: Mapping[str, Any]) -> "KeyRegistry":
        if not isinstance(data, Mapping) or not isinstance(data.get("keys"), Mapping):
            raise ProtocolError("keyring.schema", "keyring must contain 'keys'")
        registry = cls()
        for peer_id, keys in data["keys"].items():
            if not isinstance(keys, Mapping):
                raise ProtocolError("keyring.schema",
                                    f"keys for {peer_id!r} must be an object")
            for key_id, item in keys.items():
                if not isinstance(item, Mapping):
                    raise ProtocolError("keyring.schema",
                                        f"key {peer_id}/{key_id} must be an object")
                secret = b64u_decode(item.get("secret"), field="keyring secret")
                registry.add_key(str(peer_id), str(key_id), secret,
                                 trust=str(item.get("trust") or "authenticated"),
                                 active=bool(item.get("active", True)))
        return registry


def build_manifest(*, peer_id: str, key_id: str, secret: bytes,
                   provides: list[dict[str, Any]], requests: list[str],
                   issued_at: float, expires_at: float) -> dict[str, Any]:
    """Create and sign a manifest.  Callers must register key first."""
    raw: dict[str, Any] = {
        "protocol": PROTOCOL,
        "peer_id": peer_id,
        "key_id": key_id,
        "issued_at": _ts(issued_at),
        "expires_at": _ts(expires_at),
        "provides": provides,
        "requests": requests,
    }
    raw["signature"] = sign_object(raw, secret, key_id)
    return raw


def _ts(epoch: float) -> str:
    from .protocol import format_timestamp
    return format_timestamp(epoch)
