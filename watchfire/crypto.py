"""Canonical JSON, digests, and the lab's symmetric signature primitive.

The v0.1 lab uses HMAC-SHA256 with per-peer pre-shared secrets.  That proves
knowledge of a key to the relay and binds the envelope body, but it is **not**
non-repudiation: either side can forge a message.  Production should replace
``HS256`` with Ed25519 signatures over the same canonical body, with public
keys distributed out of band.  The envelope carries an algorithm identifier so
unknown algorithms are rejected rather than guessed at.

Nothing here should be used with real credentials.  Lab keys are derived from
public strings and exist only to make offline tests deterministic.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from .protocol import ProtocolError

SIGNATURE_ALGS = ("HS256",)
_HASH = hashlib.sha256


def canonical_json(value: Any) -> bytes:
    """Deterministic JSON used for signing and evidence digests.

    No NaN/Infinity, sorted keys, compact separators, UTF-8 output.  The same
    bytes must be produced by every implementation or signatures will not
    interoperate.
    """
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _HASH(data).hexdigest()


def digest_json(value: Any) -> str:
    return sha256_hex(canonical_json(value))


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(value: object, *, field: str = "base64") -> bytes:
    if not isinstance(value, str) or not value:
        raise ProtocolError("schema.base64", f"{field} must be non-empty")
    text = value.strip()
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode((text + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ProtocolError("schema.base64",
                            f"{field} is not base64url") from exc


def _signing_body(value: dict[str, Any]) -> bytes:
    return canonical_json({key: item for key, item in value.items()
                           if key != "signature"})


def sign_object(value: dict[str, Any], secret: bytes, key_id: str,
                *, alg: str = "HS256") -> dict[str, str]:
    if alg not in SIGNATURE_ALGS:
        raise ProtocolError("identity.unsupported_algorithm",
                            f"unsupported signature algorithm {alg!r}")
    if not isinstance(secret, bytes) or not secret:
        raise ProtocolError("identity.missing_key", "signing key is empty")
    mac = hmac.new(secret, _signing_body(value), _HASH).digest()
    return {"alg": alg, "key_id": key_id, "value": b64u_encode(mac)}


def verify_object(value: dict[str, Any], secret: bytes,
                  *, expected_key_id: str | None = None) -> bool:
    signature = value.get("signature")
    if not isinstance(signature, dict):
        return False
    alg = signature.get("alg")
    if alg not in SIGNATURE_ALGS:
        return False
    if expected_key_id is not None and signature.get("key_id") != expected_key_id:
        return False
    if not isinstance(secret, bytes) or not secret:
        return False
    try:
        supplied = b64u_decode(signature.get("value"), field="signature")
    except ProtocolError:
        return False
    expected = hmac.new(secret, _signing_body(value), _HASH).digest()
    return hmac.compare_digest(supplied, expected)


def lab_secret(peer_id: str, key_id: str) -> bytes:
    """Deterministic lab-only key material.  Never use outside mock peers."""
    return _HASH(f"watchfire-lab-key:{peer_id}:{key_id}".encode()).digest()
