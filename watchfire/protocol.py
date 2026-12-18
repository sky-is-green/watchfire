"""Shared constants and validation helpers for the interop protocol.

This module is deliberately small and dependency-free.  It defines the wire
version, the identifier shapes, the capability vocabulary, and the error type
used by the rest of the protocol code.

Security note: a capability name is a declaration, not a grant.  The relay
checks the manifest *and* local policy before anything is delivered.  A name
being syntactically valid says nothing about whether it is safe.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

PROTOCOL = "hive-interop/0.1"

PEER_ID_RE = re.compile(r"^peer:[a-z0-9][a-z0-9._-]{0,63}$")
KEY_ID_RE = re.compile(r"^key:[a-z0-9][a-z0-9._-]{0,63}$")
MESSAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+){0,7}$")
TAINT_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

TRANSPORTS = ("jsonl", "http", "unix", "sandbox")
MEDIA_TYPES = ("text/plain", "text/markdown", "application/json")
TAINT_LEVELS = ("untrusted",)
DECISIONS = ("allow", "quarantine", "cease")

# Capabilities that are never legal on this bus.  The prefix rule is
# intentional: `filesystem.read` is not made safe by being read-only, because
# the relay cannot prove what a remote implementation actually does.
FORBIDDEN_CAPABILITY_PREFIXES = (
    "shell",
    "exec",
    "process",
    "filesystem",
    "credential",
    "secret",
    "network",
    "docker",
    "hive.control",
    "agent.spawn",
    "code.eval",
    "policy.modify",
    "grant.modify",
)

MAX_TTL_S = 300
MAX_CLOCK_SKEW_S = 30
MAX_PAYLOAD_BYTES = 16 * 1024
MAX_HOPS = 3
MAX_INTENT_CHARS = 280


class ProtocolError(ValueError):
    """A message, manifest, or policy violates the protocol.

    ``code`` is a stable machine-readable reason used in events and evidence.
    The human message is for an operator, not for automatic branching.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class ManifestError(ProtocolError):
    """The capability manifest is malformed or cannot be trusted."""


def is_forbidden_capability(name: str) -> bool:
    """Return True if ``name`` is outside the interop bus vocabulary."""
    lowered = str(name or "").strip().lower()
    for prefix in FORBIDDEN_CAPABILITY_PREFIXES:
        if lowered == prefix or lowered.startswith(prefix + "."):
            return True
    return False


def valid_peer_id(value: object) -> bool:
    return isinstance(value, str) and bool(PEER_ID_RE.match(value))


def valid_key_id(value: object) -> bool:
    return isinstance(value, str) and bool(KEY_ID_RE.match(value))


def valid_message_id(value: object) -> bool:
    return isinstance(value, str) and bool(MESSAGE_ID_RE.match(value))


def valid_correlation_id(value: object) -> bool:
    return isinstance(value, str) and bool(CORRELATION_ID_RE.match(value))


def valid_capability_name(value: object) -> bool:
    return isinstance(value, str) and bool(CAPABILITY_RE.match(value))


def parse_timestamp(value: object, *, field: str = "timestamp") -> float:
    """Parse an RFC3339 UTC timestamp into an epoch float."""
    if not isinstance(value, str) or not value.strip():
        raise ProtocolError("schema.timestamp",
                            f"{field} must be an RFC3339 string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ProtocolError("schema.timestamp",
                            f"{field} is not RFC3339: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ProtocolError("schema.timestamp",
                            f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc).timestamp()


def format_timestamp(epoch: float) -> str:
    return (datetime.fromtimestamp(float(epoch), timezone.utc)
            .isoformat(timespec="seconds").replace("+00:00", "Z"))


def require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise ProtocolError(code, message)
