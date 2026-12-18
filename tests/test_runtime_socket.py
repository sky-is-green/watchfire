"""Real Unix-socket end-to-end tests for the shared runtime."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import time
from pathlib import Path

from watchfire.crypto import b64u_encode
from watchfire.envelope import build_envelope
from watchfire.lab import LOCAL_PEER, build_environment, lab_secret
from watchfire.runtime import WatchfireRuntime
from watchfire.runtime_config import load_runtime_config

DESTINATION = "example.internal"
PORT = 443
PROTOCOL = "tcp"
PAYLOAD_SHA = hashlib.sha256(b"runtime-payload").hexdigest()


def _config(tmp_path: Path):
    for peer_id, key_id in (
        ("peer:alpha", "key:alpha-1"),
        (LOCAL_PEER, "key:beta-1"),
    ):
        secret = tmp_path / f"{peer_id.split(':', 1)[1]}.key"
        secret.write_bytes(base64.b64encode(lab_secret(peer_id, key_id)))
        if os.name != "nt":
            secret.chmod(0o600)
    data = {
        "schema": "watchfire.runtime/v1",
        "local_peer_id": LOCAL_PEER,
        "state_dir": "state",
        "socket_dir": "sockets",
        "judge": "rule",
        "handler": "noop",
        "keys": [
            {"peer_id": "peer:alpha", "key_id": "key:alpha-1",
             "secret_file": "alpha.key"},
            {"peer_id": LOCAL_PEER, "key_id": "key:beta-1",
             "secret_file": "beta.key"},
        ],
        "grants": [{
            "sender": "peer:alpha", "recipient": LOCAL_PEER,
            "capabilities": ["text.summarize"],
        }],
        "egress": [{
            "agent_id": "peer:alpha", "destination": DESTINATION,
            "port": PORT, "protocol": PROTOCOL, "capability": "net.fetch",
        }],
    }
    path = tmp_path / "runtime.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_runtime_config(path)


def _inbound(env, *, capability: str, message_id: str,
             dialogue: str = "dlg-runtime-in") -> bytes:
    sender = env.keys[("peer:alpha", "key:alpha-1")]
    raw = build_envelope(
        sender=sender,
        recipient_peer_id=LOCAL_PEER,
        recipient_key_id="key:beta-1",
        capability=capability,
        content="runtime test payload",
        intent="runtime socket test",
        correlation_id=dialogue,
        sequence=1,
        issued_at=time.time(),
        ttl_s=120,
        nonce=b64u_encode((message_id + "-nonce").encode()[:16].ljust(16, b"x")),
        message_id=message_id,
    )
    body = json.dumps(raw).encode("utf-8")
    return len(body).to_bytes(4, "big") + body


def _egress(env, *, capability: str, destination: str,
            request_id: str) -> bytes:
    sender = env.keys[("peer:alpha", "key:alpha-1")]
    request = {
        "schema": "watchfire.egress-request/v1",
        "request_id": request_id,
        "agent_id": "peer:alpha",
        "destination": destination,
        "port": PORT,
        "protocol": PROTOCOL,
        "capability": capability,
        "payload_sha256": PAYLOAD_SHA,
        "payload_bytes": 16,
    }
    raw = build_envelope(
        sender=sender,
        recipient_peer_id=LOCAL_PEER,
        recipient_key_id="key:beta-1",
        capability=capability,
        content=json.dumps(request, sort_keys=True, separators=(",", ":")),
        intent="runtime egress test",
        correlation_id="dlg-runtime-out",
        sequence=1,
        issued_at=time.time(),
        ttl_s=120,
        nonce=b64u_encode((request_id + "-nonce").encode()[:16].ljust(16, b"x")),
        message_id=request_id,
    )
    body = json.dumps(raw).encode("utf-8")
    return len(body).to_bytes(4, "big") + body


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = []
    while size:
        chunk = sock.recv(size)
        if not chunk:
            raise AssertionError("socket closed before the full frame arrived")
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def _round_trip(path: Path, frame: bytes) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5.0)
        sock.connect(str(path))
        sock.sendall(frame)
        length = int.from_bytes(_recv_exact(sock, 4), "big")
        return json.loads(_recv_exact(sock, length))


def test_inbound_allow_and_deny_over_socket(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    env = build_environment()
    runtime.start_serving()
    try:
        allowed = _round_trip(
            runtime.config.inbound_socket(),
            _inbound(env, capability="text.summarize",
                     message_id="msg-runtime-in-0001"),
        )
        assert allowed["status"] == "allowed"
        assert allowed["effective_action"] == "allow"
        assert allowed["response"]["accepted"] is True
        judged = [
            record for record in runtime.ledger.read_connection(
                "conn-msg-runtime-in-0001")
            if record.stage == "judged"
        ]
        assert judged[0].inference["labels"][0] in (
            "user_activity", "benign_unexpected")

        denied = _round_trip(
            runtime.config.inbound_socket(),
            _inbound(env, capability="text.classify",
                     message_id="msg-runtime-in-0002"),
        )
        assert denied["status"] == "dropped"
        assert denied["effective_action"] == "drop"
        assert denied["error_code"] == "policy.denied"
    finally:
        runtime.stop()
    verification = runtime.verify_ledger()
    assert verification["ok"] is True
    assert verification["records"] == 6


def test_egress_allow_and_deny_over_socket(tmp_path):
    runtime = WatchfireRuntime(_config(tmp_path), fsync=False)
    env = build_environment()
    runtime.start_serving()
    try:
        allowed = _round_trip(
            runtime.config.egress_socket(),
            _egress(env, capability="net.fetch", destination=DESTINATION,
                    request_id="msg-runtime-out-0001"),
        )
        assert allowed["status"] == "allowed"
        assert allowed["effective_action"] == "allow"
        assert allowed["response"]["authorized"] is True

        denied = _round_trip(
            runtime.config.egress_socket(),
            _egress(env, capability="net.fetch", destination="other.internal",
                    request_id="msg-runtime-out-0002"),
        )
        assert denied["status"] == "dropped"
        assert denied["effective_action"] == "drop"
        assert denied["error_code"] == "policy.denied"
    finally:
        runtime.stop()
    verification = runtime.verify_ledger()
    assert verification["ok"] is True
    assert verification["records"] == 6
