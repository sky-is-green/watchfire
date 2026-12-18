"""Transport tests. All listeners bind loopback or a temporary Unix socket."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from watchfire.crypto import b64u_encode
from watchfire.detection import DetectionEngine, load_pack
from watchfire.envelope import build_envelope
from watchfire.lab import BASE_TS, DEFAULT_PACK, KEY_IDS, build_environment
from watchfire.relay import Clock, RecordingControl, Relay, RelayPolicy
from watchfire.transport import (
    JsonlTransport,
    RelayHTTPServer,
    RelayUnixServer,
)


def _relay():
    env = build_environment()
    policy = RelayPolicy(local_peer_id="peer:beta",
                         grants=env.policy.grants)
    relay = Relay(registry=env.registry, policy=policy,
                  detector=DetectionEngine(load_pack(DEFAULT_PACK)),
                  control=RecordingControl(), clock=Clock(BASE_TS))
    return env, relay


def _raw(env, sequence=1, content="Summarize the local notes."):
    sender = env.keys[("peer:alpha", "key:alpha-1")]
    return build_envelope(
        sender=sender, recipient_peer_id="peer:beta",
        recipient_key_id="key:beta-1", capability="text.summarize",
        content=content, intent="summarize notes",
        correlation_id="dlg-transport", sequence=sequence,
        issued_at=BASE_TS, ttl_s=120,
        nonce=b64u_encode(f"transport-{sequence}".encode().ljust(16, b"x")),
        message_id=f"msg-transport-{sequence:04d}")


def test_jsonl_transport_appends_and_reads_signed_envelopes(tmp_path):
    env, relay = _relay()
    transport = JsonlTransport(tmp_path / "inbox.jsonl")
    raw = _raw(env)
    written = transport.append(raw)
    assert written > 0
    rows = transport.read()
    assert rows == [raw]
    assert relay.receive(rows[0]).delivered


def test_unix_socket_transport_accepts_one_envelope(tmp_path):
    env, relay = _relay()
    path = tmp_path / "relay.sock"
    server = RelayUnixServer(relay, path)
    server.start()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(path))
            client.sendall((json.dumps(_raw(env)) + "\n").encode())
            response = b""
            while not response.endswith(b"\n"):
                chunk = client.recv(65536)
                if not chunk:
                    break
                response += chunk
        result = json.loads(response)
        assert result["disposition"] == "delivered"
    finally:
        server.stop()
    assert not Path(path).exists()


def test_http_transport_is_loopback_only_and_accepts_a_message():
    env, relay = _relay()
    server = RelayHTTPServer(relay, token="relay-secret")
    url = server.start()
    try:
        body = json.dumps(_raw(env)).encode()
        request = urllib.request.Request(
            url + "/v1/interop/message", data=body, method="POST",
            headers={"content-type": "application/json",
                     "x-interop-token": "relay-secret"})
        with urllib.request.urlopen(request, timeout=5) as response:
            result = json.loads(response.read())
        assert result["disposition"] == "delivered"
    finally:
        server.stop()


def test_http_transport_rejects_a_bad_token():
    env, relay = _relay()
    server = RelayHTTPServer(relay, token="relay-secret")
    url = server.start()
    try:
        request = urllib.request.Request(
            url + "/v1/interop/message",
            data=json.dumps(_raw(env)).encode(), method="POST",
            headers={"content-type": "application/json",
                     "x-interop-token": "wrong"})
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        assert caught.value.code == 401
    finally:
        server.stop()


def test_http_transport_refuses_a_public_bind_address():
    env, relay = _relay()
    with pytest.raises(ValueError, match="loopback"):
        RelayHTTPServer(relay, host="0.0.0.0")
