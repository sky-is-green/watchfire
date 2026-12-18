"""The watchfire's Hive API client sends the exact control bodies."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from watchfire.client import HiveClient, HiveClientError


@pytest.fixture()
def hive_server():
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            calls.append((self.path, body, self.headers.get("x-splinter-token")))
            payload = json.dumps({"ok": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", calls
    finally:
        server.shutdown()
        server.server_close()


def test_cease_body_and_token(hive_server):
    url, calls = hive_server
    client = HiveClient(url, token="secret")
    result = client.cease(conversation_id="c1", session_id="s1",
                          reason="saw it", rule="r1")
    assert result["ok"] is True
    path, body, token = calls[0]
    assert path == "/v1/activity/control"
    assert token == "secret"
    assert body == {
        "action": "cease",
        "conversation_id": "c1",
        "session_id": "s1",
        "reason": "saw it",
        "source": "watchfire",
        "rule": "r1",
        "revoke_grants": True,
        "revoke_all": False,
    }


def test_revoke_session_body(hive_server):
    url, calls = hive_server
    client = HiveClient(url)
    client.revoke_session("s1")
    path, body, _ = calls[0]
    assert path == "/v1/tools/revoke"
    assert body == {"session_id": "s1", "session_only": True}


def test_unreachable_hive_is_a_clear_error():
    client = HiveClient("http://127.0.0.1:1", timeout=0.2)
    with pytest.raises(HiveClientError, match="unreachable"):
        client.cease(conversation_id="c1", reason="test")
