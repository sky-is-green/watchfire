"""Transport adapters: signed JSONL files, loopback HTTP, and Unix sockets.

None of these adapters opens a public listener.  The HTTP server refuses a
non-loopback bind address.  The Unix socket is filesystem-local.  A real
deployment would put the relay behind the sandbox/network boundary, not expose
it to arbitrary hosts.
"""

from __future__ import annotations

import ipaddress
import json
import socketserver
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MAX_LINE = 1024 * 1024


class JsonlTransport:
    """Append-only signed-envelope spool.

    This is a file contract, not an execution queue.  A reader must still call
    the relay's validator; appending a line never causes an action.
    """

    def __init__(self, path: str | Path, *, fsync: bool = False) -> None:
        self.path = Path(path)
        self.fsync = bool(fsync)

    def append(self, envelope: dict[str, Any]) -> int:
        if not isinstance(envelope, dict):
            raise TypeError("envelope must be an object")
        line = json.dumps(envelope, sort_keys=True,
                          separators=(",", ":")) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            if self.fsync:
                import os
                os.fsync(handle.fileno())
        return len(line.encode("utf-8"))

    def read(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        rows: list[dict[str, Any]] = []
        with open(self.path, "r", encoding="utf-8",
                  errors="replace") as handle:
            for line in handle:
                text = line.strip()
                if not text:
                    continue
                try:
                    row = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
        return rows


def _is_loopback(host: str) -> bool:
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class RelayHTTPServer:
    """Minimal loopback HTTP front end for :class:`Relay`."""

    def __init__(self, relay: Any, *, host: str = "127.0.0.1", port: int = 0,
                 token: str = "") -> None:
        if not _is_loopback(host):
            raise ValueError("relay HTTP transport only binds loopback")
        self.relay = relay
        self.host = host
        self.port = int(port)
        self.token = token or ""
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        relay = self.relay
        token = self.token

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):  # noqa: N802 - stdlib API
                if self.path != "/v1/interop/message":
                    self._send(404, {"error": "not found"})
                    return
                if token and self.headers.get("x-interop-token") != token:
                    self._send(401, {"error": "bad relay token"})
                    return
                try:
                    length = int(self.headers.get("content-length") or 0)
                except ValueError:
                    self._send(400, {"error": "bad content-length"})
                    return
                if length <= 0 or length > MAX_LINE:
                    self._send(413, {"error": "message size out of range"})
                    return
                try:
                    raw = json.loads(self.rfile.read(length))
                except (ValueError, OSError):
                    self._send(400, {"error": "invalid JSON"})
                    return
                try:
                    result = relay.receive(raw, transport="http")
                except Exception as exc:  # noqa: BLE001 - never leak a trace
                    self._send(500, {"error": type(exc).__name__})
                    return
                self._send(200, result.to_dict())

            def _send(self, status: int, body: dict[str, Any]) -> None:
                payload = json.dumps(body, sort_keys=True).encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):  # pragma: no cover - quiet
                pass

        server = ThreadingHTTPServer((self.host, self.port), Handler)
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever,
                                        daemon=True)
        self._thread.start()
        return self.url

    @property
    def url(self) -> str:
        if self._server is None:
            raise RuntimeError("server is not started")
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


class _UnixHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        line = self.rfile.readline(MAX_LINE + 1)
        if not line or len(line) > MAX_LINE:
            self._reply({"ok": False, "error": "message too large"})
            return
        try:
            raw = json.loads(line)
        except ValueError:
            self._reply({"ok": False, "error": "invalid JSON"})
            return
        try:
            result = self.server.relay.receive(raw, transport="unix")  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001
            self._reply({"ok": False, "error": type(exc).__name__})
            return
        self._reply(result.to_dict())

    def _reply(self, body: dict[str, Any]) -> None:
        payload = (json.dumps(body, sort_keys=True) + "\n").encode("utf-8")
        self.wfile.write(payload)


class _UnixServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


class RelayUnixServer:
    """Unix-domain socket front end, for a peer confined to one host."""

    def __init__(self, relay: Any, path: str | Path) -> None:
        self.relay = relay
        self.path = Path(path)
        self._server: _UnixServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            mode = self.path.stat().st_mode
            if not stat.S_ISSOCK(mode):
                raise ValueError(f"refusing to replace non-socket {self.path}")
            self.path.unlink()
        server = _UnixServer(str(self.path), _UnixHandler)
        server.relay = self.relay
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever,
                                        daemon=True)
        self._thread.start()
        return self.path

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
