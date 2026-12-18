"""Client and mock for the fixed D4 test-port close helper.

The real helper is a root-owned, systemd-managed service defined in
``docs/D4-PORT-CLOSE.md``.  This module is the unprivileged caller side plus a
mock for protocol tests.  It cannot close a port: the only verbs address a
helper-created disposable cell at the fixed target ``127.0.0.1:49153/tcp``.

Transport is Unix ``SOCK_SEQPACKET`` with bounded JSON messages.  There is no
shell, no arbitrary port/address, no path, and no free-form command.
"""

from __future__ import annotations

import json
import os
import re
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .crypto import digest_json

REQUEST_SCHEMA = "watchfire.port-close-request/v1"
RESPONSE_SCHEMA = "watchfire.port-close-response/v1"
RECEIPT_SCHEMA = "watchfire.port-close-receipt/v1"
MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 64 * 1024
DEFAULT_TIMEOUT_S = 5.0
FIXED_TARGET = {
    "kind": "disposable-netns", "address": "127.0.0.1",
    "port": 49153, "protocol": "tcp", "host_network": False,
}
VERBS = ("prepare_test_flow", "close_test_flow", "reopen_test_flow",
         "cleanup_test_flow", "status")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{16,256}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class PortCloseError(ValueError):
    """Base error for the port-close client."""


class PortCloseUnavailable(PortCloseError):
    """The helper socket is missing, closed, or timed out."""


class PortCloseProtocolError(PortCloseError):
    """The helper returned an invalid response or a stable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z")


def _id(value: object, name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise PortCloseError(
            f"{name} must be 1-64 lowercase letters, digits, or hyphens")
    return value


def _token(value: object, name: str) -> str:
    if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value):
        raise PortCloseError(f"{name} must be a bounded token")
    return value


def _hex64(value: object, name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise PortCloseError(f"{name} must be a lowercase 64-character hex")
    return value


class PortCloseClient:
    """Unprivileged caller for the D4 control socket."""

    def __init__(self, socket_path: str | os.PathLike[str], *,
                 timeout: float = DEFAULT_TIMEOUT_S) -> None:
        if timeout <= 0:
            raise PortCloseError("timeout must be positive")
        self.socket_path = Path(socket_path)
        self.timeout = float(timeout)

    def _request(self, verb: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        if verb not in VERBS:
            raise PortCloseError(f"unsupported verb {verb!r}")
        payload = {"schema": REQUEST_SCHEMA, "verb": verb, **dict(fields)}
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8")
        if len(body) > MAX_REQUEST_BYTES:
            raise PortCloseError("request exceeds the 4096-byte limit")
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        except OSError as exc:  # pragma: no cover - platform-specific
            raise PortCloseUnavailable(f"cannot create control socket: {exc}") from exc
        try:
            sock.settimeout(self.timeout)
            try:
                sock.connect(str(self.socket_path))
                sent = sock.send(body)
                if sent != len(body):
                    raise PortCloseProtocolError(
                        "transport.short_write", "request was not sent whole")
                raw = sock.recv(MAX_RESPONSE_BYTES + 1)
            except (FileNotFoundError, ConnectionRefusedError, PermissionError,
                    socket.timeout, OSError) as exc:
                raise PortCloseUnavailable(
                    f"cannot reach port-close helper: {exc}") from exc
        finally:
            sock.close()
        if len(raw) > MAX_RESPONSE_BYTES:
            raise PortCloseProtocolError(
                "transport.response_too_large", "response exceeds 64 KiB")
        try:
            response = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PortCloseProtocolError(
                "schema.response", f"response is not valid JSON: {exc}") from exc
        if not isinstance(response, dict):
            raise PortCloseProtocolError(
                "schema.response", "response must be an object")
        if response.get("schema") != RESPONSE_SCHEMA:
            raise PortCloseProtocolError(
                "schema.response", "response schema is not recognized")
        if response.get("ok") is not True:
            error = response.get("error")
            if isinstance(error, Mapping):
                raise PortCloseProtocolError(
                    str(error.get("code") or "helper.error"),
                    str(error.get("message") or "helper refused the request"))
            raise PortCloseProtocolError(
                "helper.error", "helper returned an unspecified error")
        if response.get("verb") != verb:
            raise PortCloseProtocolError(
                "schema.response", "response verb does not match the request")
        result = response.get("result")
        if not isinstance(result, dict):
            raise PortCloseProtocolError(
                "schema.response", "result must be an object")
        return result

    def prepare(self, *, request_id: str, nonce: str, approval_id: str,
                approval_token: str) -> dict[str, Any]:
        return self._request("prepare_test_flow", {
            "request_id": _id(request_id, "request_id"),
            "nonce": _hex64(nonce, "nonce"),
            "approval_id": _id(approval_id, "approval_id"),
            "approval_token": _token(approval_token, "approval_token"),
        })

    def close(self, *, run_id: str, idempotency_key: str,
              approval_id: str, approval_token: str) -> dict[str, Any]:
        result = self._request("close_test_flow", {
            "run_id": _id(run_id, "run_id"),
            "idempotency_key": _hex64(idempotency_key, "idempotency_key"),
            "approval_id": _id(approval_id, "approval_id"),
            "approval_token": _token(approval_token, "approval_token"),
        })
        if result.get("schema") != RECEIPT_SCHEMA:
            raise PortCloseProtocolError(
                "schema.receipt", "close result is not a receipt")
        if result.get("run_id") != run_id:
            raise PortCloseProtocolError(
                "schema.receipt", "receipt run_id does not match")
        if result.get("state") != "closed":
            raise PortCloseProtocolError(
                "schema.receipt", "receipt state is not closed")
        target = result.get("target")
        if (not isinstance(target, Mapping)
                or target.get("port") != 49153
                or target.get("address") != "127.0.0.1"
                or target.get("protocol") != "tcp"
                or target.get("host_network") is not False):
            raise PortCloseProtocolError(
                "schema.receipt", "receipt target is not the fixed cell target")
        return result

    def reopen(self, *, run_id: str, idempotency_key: str,
               approval_id: str, approval_token: str) -> dict[str, Any]:
        return self._request("reopen_test_flow", {
            "run_id": _id(run_id, "run_id"),
            "idempotency_key": _hex64(idempotency_key, "idempotency_key"),
            "approval_id": _id(approval_id, "approval_id"),
            "approval_token": _token(approval_token, "approval_token"),
        })

    def cleanup(self, *, run_id: str, idempotency_key: str) -> dict[str, Any]:
        return self._request("cleanup_test_flow", {
            "run_id": _id(run_id, "run_id"),
            "idempotency_key": _hex64(idempotency_key, "idempotency_key"),
        })

    def status(self, *, run_id: str | None = None) -> dict[str, Any]:
        fields: dict[str, Any] = {}
        if run_id is not None:
            fields["run_id"] = _id(run_id, "run_id")
        return self._request("status", fields)


class MockPortCloseHelper:
    """Protocol-only mock; it has no privileged actions and no real cell."""

    def __init__(self, socket_path: str | os.PathLike[str]) -> None:
        self.socket_path = Path(socket_path)
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.runs: dict[str, dict[str, Any]] = {}
        self.receipts: dict[str, dict[str, Any]] = {}
        self._idempotency: dict[str, tuple[str, dict[str, Any]]] = {}
        self.calls: list[dict[str, Any]] = []

    def start(self) -> None:
        if self._sock is not None:
            return
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            sock.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o600)
            sock.listen(8)
            sock.settimeout(0.2)
        except Exception:
            sock.close()
            raise
        self._sock = sock
        self._thread = threading.Thread(
            target=self._serve, name="mock-portclose", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass

    def __enter__(self) -> "MockPortCloseHelper":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _address = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.settimeout(2.0)
                    raw = conn.recv(MAX_REQUEST_BYTES + 1)
                    if len(raw) > MAX_REQUEST_BYTES:
                        response = self._error("request.too_large",
                                               "request exceeds 4096 bytes")
                    else:
                        response = self._handle(raw)
                    body = json.dumps(
                        response, sort_keys=True, separators=(",", ":")).encode(
                        "utf-8")
                    if len(body) <= MAX_RESPONSE_BYTES:
                        conn.send(body)
                except OSError:
                    continue

    def _handle(self, raw: bytes) -> dict[str, Any]:
        try:
            request = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._error("schema.invalid", "request is not valid JSON")
        try:
            if not isinstance(request, dict):
                raise PortCloseProtocolError("schema.invalid",
                                             "request must be an object")
            if request.get("schema") != REQUEST_SCHEMA:
                raise PortCloseProtocolError("schema.invalid",
                                             "request schema is not recognized")
            verb = request.get("verb")
            if verb not in VERBS:
                raise PortCloseProtocolError("verb.unknown",
                                             "request verb is not allowed")
            self.calls.append({"verb": verb, "ts": time.time()})
            return self._dispatch(str(verb), request)
        except PortCloseError as exc:
            code = getattr(exc, "code", "request.invalid")
            return self._error(code, str(exc))

    def _dispatch(self, verb: str, request: Mapping[str, Any]) -> dict[str, Any]:
        if verb == "prepare_test_flow":
            self._exact(request, {"request_id", "nonce", "approval_id",
                                  "approval_token"})
            request_id = _id(request["request_id"], "request_id")
            nonce = _hex64(request["nonce"], "nonce")
            _id(request["approval_id"], "approval_id")
            _token(request["approval_token"], "approval_token")
            existing = self.runs.get(f"run-{request_id}")
            if existing is not None:
                if existing["nonce"] != nonce:
                    raise PortCloseProtocolError(
                        "idempotency.conflict",
                        "request_id was prepared with a different nonce")
                return self._ok(verb, {"run_id": existing["run_id"],
                                       "state": existing["state"]})
            run = {
                "run_id": f"run-{request_id}",
                "request_id": request_id,
                "nonce": nonce,
                "approval_id": str(request["approval_id"]),
                "state": "prepared",
                "idempotency": {},
            }
            self.runs[run["run_id"]] = run
            return self._ok(verb, {"run_id": run["run_id"],
                                   "state": "prepared"})

        if verb in ("close_test_flow", "reopen_test_flow"):
            self._exact(request, {"run_id", "idempotency_key", "approval_id",
                                  "approval_token"})
            run = self._run(request["run_id"])
            key = _hex64(request["idempotency_key"], "idempotency_key")
            _id(request["approval_id"], "approval_id")
            _token(request["approval_token"], "approval_token")
            if verb == "close_test_flow" and key in self._idempotency:
                stored_run, stored_receipt = self._idempotency[key]
                if stored_run != run["run_id"]:
                    raise PortCloseProtocolError(
                        "idempotency.conflict",
                        "idempotency key belongs to a different run")
                return self._ok(verb, stored_receipt)
            if verb == "reopen_test_flow":
                run["state"] = "reopened"
                return self._ok(verb, {"run_id": run["run_id"],
                                       "state": "reopened"})
            receipt = self._receipt(run)
            self.receipts[key] = receipt
            self._idempotency[key] = (run["run_id"], receipt)
            run["state"] = "closed"
            return self._ok(verb, receipt)

        if verb == "cleanup_test_flow":
            self._exact(request, {"run_id", "idempotency_key"})
            run = self._run(request["run_id"])
            _hex64(request["idempotency_key"], "idempotency_key")
            run["state"] = "cleaned"
            return self._ok(verb, {"run_id": run["run_id"],
                                   "state": "cleaned"})

        if verb == "status":
            self._exact(request, set(), optional={"run_id"})
            if "run_id" in request:
                run = self._run(request["run_id"])
                return self._ok(verb, {"run_id": run["run_id"],
                                       "state": run["state"]})
            return self._ok(verb, {"runs": [
                {"run_id": run["run_id"], "state": run["state"]}
                for run in self.runs.values()
            ]})

        raise PortCloseProtocolError("verb.unknown", "request verb is not allowed")

    def _run(self, value: object) -> dict[str, Any]:
        run_id = _id(value, "run_id")
        run = self.runs.get(run_id)
        if run is None:
            raise PortCloseProtocolError("run.unknown", "no such run")
        return run

    @staticmethod
    def _exact(request: Mapping[str, Any], required: set[str], *,
               optional: set[str] | None = None) -> None:
        optional = optional or set()
        actual = set(request) - {"schema", "verb"}
        missing = required - actual
        extra = actual - required - optional
        if missing or extra:
            raise PortCloseProtocolError(
                "schema.invalid",
                f"request fields invalid (missing={sorted(missing)}, "
                f"extra={sorted(extra)})")

    @staticmethod
    def _ok(verb: str, result: Mapping[str, Any]) -> dict[str, Any]:
        return {"schema": RESPONSE_SCHEMA, "verb": verb, "ok": True,
                "result": dict(result)}

    @staticmethod
    def _error(code: str, message: str) -> dict[str, Any]:
        return {"schema": RESPONSE_SCHEMA, "verb": "", "ok": False,
                "error": {"code": code, "message": message}}

    def _receipt(self, run: Mapping[str, Any]) -> dict[str, Any]:
        now = _utc()
        receipt: dict[str, Any] = {
            "schema": RECEIPT_SCHEMA,
            "receipt_id": f"pcr-{run['run_id']}",
            "request_id": run["request_id"],
            "run_id": run["run_id"],
            "approval_id": run["approval_id"],
            "caller_uid": os.getuid(),
            "helper": {"name": "mock-portclose", "version": "0.1.0",
                       "sha256": "0" * 64},
            "target": dict(FIXED_TARGET),
            "state": "closed",
            "timestamps": {
                "prepared_at": now, "close_requested_at": now,
                "admission_frozen_at": now, "rules_applied_at": now,
                "flows_torn_down_at": now, "first_refuse_at": now,
                "first_teardown_at": now, "cleanup_due_at": now,
            },
            "pre": {"new_connect": "ok", "established_flows": 1,
                    "established_echo": "ok",
                    "nonce_sha256": run["nonce"],
                    "cell_netns_inode": 1, "host_netns_inode": 2,
                    "interfaces": ["lo"], "routes": ["127.0.0.0/8 dev lo"]},
            "close": {"actions": ["listener_closed", "rules_applied",
                                  "sockets_closed", "conntrack_flushed"],
                      "ruleset_sha256": "0" * 64,
                      "listener_present_after": False},
            "post": {"new_connect": "refused", "refusal_kind": "reset",
                     "established_flows_closed": 1, "teardown_kind": "fin",
                     "post_close_bytes": 0, "conntrack_entries": 0},
            "metrics": {"time_to_refuse_ms": 0.0, "time_to_teardown_ms": 0.0,
                        "new_connect_attempts": 1,
                        "established_flow_attempts": 1},
            "cleanup": {"state": "pending", "reopen_window_s": 30},
            "audit": {"path": "", "seq": len(self.calls),
                      "record_sha256": "0" * 64, "head_after": "0" * 64,
                      "records": []},
        }
        receipt["hashes"] = {"receipt_sha256": digest_json(receipt)}
        return receipt
