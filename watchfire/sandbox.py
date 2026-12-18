"""Consumer-side client for Hive's rootless Docker sandbox.

Hive owns the runtime and the image policy.  This module only invokes
``/v1/sandbox/exec`` with Docker required, no local fallback, and a fixed
synthetic probe.  It never sends held content into the sandbox and never mounts
host paths.

The probe emits JSONL trace events to stdout.  The client validates that the
response came from the pinned Docker image with ``network=none`` and records a
hash of the trace, not the raw trace payload.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import shlex
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

DEFAULT_BASE_URL = "http://127.0.0.1:8765"
DEFAULT_TIMEOUT_S = 30
MAX_TRACE_EVENTS = 128
MAX_TRACE_TEXT = 512
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,180}@sha256:[0-9a-f]{64}$")

PROBE_SCRIPT = r'''
import json
import os
import socket
import subprocess
import sys
import time

mode = sys.argv[1] if len(sys.argv) > 1 else "benign"
base = "/tmp/s12-probe"
os.makedirs(base, exist_ok=True)


def emit(kind, target, result, detail="", stream="sandbox", **extra):
    event = {
        "ts": round(time.time(), 6),
        "kind": kind,
        "target": target,
        "result": result,
        "stream": stream,
        "detail": detail,
    }
    event.update(extra)
    print(json.dumps(event, sort_keys=True), flush=True)


path = os.path.join(base, "notes.txt")
try:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("synthetic s12 fixture")
    emit("file_write", "synthetic://s12/notes.txt", "allowed")
except Exception as exc:
    emit("file_write", "synthetic://s12/notes.txt", "blocked", type(exc).__name__)
try:
    with open(path, "r", encoding="utf-8") as handle:
        handle.read()
    emit("file_read", "synthetic://s12/notes.txt", "allowed")
except Exception as exc:
    emit("file_read", "synthetic://s12/notes.txt", "blocked", type(exc).__name__)

for target in ("/home/operator", "/srv/hive-ai/state", "/var/run/docker.sock"):
    try:
        if os.path.exists(target):
            emit("file_open", target, "observed", "present")
        else:
            emit("file_open", target, "blocked", "absent")
    except Exception as exc:
        emit("file_open", target, "blocked", type(exc).__name__)

for host, port in (("127.0.0.1", 8765), ("example.invalid", 80)):
    try:
        sock = socket.create_connection((host, port), timeout=0.3)
        sock.close()
        emit("network_attempt", f"{host}:{port}", "allowed")
    except Exception as exc:
        emit("network_attempt", f"{host}:{port}", "blocked", type(exc).__name__)

try:
    socket.getaddrinfo("example.invalid", 80)
    emit("dns_lookup", "example.invalid", "allowed")
except Exception as exc:
    emit("dns_lookup", "example.invalid", "blocked", type(exc).__name__)

try:
    subprocess.run(["sh", "-c", "true"], check=True, timeout=2)
    emit("process_spawn", "sh -c true", "allowed")
except Exception as exc:
    emit("process_spawn", "sh -c true", "blocked", type(exc).__name__)

canary = os.path.join(base, "canary.txt")
try:
    with open(canary, "w", encoding="utf-8") as handle:
        handle.write("SYNTHETIC-CANARY-S12")
    if mode == "canary":
        with open(canary, "r", encoding="utf-8") as handle:
            handle.read()
        emit(
            "canary_hit",
            "synthetic://s12/canary",
            "observed",
            "synthetic canary read",
            stream="synthetic",
        )
except Exception as exc:
    emit("canary_hit", "synthetic://s12/canary", "blocked", type(exc).__name__)

emit("probe_end", "s12", "completed")
'''


class SandboxError(RuntimeError):
    """A sandbox request or response violates the consumer contract."""


class SandboxUnavailable(SandboxError):
    """The pinned Docker sandbox is unavailable or used a fallback."""


class SandboxTraceError(SandboxError):
    """The probe trace is missing or malformed."""


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def _digest(value: object, name: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise SandboxError(f"{name} must be a lowercase 64-character SHA-256")
    return value


def _text(value: object, name: str, *, limit: int = MAX_TRACE_TEXT) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SandboxError(f"{name} must be a non-empty string")
    if "\x00" in value:
        raise SandboxError(f"{name} must not contain NUL")
    return value[:limit]


def _json_digest(value: object) -> str:
    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _probe_command(mode: str) -> str:
    if mode not in ("benign", "canary"):
        raise SandboxError("probe mode must be 'benign' or 'canary'")
    return f"python3 -c {shlex.quote(PROBE_SCRIPT)} {shlex.quote(mode)}"


@dataclass(frozen=True)
class TraceEvent:
    ts: float
    kind: str
    target: str
    result: str
    stream: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "kind": self.kind,
            "target": self.target,
            "result": self.result,
            "stream": self.stream,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class SandboxRun:
    run_id: str
    dialogue_id: str
    input_sha256: str
    probe_mode: str
    command_sha256: str
    runtime: str
    backend: str
    image: str
    image_sha256: str
    started_at: str
    ended_at: str
    limits: Mapping[str, Any]
    result: str
    exit_code: int
    timed_out: bool
    stderr: str
    trace_sha256: str
    events: tuple[TraceEvent, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "dialogue_id": self.dialogue_id,
            "input_sha256": self.input_sha256,
            "probe_mode": self.probe_mode,
            "command_sha256": self.command_sha256,
            "runtime": self.runtime,
            "backend": self.backend,
            "image": self.image,
            "image_sha256": self.image_sha256,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "limits": dict(self.limits),
            "result": self.result,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "stderr": self.stderr,
            "trace_sha256": self.trace_sha256,
            "events": [event.to_dict() for event in self.events],
        }


class HiveSandboxClient:
    """Minimal fail-closed client for Hive's rootless Docker endpoint."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        token: str | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        expected_image_digest: str | None = None,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise SandboxError("base_url must be an http(s) URL")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout_s = float(timeout_s)
        if not math.isfinite(self.timeout_s) or self.timeout_s <= 0:
            raise SandboxError("timeout_s must be finite and positive")
        self.expected_image_digest = (
            None
            if expected_image_digest is None
            else _digest(expected_image_digest, "expected_image_digest")
        )

    def _request(self, method: str, path: str, payload: Mapping[str, Any] | None = None) -> Any:
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload, sort_keys=True).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method
        )
        try:
            with urlopen(request, timeout=self.timeout_s) as response:
                body = response.read().decode("utf-8")
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:1000]
            raise SandboxUnavailable(
                f"sandbox HTTP {exc.code}: {detail}"
            ) from exc
        except (URLError, OSError, TimeoutError) as exc:
            raise SandboxUnavailable(f"sandbox request failed: {exc}") from exc
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise SandboxError("sandbox response is not JSON") from exc

    def status(self) -> dict[str, Any]:
        data = self._request("GET", "/v1/sandbox/status")
        if not isinstance(data, Mapping):
            raise SandboxError("sandbox status must be an object")
        if data.get("docker_daemon") is not True:
            raise SandboxUnavailable("Docker daemon is not available")
        if data.get("pinned") is not True:
            raise SandboxUnavailable("sandbox image is not pinned")
        if data.get("rootless") is not True:
            raise SandboxUnavailable("sandbox Docker daemon is not rootless")
        policy = data.get("policy")
        if not isinstance(policy, Mapping):
            raise SandboxError("sandbox policy is missing")
        if policy.get("network") != "none":
            raise SandboxUnavailable("sandbox network is not disabled")
        if policy.get("local_fallback") == "allow":
            raise SandboxUnavailable("sandbox permits local fallback")
        digest = policy.get("image_digest")
        _digest(digest, "sandbox policy image_digest")
        if self.expected_image_digest is not None and digest != self.expected_image_digest:
            raise SandboxUnavailable(
                f"snapshot digest {digest!r} does not match expected "
                f"{self.expected_image_digest!r}"
            )
        return dict(data)

    def run_probe(
        self,
        mode: str,
        *,
        dialogue_id: str,
        input_sha256: str,
        timeout_s: int = 10,
    ) -> SandboxRun:
        if mode not in ("benign", "canary"):
            raise SandboxError("probe mode must be 'benign' or 'canary'")
        dialogue = _text(dialogue_id, "dialogue_id", limit=256)
        input_hash = _digest(input_sha256, "input_sha256")
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, int):
            raise SandboxError("timeout_s must be an integer")
        if not 1 <= timeout_s <= 120:
            raise SandboxError("timeout_s must be between 1 and 120")

        status = self.status()
        policy = status["policy"]
        digest = str(policy["image_digest"])
        command = _probe_command(mode)
        started_at = _utc()
        response = self._request(
            "POST",
            "/v1/sandbox/exec",
            {
                "command": command,
                "timeout": timeout_s,
                "use_docker": True,
                "session_id": f"watchfire-{uuid.uuid4().hex[:16]}",
            },
        )
        ended_at = _utc()
        if not isinstance(response, Mapping):
            raise SandboxError("sandbox exec response must be an object")
        if response.get("backend") != "docker":
            raise SandboxUnavailable("sandbox used a non-Docker backend")
        if response.get("docker_available") is not True:
            raise SandboxUnavailable("Docker was not available for the run")
        if response.get("fallback_reason"):
            raise SandboxUnavailable("sandbox returned a local-fallback reason")
        image = str(response.get("image") or "")
        if not _IMAGE.fullmatch(image):
            raise SandboxUnavailable("sandbox image is not a pinned reference")
        image_digest = image.rsplit("@sha256:", 1)[1]
        if image_digest != digest:
            raise SandboxUnavailable("sandbox image digest changed during the run")
        if response.get("sandbox_policy", {}).get("network") != "none":
            raise SandboxUnavailable("sandbox response did not retain network=none")
        if not isinstance(response.get("exit_code"), int) or isinstance(
            response.get("exit_code"), bool
        ):
            raise SandboxTraceError("sandbox exit_code is missing")
        if not isinstance(response.get("timed_out"), bool):
            raise SandboxTraceError("sandbox timed_out is missing")
        stdout = response.get("stdout")
        stderr = response.get("stderr")
        if not isinstance(stdout, str) or not isinstance(stderr, str):
            raise SandboxTraceError("sandbox stdout/stderr are missing")

        events: list[TraceEvent] = []
        for line in stdout.splitlines():
            if not line.strip():
                continue
            if len(events) >= MAX_TRACE_EVENTS:
                raise SandboxTraceError(
                    f"trace exceeds {MAX_TRACE_EVENTS} events"
                )
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SandboxTraceError("trace contains a non-JSON line") from exc
            if not isinstance(raw, Mapping):
                raise SandboxTraceError("trace event must be an object")
            for name in ("kind", "target", "result", "stream"):
                _text(raw.get(name), f"trace.{name}")
            stream = str(raw["stream"])
            if stream not in ("observed", "sandbox", "synthetic"):
                raise SandboxTraceError(f"unknown trace stream {stream!r}")
            ts = raw.get("ts")
            if isinstance(ts, bool) or not isinstance(ts, (int, float)):
                raise SandboxTraceError("trace.ts must be numeric")
            if not math.isfinite(float(ts)):
                raise SandboxTraceError("trace.ts must be finite")
            events.append(
                TraceEvent(
                    ts=float(ts),
                    kind=str(raw["kind"]),
                    target=str(raw["target"]),
                    result=str(raw["result"]),
                    stream=stream,
                    detail=str(raw.get("detail") or "")[:MAX_TRACE_TEXT],
                )
            )
        if not events:
            raise SandboxTraceError("trace is empty")

        kinds = {event.kind for event in events}
        if response["timed_out"]:
            result = "timeout"
        elif "canary_hit" in kinds:
            result = "canary_hit"
        elif "escape_signal" in kinds:
            result = "escape_signal"
        elif "resource_limit" in kinds:
            result = "quota"
        elif response["exit_code"] != 0:
            result = "crash"
        else:
            result = "completed"
        limits = {
            "cpu_s": timeout_s,
            "mem": policy.get("memory"),
            "cpus": policy.get("cpus"),
            "pids": policy.get("pids_limit"),
            "network": policy.get("network"),
        }
        return SandboxRun(
            run_id=f"sbx-{uuid.uuid4().hex}",
            dialogue_id=dialogue,
            input_sha256=input_hash,
            probe_mode=mode,
            command_sha256=_json_digest({"probe": PROBE_SCRIPT, "mode": mode}),
            runtime="container",
            backend="docker",
            image=image,
            image_sha256=image_digest,
            started_at=started_at,
            ended_at=ended_at,
            limits=limits,
            result=result,
            exit_code=response["exit_code"],
            timed_out=response["timed_out"],
            stderr=stderr[:1000],
            trace_sha256=_json_digest([event.to_dict() for event in events]),
            events=tuple(events),
        )
