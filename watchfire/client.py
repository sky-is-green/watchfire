"""Minimal Hive local-API client for the watchfire (stdlib only)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any


class HiveClientError(RuntimeError):
    """Hive is unreachable or rejected the watchfire's request."""


class HiveClient:
    def __init__(self, base_url: str | None = None, *,
                 token: str | None = None, timeout: float = 5.0) -> None:
        self.base_url = (base_url or os.environ.get("HIVE_STUDIO_URL")
                         or "http://127.0.0.1:8765").rstrip("/")
        self.token = (token if token is not None
                      else os.environ.get("HARNESS_TOKEN", "")).strip()
        self.timeout = float(timeout)

    def _call(self, path: str, *, method: str = "GET",
              body: dict[str, Any] | None = None) -> dict[str, Any]:
        if not path.startswith("/"):
            raise HiveClientError("API path must start with '/'")
        headers = {"content-type": "application/json"}
        if self.token:
            headers["x-splinter-token"] = self.token
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise HiveClientError(
                f"Hive returned HTTP {exc.code}: {detail[:300]}") from exc
        except OSError as exc:
            raise HiveClientError(
                f"Hive is unreachable at {self.base_url}: {exc}") from exc
        try:
            result = json.loads(raw)
        except ValueError as exc:
            raise HiveClientError("Hive returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise HiveClientError("Hive returned a non-object")
        return result

    def cease(self, *, conversation_id: str = "", session_id: str = "",
              reason: str = "", rule: str = "",
              revoke_grants: bool = True,
              revoke_all: bool = False) -> dict[str, Any]:
        body = {
            "action": "cease",
            "conversation_id": conversation_id,
            "session_id": session_id,
            "reason": reason or "watchfire tripwire",
            "source": "watchfire",
            "rule": rule,
            "revoke_grants": bool(revoke_grants),
            "revoke_all": bool(revoke_all),
        }
        return self._call("/v1/activity/control", method="POST", body=body)

    def revoke_session(self, session_id: str) -> dict[str, Any]:
        if not session_id:
            raise HiveClientError("revoke_session needs a session id")
        return self._call("/v1/tools/revoke", method="POST", body={
            "session_id": session_id, "session_only": True,
        })

    def resume(self, *, conversation_id: str = "",
               session_id: str = "") -> dict[str, Any]:
        return self._call("/v1/activity/control", method="POST", body={
            "action": "resume",
            "conversation_id": conversation_id,
            "session_id": session_id,
        })
