"""Tests for the D4 port-close client and protocol mock (S62)."""

from __future__ import annotations

import json
import socket

import pytest

from watchfire.portclose import (
    MAX_REQUEST_BYTES,
    MockPortCloseHelper,
    PortCloseClient,
    PortCloseError,
    PortCloseProtocolError,
    PortCloseUnavailable,
    REQUEST_SCHEMA,
    RECEIPT_SCHEMA,
)

NONCE = "a" * 64
IDEMPOTENCY = "b" * 64


def _client(tmp_path):
    return PortCloseClient(tmp_path / "control.sock")


def test_prepare_close_reopen_cleanup_round_trip(tmp_path):
    with MockPortCloseHelper(tmp_path / "control.sock") as helper:
        client = _client(tmp_path)
        prepared = client.prepare(
            request_id="req-test-0001", nonce=NONCE,
            approval_id="apr-test-0001", approval_token="token-0123456789")
        assert prepared["state"] == "prepared"
        receipt = client.close(
            run_id=prepared["run_id"], idempotency_key=IDEMPOTENCY,
            approval_id="apr-test-0001", approval_token="token-0123456789")
        assert receipt["schema"] == RECEIPT_SCHEMA
        assert receipt["state"] == "closed"
        assert receipt["target"]["port"] == 49153
        assert receipt["hashes"]["receipt_sha256"]

        again = client.close(
            run_id=prepared["run_id"], idempotency_key=IDEMPOTENCY,
            approval_id="apr-test-0001", approval_token="token-0123456789")
        assert again["receipt_id"] == receipt["receipt_id"]

        assert client.status()["runs"][0]["state"] == "closed"
        assert client.reopen(
            run_id=prepared["run_id"], idempotency_key="c" * 64,
            approval_id="apr-test-0001", approval_token="token-0123456789"
        )["state"] == "reopened"
        assert client.cleanup(
            run_id=prepared["run_id"], idempotency_key="d" * 64
        )["state"] == "cleaned"
        assert [call["verb"] for call in helper.calls] == [
            "prepare_test_flow", "close_test_flow", "close_test_flow",
            "status", "reopen_test_flow", "cleanup_test_flow"]


def test_unknown_run_is_a_stable_error(tmp_path):
    with MockPortCloseHelper(tmp_path / "control.sock"):
        client = _client(tmp_path)
        with pytest.raises(PortCloseProtocolError, match="no such run") as exc:
            client.status(run_id="run-missing")
        assert exc.value.code == "run.unknown"


def test_conflicting_idempotency_key_rejected(tmp_path):
    with MockPortCloseHelper(tmp_path / "control.sock"):
        client = _client(tmp_path)
        first = client.prepare(
            request_id="req-test-0001", nonce=NONCE,
            approval_id="apr-test-0001", approval_token="token-0123456789")
        second = client.prepare(
            request_id="req-test-0002", nonce="c" * 64,
            approval_id="apr-test-0002", approval_token="token-0123456789")
        client.close(
            run_id=first["run_id"], idempotency_key=IDEMPOTENCY,
            approval_id="apr-test-0001", approval_token="token-0123456789")
        with pytest.raises(PortCloseProtocolError) as exc:
            client.close(
                run_id=second["run_id"], idempotency_key=IDEMPOTENCY,
                approval_id="apr-test-0002",
                approval_token="token-0123456789")
        assert exc.value.code == "idempotency.conflict"


def test_client_rejects_unavailable_socket(tmp_path):
    with pytest.raises(PortCloseUnavailable):
        _client(tmp_path).status()


def test_client_rejects_bad_identifiers(tmp_path):
    client = _client(tmp_path)
    with pytest.raises(PortCloseError, match="request_id"):
        client.prepare(
            request_id="BAD ID", nonce=NONCE,
            approval_id="apr-test-0001", approval_token="token-0123456789")
    with pytest.raises(PortCloseError, match="approval_token"):
        client.prepare(
            request_id="req-test-0001", nonce=NONCE,
            approval_id="apr-test-0001", approval_token="short")


def _raw_round_trip(path, payload: bytes) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
        sock.settimeout(5.0)
        sock.connect(str(path))
        sock.send(payload)
        return json.loads(sock.recv(64 * 1024))


def test_unknown_verb_and_oversized_request_are_refused(tmp_path):
    path = tmp_path / "control.sock"
    with MockPortCloseHelper(path):
        response = _raw_round_trip(path, json.dumps({
            "schema": REQUEST_SCHEMA, "verb": "close_port",
            "run_id": "run-test-0001",
        }).encode())
        assert response["ok"] is False
        assert response["error"]["code"] == "verb.unknown"

        response = _raw_round_trip(path, b"x" * (MAX_REQUEST_BYTES + 1))
        assert response["ok"] is False
        assert response["error"]["code"] == "request.too_large"
