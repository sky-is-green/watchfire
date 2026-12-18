"""Append-only, hash-chained connection trace ledger.

The ledger stores redacted metadata only.  It is watcher-owned: callers cannot
choose a writer identity, and each append is serialized with an advisory file
lock before it links to the current end of the chain.

A sidecar ``<ledger>.head`` anchor records the record count and latest hash
after every append.  The anchor makes suffix truncation detectable after a
restart and lets append read only the last line instead of re-validating the
whole chain.  ``verify()`` still walks the full chain.
"""

from __future__ import annotations

import copy
import datetime as _datetime
import fcntl
import json
import math
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from .crypto import canonical_json, digest_json
from .evidence import redact_object

SCHEMA = "watchfire.connection-trace/v1"
HEAD_SCHEMA = "watchfire.connection-trace-head/v1"
GENESIS_SHA256 = "0" * 64
STAGES = (
    "observed", "encoded", "membrane", "retained", "assembled", "judged",
    "enforced", "audited",
)
ACTOR_TYPES = ("watcher", "encoder", "judge", "human")
ACTIONS = ("allow", "hold", "drop", "quarantine", "escalate")
CLASSIFICATIONS = ("user_activity", "benign_unexpected", "malicious", "unknown")
MAX_RECORD_BYTES = 64 * 1024

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"
)
_RAW_KEYS = {"content", "payload", "body", "raw", "text"}
_RECORD_FIELDS = {
    "schema", "trace_id", "connection_id", "dialogue_id", "parent_id",
    "stage", "ts", "actor", "facts", "inference", "decision",
    "redactions", "input_sha256", "prev_sha256", "record_sha256", "writer",
}


class TraceError(ValueError):
    """Base error for trace ledger operations."""


class TraceValidationError(TraceError):
    """A trace record does not satisfy the v1 contract."""


class TraceTamperError(TraceError):
    """The on-disk ledger is malformed or its integrity chain is broken."""


class TraceWriteError(TraceError):
    """A trace record could not be durably appended."""


def _positive_limit(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise TraceValidationError("max_record_bytes must be a positive integer")
    return value


def _string(value: object, name: str, *, max_length: int | None = None,
            non_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise TraceValidationError(f"{name} must be a string")
    if "\x00" in value:
        raise TraceValidationError(f"{name} must not contain NUL")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise TraceValidationError(f"{name} must be valid UTF-8") from exc
    if non_empty and not value.strip():
        raise TraceValidationError(f"{name} must be non-empty")
    if max_length is not None and len(value) > max_length:
        raise TraceValidationError(f"{name} must be at most {max_length} characters")
    return value


def _identifier(value: object, name: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    return _string(value, name, max_length=256, non_empty=True)


def _sha256(value: object, name: str) -> str:
    result = _string(value, name)
    if not _HASH_RE.fullmatch(result):
        raise TraceValidationError(f"{name} must be lowercase 64-character SHA-256")
    return result


def _check_json(value: Any, name: str, *, reject_raw_keys: bool = True,
                _seen: set[int] | None = None) -> None:
    """Validate JSON-compatible data, NULs, finite numbers, and unsafe keys."""
    if _seen is None:
        _seen = set()
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        _string(value, name)
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise TraceValidationError(f"{name} must not contain non-finite numbers")
        return
    if isinstance(value, (Mapping, list)):
        identity = id(value)
        if identity in _seen:
            raise TraceValidationError(f"{name} must not contain circular references")
        _seen.add(identity)
        try:
            if isinstance(value, Mapping):
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise TraceValidationError(f"{name} object keys must be strings")
                    _string(key, f"{name} key")
                    if reject_raw_keys and key.casefold() in _RAW_KEYS:
                        raise TraceValidationError(
                            f"{name} contains forbidden raw payload key {key!r}"
                        )
                    _check_json(item, f"{name}.{key}",
                                reject_raw_keys=reject_raw_keys, _seen=_seen)
            else:
                for index, item in enumerate(value):
                    _check_json(item, f"{name}[{index}]",
                                reject_raw_keys=reject_raw_keys, _seen=_seen)
        finally:
            _seen.remove(identity)
        return
    raise TraceValidationError(f"{name} contains a non-JSON value")


def _validate_classifications(value: Any, name: str = "record") -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if key.casefold() == "classification" and item not in CLASSIFICATIONS:
                raise TraceValidationError(
                    f"{name}.{key} must be one of {CLASSIFICATIONS!r}"
                )
            _validate_classifications(item, f"{name}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _validate_classifications(item, f"{name}[{index}]")


def _timestamp(value: object, name: str = "ts") -> str:
    if isinstance(value, _datetime.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=_datetime.timezone.utc)
        else:
            try:
                offset = value.utcoffset()
            except (OverflowError, ValueError) as exc:
                raise TraceValidationError(f"{name} must be a UTC timestamp") from exc
            if offset != _datetime.timedelta(0):
                raise TraceValidationError(f"{name} must be in UTC")
        return value.astimezone(_datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    result = _string(value, name, non_empty=True)
    if not _TIMESTAMP_RE.fullmatch(result):
        raise TraceValidationError(f"{name} must be UTC ISO-8601 ending in Z")
    try:
        _datetime.datetime.fromisoformat(result[:-1] + "+00:00")
    except ValueError as exc:
        raise TraceValidationError(f"{name} must be a valid UTC ISO-8601 timestamp") from exc
    return result


def _validate_record_shape(value: Mapping[str, Any]) -> None:
    keys = set(value)
    if keys != _RECORD_FIELDS:
        missing = sorted(_RECORD_FIELDS - keys)
        extra = sorted(keys - _RECORD_FIELDS)
        details = []
        if missing:
            details.append(f"missing fields: {', '.join(missing)}")
        if extra:
            details.append(f"unknown fields: {', '.join(extra)}")
        raise TraceValidationError("invalid record shape (" + "; ".join(details) + ")")

    if value["schema"] != SCHEMA:
        raise TraceValidationError(f"schema must be {SCHEMA!r}")
    for name in ("trace_id", "connection_id", "dialogue_id"):
        _identifier(value[name], name)
    _identifier(value["parent_id"], "parent_id", optional=True)
    stage = _string(value["stage"], "stage", non_empty=True)
    if stage not in STAGES:
        raise TraceValidationError(f"stage must be one of {STAGES!r}")
    _timestamp(value["ts"])

    actor = value["actor"]
    if not isinstance(actor, Mapping):
        raise TraceValidationError("actor must be a mapping")
    if set(actor) != {"type", "id", "version"}:
        raise TraceValidationError("actor must contain type, id, and version")
    actor_type = _string(actor["type"], "actor.type", non_empty=True)
    if actor_type not in ACTOR_TYPES:
        raise TraceValidationError(f"actor.type must be one of {ACTOR_TYPES!r}")
    _identifier(actor["id"], "actor.id")
    _string(actor["version"], "actor.version")

    for name in ("facts", "inference", "decision"):
        if not isinstance(value[name], Mapping):
            raise TraceValidationError(f"{name} must be a mapping")
    inference = value["inference"]
    if not {"labels", "confidence", "evidence_spans"}.issubset(inference):
        raise TraceValidationError(
            "inference must contain labels, confidence, and evidence_spans"
        )
    if not isinstance(inference["labels"], list) or any(
        not isinstance(item, str) for item in inference["labels"]
    ):
        raise TraceValidationError("inference.labels must be a list of strings")
    confidence = inference["confidence"]
    if (isinstance(confidence, bool) or not isinstance(confidence, (int, float))
            or not math.isfinite(confidence) or not 0 <= confidence <= 1):
        raise TraceValidationError("inference.confidence must be finite and between 0 and 1")
    if not isinstance(inference["evidence_spans"], list) or any(
        not isinstance(item, str) for item in inference["evidence_spans"]
    ):
        raise TraceValidationError(
            "inference.evidence_spans must be a list of strings"
        )
    if "model_sha256" in inference and inference["model_sha256"] is not None:
        _sha256(inference["model_sha256"], "inference.model_sha256")

    decision = value["decision"]
    if not {"action", "reason_code", "policy_refs"}.issubset(decision):
        raise TraceValidationError(
            "decision must contain action, reason_code, and policy_refs"
        )
    action = _string(decision["action"], "decision.action", non_empty=True)
    if action not in ACTIONS:
        raise TraceValidationError(f"decision.action must be one of {ACTIONS!r}")
    _string(decision["reason_code"], "decision.reason_code", non_empty=True)
    if not isinstance(decision["policy_refs"], list) or any(
        not isinstance(item, str) for item in decision["policy_refs"]
    ):
        raise TraceValidationError("decision.policy_refs must be a list of strings")

    if not isinstance(value["redactions"], list):
        raise TraceValidationError("redactions must be a list")
    _sha256(value["input_sha256"], "input_sha256")
    _sha256(value["prev_sha256"], "prev_sha256")
    _sha256(value["record_sha256"], "record_sha256")
    if value["writer"] != "watcher":
        raise TraceValidationError("writer must be 'watcher'")


def _record_digest(value: Mapping[str, Any]) -> str:
    return digest_json({key: item for key, item in value.items()
                        if key != "record_sha256"})


@dataclass(frozen=True)
class TraceRecord:
    """One validated event in the connection lifecycle."""

    schema: str
    trace_id: str
    connection_id: str
    dialogue_id: str
    parent_id: str | None
    stage: str
    ts: str
    actor: Mapping[str, Any]
    facts: Mapping[str, Any]
    inference: Mapping[str, Any]
    decision: Mapping[str, Any]
    redactions: list[dict[str, Any]]
    input_sha256: str
    prev_sha256: str
    record_sha256: str
    writer: str

    def to_dict(self) -> dict[str, Any]:
        """Return a plain, detached JSON-compatible dictionary."""
        return {
            "schema": self.schema,
            "trace_id": self.trace_id,
            "connection_id": self.connection_id,
            "dialogue_id": self.dialogue_id,
            "parent_id": self.parent_id,
            "stage": self.stage,
            "ts": self.ts,
            "actor": copy.deepcopy(dict(self.actor)),
            "facts": copy.deepcopy(dict(self.facts)),
            "inference": copy.deepcopy(dict(self.inference)),
            "decision": copy.deepcopy(dict(self.decision)),
            "redactions": copy.deepcopy(self.redactions),
            "input_sha256": self.input_sha256,
            "prev_sha256": self.prev_sha256,
            "record_sha256": self.record_sha256,
            "writer": self.writer,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], *,
                  max_record_bytes: int = MAX_RECORD_BYTES) -> TraceRecord:
        limit = _positive_limit(max_record_bytes)
        if not isinstance(value, Mapping):
            raise TraceValidationError("trace record must be a mapping")
        _check_json(value, "record")
        _validate_record_shape(value)
        _validate_classifications({"inference": value["inference"],
                                   "decision": value["decision"]})
        try:
            raw = canonical_json(value)
        except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
            raise TraceValidationError("trace record cannot be encoded as canonical JSON") from exc
        if len(raw) > limit:
            raise TraceValidationError(
                f"trace record exceeds max_record_bytes ({len(raw)} > {limit})"
            )
        try:
            return cls(**{field: copy.deepcopy(value[field])
                          for field in _RECORD_FIELDS})
        except (TypeError, ValueError) as exc:
            raise TraceValidationError("trace record fields are invalid") from exc


class TraceLedger:
    """A process-safe append-only NDJSON connection trace ledger."""

    def __init__(self, path: str | os.PathLike[str], *, writer: str = "watcher",
                 fsync: bool = False, clock: Callable[[], Any] | None = None,
                 max_record_bytes: int = MAX_RECORD_BYTES,
                 require_anchor: bool = True) -> None:
        if writer != "watcher":
            raise TraceValidationError("writer must be 'watcher'")
        self.path = Path(path)
        self.head_path = self.path.parent / (self.path.name + ".head")
        self.writer = writer
        self.fsync = bool(fsync)
        self.require_anchor = bool(require_anchor)
        self._clock = clock or (lambda: _datetime.datetime.now(_datetime.timezone.utc))
        self.max_record_bytes = _positive_limit(max_record_bytes)
        self._head = GENESIS_SHA256
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        except OSError as exc:
            raise TraceWriteError(f"cannot create trace ledger {self.path}: {exc}") from exc
        self._init_anchor()

    def _init_anchor(self) -> None:
        try:
            size = self.path.stat().st_size
        except OSError as exc:
            raise TraceWriteError(f"cannot stat trace ledger {self.path}: {exc}") from exc
        anchor = self._read_anchor()
        if size == 0:
            if anchor is None:
                self._write_anchor(0, GENESIS_SHA256)
            elif anchor["records"] != 0 or anchor["head"] != GENESIS_SHA256:
                raise TraceTamperError("head anchor does not match an empty ledger")
            return
        if anchor is None:
            if self.require_anchor:
                raise TraceTamperError(
                    "head anchor is missing for a non-empty ledger"
                )
            return
        if anchor["records"] == 0:
            raise TraceTamperError(
                "head anchor claims an empty ledger but the file is not empty"
            )

    def _read_anchor(self) -> dict[str, Any] | None:
        try:
            raw = self.head_path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise TraceError(
                f"cannot read trace head anchor {self.head_path}: {exc}"
            ) from exc
        if not raw:
            raise TraceTamperError("head anchor is empty")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TraceTamperError("head anchor is not valid JSON") from exc
        if not isinstance(value, Mapping) or set(value) != {
            "schema", "records", "head"
        }:
            raise TraceTamperError("head anchor shape is invalid")
        if value["schema"] != HEAD_SCHEMA:
            raise TraceTamperError("head anchor schema is invalid")
        records = value["records"]
        if isinstance(records, bool) or not isinstance(records, int) or records < 0:
            raise TraceTamperError(
                "head anchor records must be a non-negative integer"
            )
        head = _sha256(value["head"], "head anchor head")
        return {"schema": HEAD_SCHEMA, "records": records, "head": head}

    def _write_anchor(self, records: int, head: str) -> None:
        payload = canonical_json({
            "schema": HEAD_SCHEMA, "records": records, "head": head,
        }) + b"\n"
        tmp_name: str | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=self.head_path.name + ".", dir=str(self.head_path.parent)
            )
            try:
                os.fchmod(fd, 0o600)
                written = os.write(fd, payload)
                if written != len(payload):
                    raise OSError(
                        f"short anchor write: wrote {written} of {len(payload)} bytes"
                    )
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_name, self.head_path)
            tmp_name = None
            dir_fd = os.open(self.head_path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            raise TraceWriteError(f"cannot write trace head anchor: {exc}") from exc
        finally:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    def _prepare(self, *, stage: str, trace_id: str, connection_id: str,
                 dialogue_id: str, actor: Mapping[str, Any],
                 facts: Mapping[str, Any] | None,
                 inference: Mapping[str, Any] | None,
                 decision: Mapping[str, Any] | None,
                 parent_id: str | None, input_sha256: str | None,
                 ts: object | None) -> dict[str, Any]:
        stage_text = _string(stage, "stage", non_empty=True)
        if stage_text not in STAGES:
            raise TraceValidationError(f"stage must be one of {STAGES!r}")
        _identifier(trace_id, "trace_id")
        _identifier(connection_id, "connection_id")
        _identifier(dialogue_id, "dialogue_id")
        _identifier(parent_id, "parent_id", optional=True)
        if not isinstance(actor, Mapping):
            raise TraceValidationError("actor must be a mapping")
        actor_data = dict(actor)
        actor_data.setdefault("version", "")

        fact_data = {} if facts is None else facts
        inference_data = ({"labels": [], "confidence": 0.0, "evidence_spans": []}
                          if inference is None else inference)
        # Missing an explicit verdict is fail-closed and remains distinguishable
        # from a policy decision through its reason code.
        decision_data = ({"action": "hold", "reason_code": "unspecified",
                          "policy_refs": []}
                         if decision is None else decision)
        for name, value in (("facts", fact_data), ("inference", inference_data),
                            ("decision", decision_data)):
            if not isinstance(value, Mapping):
                raise TraceValidationError(f"{name} must be a mapping")
            _check_json(value, name)
        _check_json(actor_data, "actor")
        _validate_classifications({"inference": inference_data,
                                   "decision": decision_data})

        clean_facts, fact_hits = redact_object(fact_data, path="facts")
        clean_inference, inference_hits = redact_object(
            inference_data, path="inference")
        clean_decision, decision_hits = redact_object(
            decision_data, path="decision")
        redactions = fact_hits + inference_hits + decision_hits
        metadata = {
            "facts": clean_facts,
            "inference": clean_inference,
            "decision": clean_decision,
        }
        _check_json(metadata, "redacted metadata")
        _validate_classifications({
            "inference": clean_inference, "decision": clean_decision,
        })

        selected_ts = self._clock() if ts is None else ts
        if (ts is None and isinstance(selected_ts, (int, float))
                and not isinstance(selected_ts, bool)):
            if not math.isfinite(selected_ts):
                raise TraceValidationError("clock() must return a finite timestamp")
            try:
                selected_ts = _datetime.datetime.fromtimestamp(
                    selected_ts, tz=_datetime.timezone.utc)
            except (OverflowError, OSError, ValueError) as exc:
                raise TraceValidationError("clock() returned an invalid timestamp") from exc
        timestamp = _timestamp(selected_ts)
        if input_sha256 is None:
            input_digest = digest_json(metadata)
        else:
            input_digest = _sha256(input_sha256, "input_sha256")

        return {
            "schema": SCHEMA,
            "trace_id": trace_id,
            "connection_id": connection_id,
            "dialogue_id": dialogue_id,
            "parent_id": parent_id,
            "stage": stage_text,
            "ts": timestamp,
            "actor": actor_data,
            **metadata,
            "redactions": redactions,
            "input_sha256": input_digest,
            "writer": self.writer,
        }

    def _parse_line(self, content: bytes, line_number: int | str) -> TraceRecord:
        try:
            text = content.decode("utf-8")
            value = json.loads(
                text,
                parse_constant=lambda constant: (_ for _ in ()).throw(
                    ValueError(f"invalid JSON constant {constant}")),
            )
            if not isinstance(value, Mapping):
                raise ValueError("record must be a JSON object")
            if canonical_json(value) != content:
                raise ValueError("line is not canonical JSON")
            record = TraceRecord.from_dict(
                value, max_record_bytes=self.max_record_bytes)
            if _record_digest(value) != record.record_sha256:
                raise ValueError("record_sha256 does not match record contents")
        except TraceTamperError:
            raise
        except (TraceError, TypeError, ValueError, UnicodeDecodeError,
                RecursionError) as exc:
            raise TraceTamperError(f"line {line_number}: {exc}") from exc
        return record

    def _read_fd(self, fd: int) -> list[TraceRecord]:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 64 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
        except OSError as exc:
            raise TraceError(f"cannot read trace ledger {self.path}: {exc}") from exc
        if not raw:
            return []

        lines = raw.splitlines(keepends=True)
        if not lines[-1].endswith(b"\n"):
            raise TraceTamperError(f"line {len(lines)}: unterminated record")
        records: list[TraceRecord] = []
        expected_prev = GENESIS_SHA256
        for line_number, line in enumerate(lines, start=1):
            content = line[:-1]
            if not content.strip():
                raise TraceTamperError(f"line {line_number}: blank line")
            record = self._parse_line(content, line_number)
            if record.prev_sha256 != expected_prev:
                raise TraceTamperError(
                    f"line {line_number}: prev_sha256 does not link to the "
                    "preceding record"
                )
            records.append(record)
            expected_prev = record.record_sha256
        return records

    def _read_last_record_fd(self, fd: int) -> TraceRecord | None:
        try:
            size = os.fstat(fd).st_size
            if size == 0:
                return None
            window = self.max_record_bytes + 2
            start = max(0, size - window)
            os.lseek(fd, start, os.SEEK_SET)
            data = os.read(fd, window)
        except OSError as exc:
            raise TraceError(f"cannot read trace ledger {self.path}: {exc}") from exc
        if not data.endswith(b"\n"):
            raise TraceTamperError(
                "line tail: unterminated record or record exceeds max_record_bytes"
            )
        body = data[:-1]
        if b"\n" in body:
            content = body.rsplit(b"\n", 1)[1]
        elif start > 0:
            raise TraceTamperError("line tail: record exceeds max_record_bytes")
        else:
            content = body
        if not content.strip():
            raise TraceTamperError("line tail: blank line")
        return self._parse_line(content, "tail")

    def _read_last_record(self) -> TraceRecord | None:
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except OSError as exc:
            raise TraceError(f"cannot open trace ledger {self.path}: {exc}") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            return self._read_last_record_fd(fd)
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _read_locked(self) -> list[TraceRecord]:
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except OSError as exc:
            raise TraceError(f"cannot open trace ledger {self.path}: {exc}") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            records = self._read_fd(fd)
            self._check_cached_head(records)
            self._check_anchor(records)
            return records
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _check_anchor(self, records: list[TraceRecord]) -> bool:
        anchor = self._read_anchor()
        if anchor is None:
            if self.require_anchor:
                raise TraceTamperError("head anchor is missing")
            return False
        head = records[-1].record_sha256 if records else GENESIS_SHA256
        if anchor["records"] != len(records) or anchor["head"] != head:
            raise TraceTamperError(
                "head anchor does not match the ledger "
                f"({anchor['records']} records/{anchor['head']} anchored, "
                f"{len(records)} records/{head} on disk)"
            )
        return True

    def _check_cached_head(self, records: list[TraceRecord]) -> None:
        # A valid hash chain cannot prove that its suffix was not removed. Keep
        # this instance's last successfully written hash as an in-memory anchor
        # so subsequent reads/appends detect truncation during its lifetime.
        if (self._head != GENESIS_SHA256
                and all(record.record_sha256 != self._head for record in records)):
            raise TraceTamperError(
                f"line {len(records) + 1}: ledger no longer contains its cached head"
            )

    def append(self, *, stage: str, trace_id: str, connection_id: str,
               dialogue_id: str, actor: Mapping[str, Any],
               facts: Mapping[str, Any] | None = None,
               inference: Mapping[str, Any] | None = None,
               decision: Mapping[str, Any] | None = None,
               parent_id: str | None = None, input_sha256: str | None = None,
               ts: str | _datetime.datetime | None = None) -> TraceRecord:
        prepared = self._prepare(
            stage=stage, trace_id=trace_id, connection_id=connection_id,
            dialogue_id=dialogue_id, actor=actor, facts=facts,
            inference=inference, decision=decision, parent_id=parent_id,
            input_sha256=input_sha256, ts=ts,
        )
        fd = -1
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_APPEND, 0o600)
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise TraceWriteError(f"cannot open trace ledger {self.path}: {exc}") from exc

        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            anchor = self._read_anchor()
            last = self._read_last_record_fd(fd)
            if anchor is None:
                if last is None:
                    previous = GENESIS_SHA256
                    next_count = 0
                elif self.require_anchor:
                    raise TraceTamperError(
                        "head anchor is missing for a non-empty ledger"
                    )
                else:
                    existing = self._read_fd(fd)
                    self._check_cached_head(existing)
                    previous = (
                        existing[-1].record_sha256 if existing else GENESIS_SHA256
                    )
                    next_count = len(existing)
                    self._write_anchor(next_count, previous)
            else:
                if anchor["records"] == 0:
                    if last is not None:
                        raise TraceTamperError(
                            "head anchor claims an empty ledger but the file is "
                            "not empty"
                        )
                    previous = GENESIS_SHA256
                else:
                    if last is None:
                        raise TraceTamperError(
                            "head anchor points past the last ledger record"
                        )
                    if last.record_sha256 != anchor["head"]:
                        raise TraceTamperError(
                            "head anchor does not match the last ledger record"
                        )
                    previous = anchor["head"]
                next_count = anchor["records"]

            prepared["prev_sha256"] = previous
            prepared["record_sha256"] = _record_digest(prepared)
            record = TraceRecord.from_dict(
                prepared, max_record_bytes=self.max_record_bytes)
            line = canonical_json(record.to_dict()) + b"\n"
            if len(line) - 1 > self.max_record_bytes:
                raise TraceValidationError(
                    f"trace record exceeds max_record_bytes ({len(line) - 1} > "
                    f"{self.max_record_bytes})"
                )
            written = os.write(fd, line)
            if written != len(line):
                raise OSError(f"short append: wrote {written} of {len(line)} bytes")
            if self.fsync:
                os.fsync(fd)
            # The ledger line is durable before the anchor advances. A crash
            # between the two leaves an unanchored suffix; verify() fails closed
            # and repair_anchor() is the explicit operator recovery path.
            self._write_anchor(next_count + 1, record.record_sha256)
            self._head = record.record_sha256
            return record
        except TraceValidationError:
            raise
        except TraceError:
            raise
        except OSError as exc:
            raise TraceWriteError(f"cannot append trace record: {exc}") from exc
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def records(self) -> Iterator[TraceRecord]:
        """Yield a validated snapshot of ledger records in append order."""
        return iter(self._read_locked())

    def verify(self) -> dict[str, Any]:
        records = self._read_locked()
        head = records[-1].record_sha256 if records else GENESIS_SHA256
        return {
            "ok": True,
            "records": len(records),
            "head": head,
            "traces": len({record.trace_id for record in records}),
            "connections": len({record.connection_id for record in records}),
            "anchored": self._read_anchor() is not None,
        }

    def head(self) -> str:
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except OSError as exc:
            raise TraceError(f"cannot open trace ledger {self.path}: {exc}") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            anchor = self._read_anchor()
            last = self._read_last_record_fd(fd)
            actual = last.record_sha256 if last is not None else GENESIS_SHA256
            if anchor is None:
                if self.require_anchor and last is not None:
                    raise TraceTamperError("head anchor is missing")
                return actual
            if anchor["head"] != actual:
                raise TraceTamperError(
                    "head anchor does not match the last ledger record"
                )
            return actual
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def repair_anchor(self) -> dict[str, Any]:
        """Rewrite the head anchor after an explicit full-chain review.

        This is an operator recovery path, not an automatic repair. Use it only
        after the ledger has been inspected.
        """
        try:
            fd = os.open(self.path, os.O_RDWR)
        except OSError as exc:
            raise TraceError(f"cannot open trace ledger {self.path}: {exc}") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            records = self._read_fd(fd)
            self._check_cached_head(records)
            head = records[-1].record_sha256 if records else GENESIS_SHA256
            self._write_anchor(len(records), head)
            self._head = head
            return {"records": len(records), "head": head}
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def read_trace(self, trace_id: str) -> list[TraceRecord]:
        wanted = _identifier(trace_id, "trace_id")
        return [record for record in self._read_locked()
                if record.trace_id == wanted]

    def read_connection(self, connection_id: str) -> list[TraceRecord]:
        wanted = _identifier(connection_id, "connection_id")
        return [record for record in self._read_locked()
                if record.connection_id == wanted]
