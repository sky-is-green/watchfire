"""Follow Hive's activity JSONL without importing Hive."""

from __future__ import annotations

import glob
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator


@dataclass
class Cursor:
    path: str = ""
    inode: int = 0
    offset: int = 0

    @classmethod
    def load(cls, path: str | Path | None) -> "Cursor":
        if not path:
            return cls()
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        if not isinstance(raw, dict):
            return cls()
        return cls(
            path=str(raw.get("path") or ""),
            inode=int(raw.get("inode") or 0),
            offset=max(0, int(raw.get("offset") or 0)),
        )

    def save(self, path: str | Path | None) -> None:
        if not path:
            return
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_text(json.dumps({
            "path": self.path, "inode": self.inode, "offset": self.offset,
        }, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, target)


def resolve_ledger(path: str | Path) -> Path | None:
    """Resolve a file, directory, or glob to the newest activity JSONL."""
    raw = str(path)
    if any(ch in raw for ch in "*?["):
        candidates = [Path(p) for p in glob.glob(raw)]
    else:
        candidate = Path(raw)
        if candidate.is_dir():
            candidates = list(candidate.glob("activity-*.jsonl"))
        else:
            candidates = [candidate]
    files = [p for p in candidates if p.is_file()]
    if not files:
        return None
    return max(files, key=lambda p: (p.stat().st_mtime, p.name))


class LedgerTail:
    """Incremental reader with a durable inode/offset cursor."""

    def __init__(self, ledger: str | Path, *,
                 cursor_path: str | Path | None = None,
                 from_start: bool = False) -> None:
        self.ledger_spec = str(ledger)
        self.cursor_path = cursor_path
        self.from_start = bool(from_start)
        self.cursor = Cursor.load(cursor_path)
        self._initialized = False

    def _current(self) -> Path | None:
        return resolve_ledger(self.ledger_spec)

    def _init_position(self, path: Path) -> None:
        stat = path.stat()
        if self.cursor.path == str(path) and self.cursor.inode == stat.st_ino:
            self.cursor.offset = min(self.cursor.offset, stat.st_size)
        elif self.from_start:
            self.cursor.offset = 0
        else:
            self.cursor.offset = stat.st_size
        self.cursor.path = str(path)
        self.cursor.inode = stat.st_ino
        self._initialized = True

    def poll(self) -> list[dict[str, Any]]:
        path = self._current()
        if path is None:
            return []
        stat = path.stat()
        if not self._initialized:
            self._init_position(path)
        elif (self.cursor.path != str(path)
              or self.cursor.inode != stat.st_ino
              or stat.st_size < self.cursor.offset):
            # Month rollover or truncation: start the new file at the top.
            self.cursor.path = str(path)
            self.cursor.inode = stat.st_ino
            self.cursor.offset = 0
        rows: list[dict[str, Any]] = []
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            handle.seek(self.cursor.offset)
            while True:
                start = handle.tell()
                line = handle.readline()
                if not line:
                    break
                if not line.endswith("\n"):
                    handle.seek(start)  # partial write; retry next poll
                    break
                text = line.strip()
                if not text:
                    continue
                try:
                    row = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
            self.cursor.offset = handle.tell()
        self.cursor.save(self.cursor_path)
        return rows

    def follow(self, on_event: Callable[[dict[str, Any]], None],
               *, interval: float = 0.5,
               max_events: int | None = None) -> int:
        count = 0
        try:
            while True:
                for row in self.poll():
                    on_event(row)
                    count += 1
                    if max_events is not None and count >= max_events:
                        return count
                time.sleep(max(0.05, float(interval)))
        except KeyboardInterrupt:
            return count

    def existing(self) -> Iterator[dict[str, Any]]:
        path = self._current()
        if path is None:
            return iter(())
        rows: list[dict[str, Any]] = []
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
        return iter(rows)


def read_ledger(ledger: str | Path, *,
                limit: int | None = None) -> list[dict[str, Any]]:
    path = resolve_ledger(ledger)
    if path is None:
        return []
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                rows.append(row)
    if limit is not None:
        rows = rows[-max(0, int(limit)):]
    return rows
