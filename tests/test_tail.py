"""Ledger following and cursor tests."""

from __future__ import annotations

import json

from watchfire.tail import LedgerTail, read_ledger, resolve_ledger


def _write(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows),
                    encoding="utf-8")


def test_read_ledger_and_resolve_directory(tmp_path):
    ledger = tmp_path / "activity-202610.jsonl"
    _write(ledger, [{"type": "user", "text": "hi"},
                    {"type": "assistant", "text": "hello"}])
    assert resolve_ledger(tmp_path) == ledger
    rows = read_ledger(ledger, limit=1)
    assert rows == [{"type": "assistant", "text": "hello"}]


def test_tail_from_start_then_cursor_only_reads_new_rows(tmp_path):
    ledger = tmp_path / "activity-202610.jsonl"
    cursor = tmp_path / "cursor.json"
    _write(ledger, [{"type": "user", "seq": 1}])

    tail = LedgerTail(ledger, cursor_path=cursor, from_start=True)
    assert [row["seq"] for row in tail.poll()] == [1]

    _write(ledger, [{"type": "user", "seq": 1},
                    {"type": "assistant", "seq": 2}])
    assert [row["seq"] for row in tail.poll()] == [2]

    resumed = LedgerTail(ledger, cursor_path=cursor, from_start=False)
    _write(ledger, [{"type": "user", "seq": 1},
                    {"type": "assistant", "seq": 2},
                    {"type": "tool", "seq": 3}])
    assert [row["seq"] for row in resumed.poll()] == [3]


def test_tail_does_not_consume_a_partial_line(tmp_path):
    ledger = tmp_path / "activity-202610.jsonl"
    cursor = tmp_path / "cursor.json"
    ledger.write_text('{"type": "user", "seq": 1}\n{"type": "assistant"',
                      encoding="utf-8")
    tail = LedgerTail(ledger, cursor_path=cursor, from_start=True)
    assert [row["seq"] for row in tail.poll()] == [1]
    with open(ledger, "a", encoding="utf-8") as handle:
        handle.write(', "seq": 2}\n')
    assert [row["seq"] for row in tail.poll()] == [2]


def test_cursor_resets_when_the_ledger_is_replaced(tmp_path):
    ledger = tmp_path / "activity-202610.jsonl"
    cursor = tmp_path / "cursor.json"
    _write(ledger, [{"type": "user", "seq": 1}])
    tail = LedgerTail(ledger, cursor_path=cursor, from_start=True)
    tail.poll()

    replacement = tmp_path / "activity-202611.jsonl"
    _write(replacement, [{"type": "user", "seq": 9}])
    ledger.unlink()
    replacement.rename(ledger)
    assert [row["seq"] for row in tail.poll()] == [9]
