"""Watchfire — an independent watchdog and AI-to-AI interop lab.

The watchdog reads Hive's append-only activity ledger and calls Hive's local
control API when an operator rule matches.  The interop layer adds a signed
envelope, capability manifests, a validating relay, detection packs, a
red-team corpus, and replayable evidence.  It deliberately has no dependency on
Hive's Python package: the contract is the JSONL ledger and the HTTP API.
"""

from __future__ import annotations

__version__ = "0.2.0"
