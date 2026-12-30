"""Adapters: Claude Code hook payloads and plain JSONL audit logs."""

from __future__ import annotations

import json
import os
from typing import Any

from .core import ChainError, append, append_many


class AdapterError(Exception):
    pass


def hook_record(raw: str) -> dict[str, Any]:
    """Turn a Claude Code hook payload (JSON text) into a log record."""
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise AdapterError(f"hook input is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise AdapterError("hook input must be a JSON object")
    return {
        "kind": "claude_code.hook",
        "event": payload.get("hook_event_name"),
        "tool": payload.get("tool_name"),
        "payload": payload,
    }


def append_hook(path, raw: str, **kwargs) -> dict[str, Any]:
    return append(path, hook_record(raw), **kwargs)


def read_plain_jsonl(path: str | os.PathLike) -> list[dict[str, Any]]:
    """Read one JSON object per line (blank lines skipped); report the line of any problem."""
    records = []
    with open(path, "r", encoding="utf-8") as f:
        for n, text in enumerate(f, start=1):
            if not text.strip():
                continue
            try:
                obj = json.loads(text)
            except ValueError as exc:
                raise AdapterError(f"{path} line {n}: not valid JSON ({exc})") from exc
            if not isinstance(obj, dict):
                raise AdapterError(f"{path} line {n}: expected a JSON object")
            records.append(obj)
    return records


def import_plain_jsonl(src: str | os.PathLike, out: str | os.PathLike) -> int:
    """Chain every object in ``src`` into a new log at ``out``; returns the record count."""
    if os.path.exists(out) and os.path.getsize(out) > 0:
        raise AdapterError(f"{out} already exists and is not empty; refusing to extend it")
    records = read_plain_jsonl(src)
    try:
        append_many(out, records)
    except (ValueError, ChainError) as exc:
        raise AdapterError(str(exc)) from exc
    return len(records)
