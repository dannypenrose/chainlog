"""Canonical JSON: the byte form every hash is computed over."""

from __future__ import annotations

import json
from typing import Any


def canonical_bytes(obj: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8, NaN and Infinity rejected.

    Floats use Python's shortest round-trip repr, so the format is defined by
    Python's ``json`` module; other languages must match it for float values.
    """
    try:
        text = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        return text.encode("utf-8")
    except (TypeError, UnicodeEncodeError) as exc:
        raise ValueError(f"record is not canonical JSON: {exc}") from exc
