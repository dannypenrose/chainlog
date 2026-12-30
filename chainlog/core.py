"""Append and verify: the chain maths."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .canonical import canonical_bytes

GENESIS = "0" * 64
CHECKPOINT_KIND = "chainlog.checkpoint"
_FIELDS = {"seq", "ts", "prev", "record", "hash"}


class ChainError(Exception):
    """The log cannot be safely extended (for example a partial last line)."""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def compute_hash(line: dict[str, Any]) -> str:
    """SHA-256 over the canonical JSON of seq, ts, prev and record."""
    body = {k: line[k] for k in ("seq", "ts", "prev", "record")}
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


def _make_line(seq: int, prev: str, record: dict[str, Any]) -> dict[str, Any]:
    line: dict[str, Any] = {"seq": seq, "ts": now_iso(), "prev": prev, "record": record}
    line["hash"] = compute_hash(line)
    return line


def _check_record(record: Any) -> None:
    if not isinstance(record, dict):
        raise TypeError("record must be a JSON object (dict)")


def _read_last_lines(f, count: int) -> list[bytes]:
    """Return up to ``count`` trailing lines (without newlines); raises on a partial last line."""
    size = f.seek(0, os.SEEK_END)
    if size == 0:
        return []
    f.seek(size - 1)
    if f.read(1) != b"\n":
        raise ChainError(
            "log ends with a partial line; run `chainlog verify` and repair before appending"
        )
    chunk, pos, data = 65536, size, b""
    while pos > 0 and data.count(b"\n") <= count:
        step = min(chunk, pos)
        pos -= step
        f.seek(pos)
        data = f.read(step) + data
    lines = data.split(b"\n")[:-1]
    return lines[-count:]


def _tail_state(f) -> tuple[int, str]:
    """(next seq, prev hash) from the last line of an open, locked file."""
    last = _read_last_lines(f, 1)
    if not last:
        return 0, GENESIS
    try:
        obj = json.loads(last[0])
        return int(obj["seq"]) + 1, str(obj["hash"])
    except (ValueError, KeyError, TypeError) as exc:
        raise ChainError("last line is not a valid chain line; run `chainlog verify`") from exc


def _since_checkpoint(f, limit: int) -> int:
    """Records since the last checkpoint, counted up to ``limit`` from the tail."""
    count = 0
    for raw in reversed(_read_last_lines(f, limit)):
        try:
            kind = json.loads(raw)["record"].get("kind")
        except (ValueError, KeyError, TypeError, AttributeError):
            kind = None
        if kind == CHECKPOINT_KIND:
            break
        count += 1
    return count


def _locked(path: str | os.PathLike):
    fd = os.open(os.fspath(path), os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o644)
    f = os.fdopen(fd, "r+b", buffering=0)
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
    except BaseException:
        f.close()
        raise
    return f  # closing the file releases the lock


def append_many(
    path: str | os.PathLike,
    records: Iterable[dict[str, Any]],
    *,
    checkpoint_every: int | None = None,
    key: str | os.PathLike | None = None,
) -> list[dict[str, Any]]:
    """Append records under one exclusive lock; returns the lines written."""
    records = list(records)
    for r in records:
        _check_record(r)
        canonical_bytes(r)  # validate before touching the file
    if checkpoint_every is not None:
        if checkpoint_every < 1:
            raise ValueError("checkpoint_every must be at least 1")
        if key is None:
            raise ValueError("checkpoint_every needs a signing key")
    written: list[dict[str, Any]] = []
    with _locked(path) as f:
        seq, prev = _tail_state(f)
        since = _since_checkpoint(f, checkpoint_every) if checkpoint_every else 0
        buf = bytearray()
        for record in records:
            line = _make_line(seq, prev, record)
            buf += canonical_bytes(line) + b"\n"
            written.append(line)
            seq, prev = seq + 1, line["hash"]
            since += 1
            if checkpoint_every and since >= checkpoint_every:
                from .signing import checkpoint_record

                cp = _make_line(seq, prev, checkpoint_record(key, seq - 1, prev))
                buf += canonical_bytes(cp) + b"\n"
                written.append(cp)
                seq, prev, since = seq + 1, cp["hash"], 0
        # One write on an O_APPEND descriptor: no interleaving even without the lock.
        view = memoryview(bytes(buf))
        while view:
            view = view[os.write(f.fileno(), view) :]
        os.fsync(f.fileno())
    return written


def append(
    path: str | os.PathLike,
    record: dict[str, Any],
    *,
    checkpoint_every: int | None = None,
    key: str | os.PathLike | None = None,
) -> dict[str, Any]:
    """Append one record and return its chain line (a due checkpoint is appended after it)."""
    written = append_many(path, [record], checkpoint_every=checkpoint_every, key=key)
    return written[0]


@dataclass
class Break:
    line: int
    seq: int | None
    reason: str
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {"line": self.line, "seq": self.seq, "reason": self.reason, "detail": self.detail}


@dataclass
class VerifyResult:
    ok: bool = True
    records: int = 0
    head_seq: int | None = None
    head_hash: str | None = None
    break_at: Break | None = None
    checkpoints: int = 0
    signed_checkpoints: int = 0
    unsigned_tail: int = 0
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "records": self.records,
            "head_seq": self.head_seq,
            "head_hash": self.head_hash,
            "break": self.break_at.as_dict() if self.break_at else None,
            "checkpoints": self.checkpoints,
            "signed_checkpoints": self.signed_checkpoints,
            "unsigned_tail": self.unsigned_tail,
            "warnings": self.warnings,
        }


def _parse(raw: bytes) -> dict[str, Any] | None:
    """Parse a line; None if it is not a well-formed, canonical chain line."""
    try:
        obj = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(obj, dict) or set(obj) != _FIELDS:
        return None
    if not (isinstance(obj["seq"], int) and not isinstance(obj["seq"], bool) and obj["seq"] >= 0):
        return None
    if not (
        isinstance(obj["ts"], str) and isinstance(obj["prev"], str) and isinstance(obj["hash"], str)
    ):
        return None
    if not isinstance(obj["record"], dict):
        return None
    return obj


def _later_line_fits(lines: list[bytes], start: int, seq: int, prev: str) -> bool:
    for raw in lines[start:]:
        o = _parse(raw)
        if o and o["seq"] == seq and o["prev"] == prev:
            return True
    return False


def verify(
    path: str | os.PathLike,
    *,
    pubkey: str | os.PathLike | None = None,
    anchor: str | os.PathLike | None = None,
    strict: bool = False,
) -> VerifyResult:
    """Check the whole chain and report the first break.

    Raises OSError if the file cannot be read, and ``MissingDependency`` if signature
    checking is asked for without the ``cryptography`` package.
    """
    pub = None
    if pubkey is not None:
        from .signing import load_public

        pub = load_public(pubkey)

    with open(path, "rb") as f:
        data = f.read()
    res = VerifyResult()
    if not data:
        res.head_hash = None
        return _finish(res, [], pub, anchor, strict)

    lines = data.split(b"\n")
    partial = lines.pop()  # b"" when the file ends with a newline
    if partial:
        lines.append(partial)
    hashes: list[str] = []
    prev = GENESIS
    for n, raw in enumerate(lines, start=1):
        is_partial_tail = bool(partial) and n == len(lines)
        obj = _parse(raw)
        if obj is None:
            reason = "truncated" if is_partial_tail else "bad_json"
            detail = (
                "last line is incomplete"
                if is_partial_tail
                else "line is not valid chain JSON (missing or extra fields, or not an object)"
            )
            return _fail(res, n, None, reason, detail)
        seq = obj["seq"]
        expected = n - 1
        if is_partial_tail:
            return _fail(res, n, seq, "truncated", "last line has no terminating newline")
        if raw != canonical_bytes(obj):
            return _fail(res, n, seq, "edited", "line bytes differ from canonical form")
        if compute_hash(obj) != obj["hash"]:
            return _fail(res, n, seq, "edited", "line content does not match its hash")
        if n == 1 and obj["prev"] != GENESIS:
            return _fail(
                res,
                n,
                seq,
                "bad_genesis",
                "first line does not start from the genesis hash (earlier lines deleted, or rewritten)",
            )
        if obj["prev"] != prev:
            if seq > expected and _later_line_fits(lines, n, expected, prev):
                return _fail(res, n, seq, "reordered", f"expected seq {expected}, found {seq}")
            if seq > expected:
                return _fail(
                    res,
                    n,
                    seq,
                    "deleted",
                    f"seq jumps from {expected - 1} to {seq}: lines are missing",
                )
            if seq < expected:
                return _fail(
                    res,
                    n,
                    seq,
                    "reordered",
                    f"seq {seq} repeated or out of order (expected {expected})",
                )
            return _fail(
                res,
                n,
                seq,
                "edited",
                "prev does not match the previous line's hash (an earlier line was rewritten)",
            )
        if seq != expected:
            return _fail(res, n, seq, "edited", f"seq is {seq}, expected {expected}")
        hashes.append(obj["hash"])
        prev = obj["hash"]
        res.records = n
        res.head_seq, res.head_hash = seq, obj["hash"]
    return _finish(res, lines, pub, anchor, strict, hashes)


def _fail(res: VerifyResult, line: int, seq: int | None, reason: str, detail: str) -> VerifyResult:
    res.ok = False
    res.break_at = Break(line, seq, reason, detail)
    return res


def _finish(res, lines, pub, anchor, strict, hashes=None) -> VerifyResult:
    from . import checkpoints as cps

    hashes = hashes or []
    bad = cps.check_checkpoints(res, [_parse(raw) for raw in lines], hashes, pub, strict)
    if bad:
        return res
    if anchor is not None:
        from .anchor import check_anchor

        check_anchor(res, anchor, hashes)
    return res
