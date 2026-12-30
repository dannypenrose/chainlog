"""Checkpoint checks used by verify."""

from __future__ import annotations

from typing import Any

from .core import CHECKPOINT_KIND, Break, VerifyResult


def check_checkpoints(
    res: VerifyResult,
    parsed: list[dict[str, Any] | None],
    hashes: list[str],
    pub: Any,
    strict: bool,
) -> bool:
    """Fill checkpoint counters on ``res``; return True if a break was recorded."""
    last_cp_index = -1
    for idx, obj in enumerate(parsed[: len(hashes)]):
        rec = obj["record"] if obj else {}
        if rec.get("kind") != CHECKPOINT_KIND:
            continue
        line, seq = idx + 1, obj["seq"]
        res.checkpoints += 1
        upto, upto_hash = rec.get("upto_seq"), rec.get("upto_hash")
        if not isinstance(upto, int) or isinstance(upto, bool) or not 0 <= upto < idx:
            return _bad(
                res, line, seq, "bad_checkpoint", "upto_seq does not point at an earlier line"
            )
        if hashes[upto] != upto_hash:
            return _bad(
                res, line, seq, "bad_checkpoint", f"upto_hash does not match the hash of seq {upto}"
            )
        if pub is not None:
            from .signing import check_signature

            problem = check_signature(pub[0], pub[1], rec)
            if problem:
                return _bad(res, line, seq, "bad_signature", problem)
            res.signed_checkpoints += 1
        last_cp_index = idx
    res.unsigned_tail = len(hashes) - 1 - last_cp_index
    if pub is not None:
        if res.checkpoints == 0 and hashes:
            res.warnings.append("no checkpoints found: nothing in this log is signed")
        elif res.unsigned_tail:
            res.warnings.append(
                f"{res.unsigned_tail} record(s) after the last checkpoint: truncation after it cannot be ruled out "
                "without an anchor"
            )
        if strict and res.unsigned_tail:
            return _bad(
                res,
                len(hashes),
                res.head_seq,
                "truncated",
                f"{res.unsigned_tail} record(s) after the last signed checkpoint (--strict)",
            )
    elif res.checkpoints:
        res.warnings.append(
            f"{res.checkpoints} checkpoint(s) present but signatures not checked (no --pubkey)"
        )
    return False


def _bad(res: VerifyResult, line: int, seq: int | None, reason: str, detail: str) -> bool:
    res.ok = False
    res.break_at = Break(line, seq, reason, detail)
    return True
