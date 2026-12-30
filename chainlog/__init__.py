"""chainlog: tamper-evident, hash-chained JSONL logs."""

from .canonical import canonical_bytes
from .core import (
    GENESIS,
    Break,
    ChainError,
    VerifyResult,
    append,
    append_many,
    compute_hash,
    verify,
)

__version__ = "0.1.0"
__all__ = [
    "GENESIS",
    "Break",
    "ChainError",
    "VerifyResult",
    "append",
    "append_many",
    "canonical_bytes",
    "checkpoint",
    "compute_hash",
    "verify",
]


def checkpoint(path, key):
    """Append a signed checkpoint covering the current head; returns its line."""
    import os

    from .core import _locked, _make_line, _tail_state
    from .signing import checkpoint_record

    with _locked(path) as f:
        seq, prev = _tail_state(f)
        if seq == 0:
            raise ChainError("log is empty; nothing to checkpoint")
        line = _make_line(seq, prev, checkpoint_record(key, seq - 1, prev))
        os.write(f.fileno(), canonical_bytes(line) + b"\n")
        os.fsync(f.fileno())
    return line
