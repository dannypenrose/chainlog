"""Command line interface. Exit codes: 0 ok, 1 broken chain, 2 usage or IO error."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from . import __version__, append, checkpoint, verify
from .adapters import AdapterError, append_hook, import_plain_jsonl
from .anchor import AnchorError, anchor_to_file, anchor_to_git
from .core import ChainError, VerifyResult
from .signing import DEFAULT_KEY, KeyFileError, MissingDependency, keygen


def _fail(msg: str, code: int = 2) -> int:
    print(f"chainlog: {msg}", file=sys.stderr)
    return code


def _short(h: str | None) -> str:
    return "n/a" if not h else h[:16] + "..."


def _print_result(res: VerifyResult) -> None:
    if res.ok:
        head = f"head seq {res.head_seq} {_short(res.head_hash)}" if res.records else "empty log"
        print(f"OK: {res.records} records, {head}")
        if res.checkpoints:
            print(
                f"    {res.checkpoints} checkpoint(s), {res.signed_checkpoints} signature(s) verified, "
                f"{res.unsigned_tail} record(s) after the last checkpoint"
            )
    else:
        b = res.break_at
        seq = f", seq {b.seq}" if b.seq is not None else ""
        print(f"BROKEN at line {b.line}{seq}: {b.reason}")
        print(f"    {b.detail}")
    for w in res.warnings:
        print(f"warning: {w}")


def cmd_verify(a) -> int:
    res = verify(a.file, pubkey=a.pubkey, anchor=a.anchor, strict=a.strict)
    if a.json:
        print(json.dumps(res.as_dict(), sort_keys=True))
    else:
        _print_result(res)
    return 0 if res.ok else 1


def _load_record(a) -> dict:
    text = a.json_record if a.json_record is not None else sys.stdin.read()
    try:
        record = json.loads(text, parse_constant=_reject_constant)
    except ValueError as exc:
        raise AdapterError(f"record is not valid JSON: {exc}") from exc
    if not isinstance(record, dict):
        raise AdapterError("record must be a JSON object")
    return record


def _reject_constant(name: str):
    raise ValueError(f"{name} is not allowed")


def cmd_append(a) -> int:
    line = append(a.file, _load_record(a), checkpoint_every=a.checkpoint_every, key=a.key)
    print(f"seq {line['seq']} {line['hash']}")
    return 0


def cmd_checkpoint(a) -> int:
    line = checkpoint(a.file, a.key)
    print(f"checkpoint seq {line['seq']} covers seq {line['record']['upto_seq']}")
    return 0


def cmd_keygen(a) -> int:
    priv, pub = keygen(a.out)
    print(f"private key: {priv} (keep it outside the agent's reach)")
    print(f"public key:  {pub}")
    return 0


def cmd_anchor(a) -> int:
    kind, target = a.to
    if kind == "git":
        anchor = anchor_to_git(a.file, target)
    elif kind == "file":
        anchor = anchor_to_file(a.file, target)
    else:
        return _fail("--to must be 'git REPO' or 'file PATH'")
    print(f"anchored seq {anchor['seq']} {anchor['hash'][:16]}... to {kind} {target}")
    return 0


def cmd_hook(a) -> int:
    # Hook failures exit 1: Claude Code treats exit 2 as "block the tool call".
    try:
        append_hook(a.file, sys.stdin.read(), checkpoint_every=a.checkpoint_every, key=a.key)
    except (AdapterError, ChainError, ValueError, OSError, MissingDependency, KeyFileError) as exc:
        return _fail(str(exc), 1)
    return 0


def cmd_import(a) -> int:
    n = import_plain_jsonl(a.source, a.out)
    print(f"chained {n} records into {a.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="chainlog", description="Tamper-evident, hash-chained JSONL logs."
    )
    p.add_argument("--version", action="version", version=f"chainlog {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="check a log; exit 0 intact, 1 broken, 2 usage or IO error")
    v.add_argument("file")
    v.add_argument("--pubkey", help="public key file: also verify every checkpoint signature")
    v.add_argument("--anchor", help="anchor file: check the log still matches every anchored hash")
    v.add_argument(
        "--strict",
        action="store_true",
        help="with --pubkey, fail if records follow the last checkpoint",
    )
    v.add_argument("--json", action="store_true", help="machine-readable output")
    v.set_defaults(fn=cmd_verify)

    ap = sub.add_parser("append", help="append a JSON object record (from --json or stdin)")
    ap.add_argument("file")
    ap.add_argument("--json", dest="json_record", help="the record; read from stdin if omitted")
    ap.add_argument("--key")
    ap.add_argument("--checkpoint-every", type=int, metavar="N")
    ap.set_defaults(fn=cmd_append)

    c = sub.add_parser("checkpoint", help="append a signed checkpoint for the current head")
    c.add_argument("file")
    c.add_argument("--key", required=True, help="private key file")
    c.set_defaults(fn=cmd_checkpoint)

    k = sub.add_parser("keygen", help="make an ed25519 key pair (needs chainlog[sign])")
    k.add_argument(
        "--out",
        default=DEFAULT_KEY,
        help=f"private key path (default {DEFAULT_KEY}); public key gets .pub",
    )
    k.set_defaults(fn=cmd_keygen)

    an = sub.add_parser("anchor", help="copy the head hash somewhere the writer cannot rewrite it")
    an.add_argument("file")
    an.add_argument(
        "--to",
        nargs=2,
        metavar=("KIND", "TARGET"),
        required=True,
        help="'git REPO' (commit locally, no push) or 'file PATH'",
    )
    an.set_defaults(fn=cmd_anchor)

    h = sub.add_parser("hook", help="Claude Code hook: read hook JSON on stdin and append it")
    h.add_argument("file")
    h.add_argument("--key")
    h.add_argument("--checkpoint-every", type=int, metavar="N")
    h.set_defaults(fn=cmd_hook)

    i = sub.add_parser("import-mcp-gate", help="wrap a plain JSONL audit log into a new chain")
    i.add_argument("source")
    i.add_argument("--out", required=True)
    i.set_defaults(fn=cmd_import)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)  # argparse exits 2 on usage errors
    try:
        return args.fn(args)
    except (
        OSError,
        ValueError,
        ChainError,
        AdapterError,
        AnchorError,
        KeyFileError,
        MissingDependency,
    ) as exc:
        if isinstance(exc, OSError) and exc.filename:
            return _fail(f"{exc.filename}: {exc.strerror}")
        return _fail(str(exc))
