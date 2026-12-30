"""Anchors: copies of the head hash kept somewhere the log writer cannot rewrite."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from .canonical import canonical_bytes
from .core import Break, VerifyResult, now_iso, verify


class AnchorError(Exception):
    pass


def make_anchor(log: str | os.PathLike) -> dict:
    res = verify(log)
    if not res.ok:
        raise AnchorError(
            f"refusing to anchor a broken log: {res.break_at.reason} at line {res.break_at.line}"
        )
    if res.head_hash is None:
        raise AnchorError("log is empty; nothing to anchor")
    return {
        "file": os.path.basename(os.fspath(log)),
        "seq": res.head_seq,
        "hash": res.head_hash,
        "ts": now_iso(),
    }


def _append_anchor(target: Path, anchor: dict) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "ab") as f:
        f.write(canonical_bytes(anchor) + b"\n")


def anchor_to_file(log: str | os.PathLike, path: str | os.PathLike) -> dict:
    anchor = make_anchor(log)
    _append_anchor(Path(path), anchor)
    return anchor


def _git(repo: Path, *args: str) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
        )
    except FileNotFoundError as exc:
        raise AnchorError("git is not installed") from exc
    except subprocess.CalledProcessError as exc:
        raise AnchorError(f"git {' '.join(args)} failed: {exc.stderr.strip()}") from exc
    return out.stdout


def anchor_to_git(log: str | os.PathLike, repo: str | os.PathLike) -> dict:
    """Append the anchor to ``<repo>/<log name>.anchors.jsonl`` and commit it. Never pushes."""
    repo = Path(repo).expanduser()
    if not (repo / ".git").exists():
        raise AnchorError(f"{repo} is not a git repository (no .git)")
    anchor = make_anchor(log)
    name = f"{anchor['file']}.anchors.jsonl"
    _append_anchor(repo / name, anchor)
    _git(repo, "add", "--", name)
    msg = f"chainlog anchor: {anchor['file']} seq {anchor['seq']} {anchor['hash'][:12]}"
    _git(repo, "commit", "-q", "-m", msg, "--", name)
    return anchor


def check_anchor(res: VerifyResult, anchor_path: str | os.PathLike, hashes: list[str]) -> None:
    """Every anchor must still match the log; a shorter log than an anchor means truncation."""
    try:
        raw = Path(anchor_path).read_bytes()
    except OSError as exc:
        raise AnchorError(f"cannot read anchor file {anchor_path}: {exc.strerror}") from exc
    checked = 0
    for n, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            a = json.loads(line)
            seq, digest = int(a["seq"]), str(a["hash"])
        except (ValueError, KeyError, TypeError) as exc:
            raise AnchorError(f"{anchor_path} line {n} is not an anchor record") from exc
        checked += 1
        if seq >= len(hashes):
            res.ok = False
            res.break_at = Break(
                len(hashes),
                res.head_seq,
                "truncated",
                f"anchor at seq {seq} is past the end of the log (head is seq {res.head_seq})",
            )
            return
        if hashes[seq] != digest:
            res.ok = False
            res.break_at = Break(
                seq + 1, seq, "edited", f"line for seq {seq} no longer matches its anchored hash"
            )
            return
    if checked == 0:
        res.warnings.append("anchor file holds no anchors")
