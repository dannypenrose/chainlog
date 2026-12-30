"""ed25519 keys and checkpoint signatures. Needs the optional ``cryptography`` package."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import stat
from pathlib import Path
from typing import Any

DEFAULT_KEY = "~/.config/chainlog/key"
_DOMAIN = b"chainlog/checkpoint/v1\n"


class MissingDependency(Exception):
    pass


class KeyFileError(Exception):
    """A key file is missing, malformed or too widely readable."""


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:
        raise MissingDependency(
            "signing needs the 'cryptography' package: pip install 'chainlog[sign]'"
        ) from exc
    return ed25519, serialization, InvalidSignature


def key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def signing_message(upto_seq: int, upto_hash: str) -> bytes:
    return _DOMAIN + f"{upto_seq}\n{upto_hash}".encode("ascii")


def _read_key_file(path: str | os.PathLike, private: bool) -> bytes:
    p = Path(path).expanduser()
    try:
        st = p.stat()
        text = p.read_text().strip()
    except OSError as exc:
        raise KeyFileError(f"cannot read key file {p}: {exc.strerror}") from exc
    if private and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise KeyFileError(f"private key {p} is readable by others; run: chmod 600 {p}")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyFileError(f"{p} is not a base64 key file") from exc
    if len(raw) != 32:
        raise KeyFileError(f"{p} must hold a raw 32-byte ed25519 key (base64)")
    return raw


def keygen(out: str | os.PathLike = DEFAULT_KEY) -> tuple[Path, Path]:
    """Write a new private key (mode 0600) and ``<out>.pub``. Refuses to overwrite."""
    ed25519, serialization, _ = _crypto()
    priv_path = Path(out).expanduser()
    pub_path = priv_path.with_name(priv_path.name + ".pub")
    if priv_path.exists() or pub_path.exists():
        raise KeyFileError(f"{priv_path} or {pub_path} already exists; not overwriting")
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    private = ed25519.Ed25519PrivateKey.generate()
    raw_priv = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    raw_pub = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(base64.b64encode(raw_priv).decode() + "\n")
    pub_path.write_text(base64.b64encode(raw_pub).decode() + "\n")
    return priv_path, pub_path


def load_public(path: str | os.PathLike):
    ed25519, _, _ = _crypto()
    raw = _read_key_file(path, private=False)
    return ed25519.Ed25519PublicKey.from_public_bytes(raw), raw


def checkpoint_record(key_path: str | os.PathLike, upto_seq: int, upto_hash: str) -> dict[str, Any]:
    """Build a signed checkpoint record covering the line ``upto_seq``."""
    ed25519, serialization, _ = _crypto()
    private = ed25519.Ed25519PrivateKey.from_private_bytes(_read_key_file(key_path, private=True))
    raw_pub = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    sig = private.sign(signing_message(upto_seq, upto_hash))
    return {
        "kind": "chainlog.checkpoint",
        "upto_seq": upto_seq,
        "upto_hash": upto_hash,
        "key_id": key_id(raw_pub),
        "sig": base64.b64encode(sig).decode(),
    }


def check_signature(pub, raw_pub: bytes, cp: dict[str, Any]) -> str | None:
    """None if the checkpoint signature is good, else a reason string."""
    _, _, InvalidSignature = _crypto()
    if cp.get("key_id") != key_id(raw_pub):
        return "checkpoint was signed by a different key"
    try:
        sig = base64.b64decode(str(cp.get("sig", "")), validate=True)
        pub.verify(sig, signing_message(int(cp["upto_seq"]), str(cp["upto_hash"])))
    except (InvalidSignature, binascii.Error, ValueError, KeyError, TypeError):
        return "signature does not verify"
    return None
