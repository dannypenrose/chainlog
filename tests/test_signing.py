"""Signing tests; skipped when the optional cryptography package is absent."""

from __future__ import annotations

import base64
import json
import os
import unittest
from pathlib import Path

import chainlog
from chainlog.signing import key_id, signing_message
from tests.helpers import TmpDirTest
from tests.test_cli import run

try:
    import cryptography  # noqa: F401

    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


class NoCryptoNeededTests(unittest.TestCase):
    def test_key_id_is_first_16_hex_of_sha256(self):
        self.assertEqual(key_id(b"\x00" * 32), "66687aadf862bd77")

    def test_signing_message_is_domain_separated(self):
        self.assertEqual(signing_message(7, "ab"), b"chainlog/checkpoint/v1\n7\nab")


@unittest.skipUnless(HAVE_CRYPTO, "cryptography is not installed")
class SigningTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.key = os.path.join(self.dir, "key")
        self.pub = self.key + ".pub"
        self.assertEqual(run("keygen", "--out", self.key).returncode, 0)

    def test_keygen_writes_0600_private_key_and_pub(self):
        self.assertEqual(os.stat(self.key).st_mode & 0o777, 0o600)
        self.assertEqual(len(base64.b64decode(Path(self.pub).read_text())), 32)

    def test_keygen_refuses_overwrite(self):
        self.assertEqual(run("keygen", "--out", self.key).returncode, 2)

    def test_checkpoint_and_verify_with_pubkey(self):
        self.fill(5)
        self.assertEqual(run("checkpoint", self.log, "--key", self.key).returncode, 0)
        r = run("verify", self.log, "--pubkey", self.pub)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        res = chainlog.verify(self.log, pubkey=self.pub)
        self.assertEqual(res.signed_checkpoints, 1)
        self.assertEqual(res.unsigned_tail, 0)

    def test_checkpoint_every(self):
        for i in range(10):
            chainlog.append(self.log, {"i": i}, checkpoint_every=4, key=self.key)
        res = chainlog.verify(self.log, pubkey=self.pub)
        self.assertTrue(res.ok, res)
        self.assertEqual(res.checkpoints, 2)
        self.assertEqual(res.records, 12)
        kinds = [json.loads(l)["record"].get("kind") for l in self.lines()]
        self.assertEqual([i for i, k in enumerate(kinds) if k == "chainlog.checkpoint"], [4, 9])

    def test_unsigned_tail_warns_and_strict_fails(self):
        self.fill(3)
        run("checkpoint", self.log, "--key", self.key)
        self.fill(2)
        res = chainlog.verify(self.log, pubkey=self.pub)
        self.assertTrue(res.ok)
        self.assertEqual(res.unsigned_tail, 2)
        self.assertTrue(res.warnings)
        strict = run("verify", self.log, "--pubkey", self.pub, "--strict")
        self.assertEqual(strict.returncode, 1)
        self.assertIn("truncated", strict.stdout)

    def test_wrong_key_rejected(self):
        self.fill(3)
        run("checkpoint", self.log, "--key", self.key)
        other = os.path.join(self.dir, "other")
        run("keygen", "--out", other)
        res = chainlog.verify(self.log, pubkey=other + ".pub")
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.reason, "bad_signature")

    def test_forged_checkpoint_rejected(self):
        self.fill(3)
        head = chainlog.verify(self.log).head_hash
        chainlog.append(
            self.log,
            {
                "kind": "chainlog.checkpoint",
                "upto_seq": 2,
                "upto_hash": head,
                "key_id": key_id(base64.b64decode(Path(self.pub).read_text())),
                "sig": base64.b64encode(b"\x00" * 64).decode(),
            },
        )
        res = chainlog.verify(self.log, pubkey=self.pub)
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.reason, "bad_signature")
        self.assertEqual(res.break_at.line, 4)

    def test_loose_key_permissions_rejected(self):
        os.chmod(self.key, 0o644)
        self.fill(1)
        self.assertEqual(run("checkpoint", self.log, "--key", self.key).returncode, 2)

    def test_missing_key_exit_2(self):
        self.fill(1)
        self.assertEqual(
            run("checkpoint", self.log, "--key", os.path.join(self.dir, "nope")).returncode, 2
        )

    def test_checkpoint_on_empty_log_exit_2(self):
        self.assertEqual(run("checkpoint", self.log, "--key", self.key).returncode, 2)
