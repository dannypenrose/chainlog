from __future__ import annotations

import json
import os
import subprocess
import sys

import chainlog
from tests.helpers import TmpDirTest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args, stdin=None):
    env = dict(os.environ, PYTHONPATH=ROOT)
    return subprocess.run(
        [sys.executable, "-m", "chainlog", *args],
        check=False,
        capture_output=True,
        text=True,
        input=stdin,
        env=env,
        cwd=ROOT,
    )


class VerifyCliTests(TmpDirTest):
    def test_ok_exit_0(self):
        self.fill(3)
        r = run("verify", self.log)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("OK", r.stdout)
        self.assertIn("3 records", r.stdout)

    def test_broken_exit_1_reports_position_and_reason(self):
        self.fill(5)
        self.edit_line(2, i=42)
        r = run("verify", self.log)
        self.assertEqual(r.returncode, 1)
        self.assertIn("line 3", r.stdout)
        self.assertIn("seq 2", r.stdout)
        self.assertIn("edited", r.stdout)

    def test_json_output(self):
        self.fill(5)
        self.edit_line(2, i=42)
        r = run("verify", self.log, "--json")
        self.assertEqual(r.returncode, 1)
        out = json.loads(r.stdout)
        self.assertFalse(out["ok"])
        self.assertEqual(out["break"]["line"], 3)
        self.assertEqual(out["break"]["seq"], 2)
        self.assertEqual(out["break"]["reason"], "edited")

    def test_json_ok(self):
        self.fill(2)
        out = json.loads(run("verify", self.log, "--json").stdout)
        self.assertTrue(out["ok"])
        self.assertIsNone(out["break"])
        self.assertEqual(out["records"], 2)

    def test_missing_file_exit_2(self):
        r = run("verify", os.path.join(self.dir, "missing.jsonl"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("missing.jsonl", r.stderr)

    def test_usage_error_exit_2(self):
        self.assertEqual(run("verify").returncode, 2)
        self.assertEqual(run("nonsense").returncode, 2)
        self.assertEqual(run().returncode, 2)

    def test_unreadable_pubkey_exit_2(self):
        self.fill(1)
        r = run("verify", self.log, "--pubkey", os.path.join(self.dir, "none.pub"))
        self.assertEqual(r.returncode, 2)


class AppendCliTests(TmpDirTest):
    def test_append_then_verify(self):
        r = run("append", self.log, "--json", '{"kind":"note","text":"héllo"}')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(run("verify", self.log).returncode, 0)

    def test_append_rejects_bad_json_exit_2(self):
        self.assertEqual(run("append", self.log, "--json", "{nope").returncode, 2)
        self.assertEqual(run("append", self.log, "--json", "[1]").returncode, 2)
        self.assertEqual(run("append", self.log, "--json", '{"x":NaN}').returncode, 2)

    def test_append_reads_stdin(self):
        r = run("append", self.log, stdin='{"kind":"note"}')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(chainlog.verify(self.log).records, 1)

    def test_append_refuses_partial_line_exit_2(self):
        self.fill(1)
        with open(self.log, "ab") as f:
            f.write(b"{")
        self.assertEqual(run("append", self.log, "--json", "{}").returncode, 2)


class MissingSigningTests(TmpDirTest):
    """Run only where cryptography is absent: the error must be clear, exit 2."""

    def test_clear_error_without_cryptography(self):
        try:
            import cryptography  # noqa: F401

            self.skipTest("cryptography is installed")
        except ImportError:
            pass
        r = run("keygen", "--out", os.path.join(self.dir, "k"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("chainlog[sign]", r.stderr)
