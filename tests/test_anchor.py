from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

import chainlog
from tests.helpers import TmpDirTest
from tests.test_cli import run


class AnchorFileTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.anchor = os.path.join(self.dir, "anchors", "a.jsonl")

    def test_anchor_to_file_then_verify_passes(self):
        self.fill(4)
        r = run("anchor", self.log, "--to", "file", self.anchor)
        self.assertEqual(r.returncode, 0, r.stderr)
        rec = json.loads(Path(self.anchor).read_text().splitlines()[-1])
        self.assertEqual(rec["seq"], 3)
        self.assertEqual(rec["hash"], chainlog.verify(self.log).head_hash)
        self.fill(2)
        self.assertEqual(run("verify", self.log, "--anchor", self.anchor).returncode, 0)

    def test_truncation_after_anchor_detected(self):
        self.fill(6)
        run("anchor", self.log, "--to", "file", self.anchor)
        self.write_lines(self.lines()[:4])
        self.assertTrue(chainlog.verify(self.log).ok)  # internally consistent
        res = chainlog.verify(self.log, anchor=self.anchor)
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.reason, "truncated")
        self.assertEqual(run("verify", self.log, "--anchor", self.anchor).returncode, 1)

    def test_whole_file_rewrite_after_anchor_detected(self):
        self.fill(4)
        run("anchor", self.log, "--to", "file", self.anchor)
        os.remove(self.log)
        for i in range(6):
            chainlog.append(self.log, {"kind": "note", "i": "forged", "n": i})
        res = chainlog.verify(self.log, anchor=self.anchor)
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.reason, "edited")

    def test_refuses_to_anchor_broken_or_empty_log(self):
        self.fill(3)
        self.edit_line(1, i=9)
        self.assertEqual(run("anchor", self.log, "--to", "file", self.anchor).returncode, 2)
        open(self.log, "wb").close()
        self.assertEqual(run("anchor", self.log, "--to", "file", self.anchor).returncode, 2)


@unittest.skipUnless(shutil.which("git"), "git not available")
class AnchorGitTests(TmpDirTest):
    def test_commit_made_locally_with_head_hash(self):
        repo = os.path.join(self.dir, "anchors-repo")
        os.mkdir(repo)
        git = lambda *a: (
            subprocess.run(
                ["git", "-C", repo, *a], capture_output=True, text=True, check=True
            ).stdout
        )
        git("init", "-q", "-b", "main")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.com")
        self.fill(3)
        r = run("anchor", self.log, "--to", "git", repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        head = chainlog.verify(self.log).head_hash
        self.assertIn(head[:12], git("log", "-1", "--format=%s"))
        self.assertEqual(git("status", "--porcelain"), "")
        anchor_file = os.path.join(repo, "run.jsonl.anchors.jsonl")
        self.assertIn(head, Path(anchor_file).read_text())
        self.assertEqual(run("verify", self.log, "--anchor", anchor_file).returncode, 0)

    def test_not_a_repo_exit_2(self):
        self.fill(1)
        self.assertEqual(run("anchor", self.log, "--to", "git", self.dir).returncode, 2)
