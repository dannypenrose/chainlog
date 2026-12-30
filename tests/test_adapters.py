from __future__ import annotations

import json
import os
from pathlib import Path

import chainlog
from tests.helpers import TmpDirTest
from tests.test_cli import run

PAYLOAD = {
    "session_id": "abc123",
    "hook_event_name": "PostToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "ls -la"},
    "tool_response": {"stdout": "total 0", "stderr": "", "interrupted": False},
}


class HookTests(TmpDirTest):
    def test_hook_appends_payload(self):
        r = run("hook", self.log, stdin=json.dumps(PAYLOAD))
        self.assertEqual(r.returncode, 0, r.stderr)
        line = json.loads(self.lines()[0])
        self.assertEqual(line["record"]["kind"], "claude_code.hook")
        self.assertEqual(line["record"]["event"], "PostToolUse")
        self.assertEqual(line["record"]["tool"], "Bash")
        self.assertEqual(line["record"]["payload"], PAYLOAD)
        self.assertTrue(chainlog.verify(self.log).ok)

    def test_hook_chains_several_events(self):
        for _ in range(3):
            self.assertEqual(run("hook", self.log, stdin=json.dumps(PAYLOAD)).returncode, 0)
        self.assertEqual(chainlog.verify(self.log).records, 3)

    def test_hook_bad_input_exits_1_never_2(self):
        # Exit 2 would block the tool call in Claude Code; failures must not.
        r = run("hook", self.log, stdin="not json")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(self.log) and os.path.getsize(self.log))

    def test_hook_non_object_exits_1(self):
        self.assertEqual(run("hook", self.log, stdin="[1]").returncode, 1)


class ImportMcpGateTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.dir, "audit.jsonl")
        self.out = os.path.join(self.dir, "chained.jsonl")

    def write_src(self, text):
        with open(self.src, "w", encoding="utf-8") as f:
            f.write(text)

    def test_wraps_plain_jsonl(self):
        self.write_src(
            '{"tool":"read_file","decision":"allow"}\n\n{"tool":"write_file","decision":"deny"}\n'
        )
        r = run("import-mcp-gate", self.src, "--out", self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        res = chainlog.verify(self.out)
        self.assertTrue(res.ok)
        self.assertEqual(res.records, 2)
        first = json.loads(Path(self.out).read_bytes().splitlines()[0])
        self.assertEqual(first["record"], {"tool": "read_file", "decision": "allow"})

    def test_bad_line_reports_line_number_and_writes_nothing(self):
        self.write_src('{"a":1}\nnope\n')
        r = run("import-mcp-gate", self.src, "--out", self.out)
        self.assertEqual(r.returncode, 2)
        self.assertIn("line 2", r.stderr)
        self.assertFalse(os.path.exists(self.out))

    def test_refuses_existing_output(self):
        self.write_src('{"a":1}\n')
        Path(self.out).write_text("x")
        self.assertEqual(run("import-mcp-gate", self.src, "--out", self.out).returncode, 2)

    def test_non_object_line_rejected(self):
        self.write_src("[1,2]\n")
        self.assertEqual(run("import-mcp-gate", self.src, "--out", self.out).returncode, 2)
