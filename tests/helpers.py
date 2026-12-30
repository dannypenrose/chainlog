"""Shared test helpers."""

from __future__ import annotations

import json
import os
import tempfile
import unittest


class TmpDirTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.log = os.path.join(self.dir, "run.jsonl")

    def lines(self) -> list[bytes]:
        with open(self.log, "rb") as f:
            return f.read().split(b"\n")[:-1]

    def write_lines(self, lines: list[bytes]) -> None:
        with open(self.log, "wb") as f:
            f.write(b"".join(line + b"\n" for line in lines))

    def fill(self, n: int) -> None:
        import chainlog

        for i in range(n):
            chainlog.append(self.log, {"kind": "note", "i": i})

    def edit_line(self, index: int, **record_changes) -> None:
        lines = self.lines()
        obj = json.loads(lines[index])
        obj["record"].update(record_changes)
        lines[index] = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
        self.write_lines(lines)
