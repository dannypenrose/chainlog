from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
import unittest

import chainlog
from chainlog.canonical import canonical_bytes
from tests.helpers import TmpDirTest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZERO = "0" * 64


class CanonicalTests(unittest.TestCase):
    def test_key_order_does_not_matter(self):
        a = canonical_bytes({"b": 1, "a": {"y": 2, "x": 3}})
        b = canonical_bytes({"a": {"x": 3, "y": 2}, "b": 1})
        self.assertEqual(a, b)
        self.assertEqual(a, b'{"a":{"x":3,"y":2},"b":1}')

    def test_no_whitespace(self):
        self.assertNotIn(b" ", canonical_bytes({"a": [1, 2, {"b": "c"}]}))

    def test_unicode_is_utf8_not_escaped(self):
        self.assertEqual(canonical_bytes({"k": "caf\u00e9 \u2603"}), '{"k":"café ☃"}'.encode())

    def test_unicode_stable_across_equivalent_inputs(self):
        self.assertEqual(canonical_bytes({"k": "\u00e9"}), canonical_bytes({"k": "\u00e9"}))

    def test_rejects_nan_and_infinity(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                canonical_bytes({"x": bad})

    def test_rejects_lone_surrogate(self):
        with self.assertRaises(ValueError):
            canonical_bytes({"x": "\ud800"})

    def test_rejects_unserialisable(self):
        with self.assertRaises(ValueError):
            canonical_bytes({"x": object()})


class GoldenTests(TmpDirTest):
    def test_golden_hash_never_drifts(self):
        # Fixed inputs give a fixed hash: protects the on-disk format.
        body = {
            "seq": 0,
            "ts": "2026-01-01T00:00:00.000000Z",
            "prev": ZERO,
            "record": {"b": 2, "a": "é"},
        }
        expected_input = (
            b'{"prev":"' + ZERO.encode() + b'","record":{"a":"\xc3\xa9","b":2},'
            b'"seq":0,"ts":"2026-01-01T00:00:00.000000Z"}'
        )
        self.assertEqual(canonical_bytes(body), expected_input)
        self.assertEqual(chainlog.compute_hash(body), hashlib.sha256(expected_input).hexdigest())
        self.assertEqual(
            chainlog.compute_hash(body),
            "99e768d63dbc646858cd8969e4731b7f3cd34547a975ddd567f01175492fa102",
        )


class AppendTests(TmpDirTest):
    def test_round_trip(self):
        self.fill(5)
        res = chainlog.verify(self.log)
        self.assertTrue(res.ok)
        self.assertEqual(res.records, 5)
        self.assertEqual(res.head_seq, 4)

    def test_line_shape_and_genesis(self):
        line = chainlog.append(self.log, {"kind": "note"})
        self.assertEqual(set(line), {"seq", "ts", "prev", "record", "hash"})
        self.assertEqual(line["seq"], 0)
        self.assertEqual(line["prev"], ZERO)
        self.assertRegex(line["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
        self.assertEqual(line["hash"], chainlog.compute_hash(line))

    def test_each_line_commits_to_previous(self):
        a = chainlog.append(self.log, {"n": 1})
        b = chainlog.append(self.log, {"n": 2})
        self.assertEqual(b["prev"], a["hash"])
        self.assertEqual(b["seq"], 1)

    def test_file_is_canonical_jsonl(self):
        self.fill(2)
        for raw in self.lines():
            self.assertEqual(raw, canonical_bytes(json.loads(raw)))

    def test_rejects_nan_without_writing(self):
        with self.assertRaises(ValueError):
            chainlog.append(self.log, {"x": float("nan")})
        self.assertFalse(os.path.exists(self.log) and os.path.getsize(self.log) > 0)

    def test_record_must_be_object(self):
        with self.assertRaises(TypeError):
            chainlog.append(self.log, [1, 2])  # type: ignore[arg-type]

    def test_refuses_to_extend_partial_last_line(self):
        self.fill(2)
        with open(self.log, "ab") as f:
            f.write(b'{"seq":2,"ts"')
        with self.assertRaises(chainlog.ChainError):
            chainlog.append(self.log, {"n": 3})

    def test_threads_append_safely(self):
        def work():
            for i in range(50):
                chainlog.append(self.log, {"i": i})

        threads = [threading.Thread(target=work) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        res = chainlog.verify(self.log)
        self.assertTrue(res.ok, res)
        self.assertEqual(res.records, 200)

    def test_processes_append_safely(self):
        code = (
            "import sys, chainlog\n"
            "for i in range(200):\n"
            "    chainlog.append(sys.argv[1], {'proc': sys.argv[2], 'i': i})\n"
        )
        env = dict(os.environ, PYTHONPATH=ROOT)
        procs = [
            subprocess.Popen([sys.executable, "-c", code, self.log, str(p)], env=env)
            for p in range(4)
        ]
        for p in procs:
            self.assertEqual(p.wait(), 0)
        res = chainlog.verify(self.log)
        self.assertTrue(res.ok, res)
        self.assertEqual(res.records, 800)
        seqs = [json.loads(line)["seq"] for line in self.lines()]
        self.assertEqual(seqs, list(range(800)))


class VerifyTamperTests(TmpDirTest):
    def assert_break(self, res, line, seq, reason):
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.line, line)
        self.assertEqual(res.break_at.seq, seq)
        self.assertEqual(res.break_at.reason, reason)

    def test_empty_file_is_ok(self):
        open(self.log, "wb").close()
        res = chainlog.verify(self.log)
        self.assertTrue(res.ok)
        self.assertEqual(res.records, 0)

    def test_missing_file_raises(self):
        with self.assertRaises(OSError):
            chainlog.verify(os.path.join(self.dir, "nope.jsonl"))

    def test_edited_line(self):
        self.fill(6)
        self.edit_line(3, i=999)
        self.assert_break(chainlog.verify(self.log), 4, 3, "edited")

    def test_edited_and_rehashed_line_breaks_at_next(self):
        self.fill(6)
        lines = self.lines()
        obj = json.loads(lines[2])
        obj["record"]["i"] = 999
        obj["hash"] = chainlog.compute_hash(obj)
        lines[2] = canonical_bytes(obj)
        self.write_lines(lines)
        res = chainlog.verify(self.log)
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.line, 4)
        self.assertEqual(res.break_at.reason, "edited")

    def test_whitespace_only_change_is_flagged(self):
        self.fill(3)
        lines = self.lines()
        lines[1] = lines[1].replace(b",", b", ", 1)
        self.write_lines(lines)
        self.assert_break(chainlog.verify(self.log), 2, 1, "edited")

    def test_deleted_middle_line(self):
        self.fill(6)
        lines = self.lines()
        del lines[2]
        self.write_lines(lines)
        self.assert_break(chainlog.verify(self.log), 3, 3, "deleted")

    def test_deleted_first_line_is_bad_genesis(self):
        self.fill(4)
        lines = self.lines()
        del lines[0]
        self.write_lines(lines)
        self.assert_break(chainlog.verify(self.log), 1, 1, "bad_genesis")

    def test_bad_genesis_prev(self):
        self.fill(1)
        lines = self.lines()
        obj = json.loads(lines[0])
        obj["prev"] = "1" * 64
        obj["hash"] = chainlog.compute_hash(obj)
        self.write_lines([canonical_bytes(obj)])
        self.assert_break(chainlog.verify(self.log), 1, 0, "bad_genesis")

    def test_swapped_adjacent_lines(self):
        self.fill(6)
        lines = self.lines()
        lines[2], lines[3] = lines[3], lines[2]
        self.write_lines(lines)
        self.assert_break(chainlog.verify(self.log), 3, 3, "reordered")

    def test_swapped_distant_lines(self):
        self.fill(8)
        lines = self.lines()
        lines[1], lines[5] = lines[5], lines[1]
        self.write_lines(lines)
        res = chainlog.verify(self.log)
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.line, 2)
        self.assertEqual(res.break_at.reason, "reordered")

    def test_duplicated_line_is_reordered(self):
        self.fill(4)
        lines = self.lines()
        lines.insert(3, lines[2])
        self.write_lines(lines)
        self.assert_break(chainlog.verify(self.log), 4, 2, "reordered")

    def test_partial_last_line_is_truncated(self):
        self.fill(4)
        with open(self.log, "rb") as f:
            data = f.read()
        with open(self.log, "wb") as f:
            f.write(data[:-20])
        res = chainlog.verify(self.log)
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.line, 4)
        self.assertEqual(res.break_at.reason, "truncated")

    def test_missing_final_newline_is_truncated(self):
        self.fill(2)
        with open(self.log, "rb") as f:
            data = f.read()
        with open(self.log, "wb") as f:
            f.write(data[:-1])
        self.assert_break(chainlog.verify(self.log), 2, 1, "truncated")

    def test_garbage_middle_line_is_bad_json(self):
        self.fill(4)
        lines = self.lines()
        lines[1] = b"not json"
        self.write_lines(lines)
        self.assert_break(chainlog.verify(self.log), 2, None, "bad_json")

    def test_missing_fields_is_bad_json(self):
        self.fill(2)
        lines = self.lines()
        lines[1] = b'{"seq":1}'
        self.write_lines(lines)
        self.assert_break(chainlog.verify(self.log), 2, None, "bad_json")

    def test_every_single_edit_position_detected(self):
        self.fill(5)
        original = self.lines()
        for i in range(5):
            self.write_lines(original)
            self.edit_line(i, i="x")
            res = chainlog.verify(self.log)
            self.assertFalse(res.ok)
            self.assertEqual(res.break_at.line, i + 1)

    def test_first_break_only_reported(self):
        self.fill(8)
        self.edit_line(2, i="a")
        self.edit_line(6, i="b")
        self.assertEqual(chainlog.verify(self.log).break_at.line, 3)


class CheckpointStructureTests(TmpDirTest):
    """Checkpoint structure checks that need no signing library."""

    def test_forged_checkpoint_hash_detected_without_key(self):
        self.fill(3)
        head = chainlog.verify(self.log).head_hash
        chainlog.append(
            self.log,
            {
                "kind": "chainlog.checkpoint",
                "upto_seq": 2,
                "upto_hash": head,
                "key_id": "0" * 16,
                "sig": "AAAA",
            },
        )
        self.assertTrue(chainlog.verify(self.log).ok)
        chainlog.append(
            self.log,
            {
                "kind": "chainlog.checkpoint",
                "upto_seq": 2,
                "upto_hash": "f" * 64,
                "key_id": "0" * 16,
                "sig": "AAAA",
            },
        )
        res = chainlog.verify(self.log)
        self.assertFalse(res.ok)
        self.assertEqual(res.break_at.reason, "bad_checkpoint")
        self.assertEqual(res.break_at.line, 5)

    def test_counts_unsigned_tail(self):
        self.fill(3)
        head = chainlog.verify(self.log).head_hash
        chainlog.append(
            self.log,
            {
                "kind": "chainlog.checkpoint",
                "upto_seq": 2,
                "upto_hash": head,
                "key_id": "0" * 16,
                "sig": "AAAA",
            },
        )
        self.fill(2)
        res = chainlog.verify(self.log)
        self.assertEqual(res.checkpoints, 1)
        self.assertEqual(res.unsigned_tail, 2)


if __name__ == "__main__":
    unittest.main()
