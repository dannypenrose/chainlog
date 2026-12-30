# chainlog

A tamper-evident log for agent runs. Every record (tool call, result, approval) is written as one line of JSONL, and each line commits to the SHA-256 hash of the line before it. Edit, delete, reorder or cut off any part of the log and `chainlog verify` tells you where the chain first breaks and why.

- Standard library only for the core. `cryptography` is needed only for signing.
- Safe for many writers: several threads and processes can append to one file at once.
- macOS and Linux (it uses `fcntl.flock`). Python 3.10 or later.

## Why you would use it

You let an AI agent work with real permissions: it runs shell commands, edits files, calls APIs, perhaps unattended overnight. Afterwards you want to know what it actually did. The obvious answer is its log, but that log is a plain file on a machine the agent can write to. An agent that went wrong (or a person covering a mistake) can quietly edit a line, drop the awkward part or cut the file short, and nothing tells you.

chainlog makes "has this record been changed?" a one-line check:

- **Reviewing an unattended run.** A Claude Code hook writes every tool call and result to a chainlog file. In the morning, `chainlog verify` either says the record is intact or names the first line that was changed.
- **After an incident.** Something was deleted or sent that should not have been. Before you trust the log to tell you how, check that the log itself was not touched.
- **Showing someone else.** A client, auditor or teammate asks what your agent did with their data. A signed, verified log is evidence, not just your word.
- **Proving a monitor stayed on.** An agent that can turn off or edit its own oversight log is not overseen. With the signing key and an anchor kept off the agent's machine, a rewrite of the whole file is caught too.

It does not stop an agent doing something bad, and it does not decide what to log. It makes the record trustworthy afterwards. To block or approve calls as they happen, put an approval proxy in front of the agent and log its decisions here.

## Install

```bash
pip install chainlog            # core
pip install "chainlog[sign]"    # adds ed25519 checkpoints (installs cryptography)
```

From a checkout: `pip install -e ".[sign]"`.

## Quick start (60 seconds)

```bash
# 1. Record some agent activity
chainlog append run.jsonl --json '{"kind":"tool_call","tool":"bash","args":{"cmd":"ls"}}'
chainlog append run.jsonl --json '{"kind":"tool_result","tool":"bash","ok":true}'

# 2. Check it
chainlog verify run.jsonl
# OK: 2 records, head seq 1 3f9a...

# 3. Tamper with it, then check again
sed -i.bak 's/"ls"/"rm"/' run.jsonl
chainlog verify run.jsonl
# BROKEN at line 1, seq 0: edited
echo $?   # 1
```

The same from Python:

```python
import chainlog

chainlog.append("run.jsonl", {"kind": "tool_call", "tool": "bash", "args": {"cmd": "ls"}})
result = chainlog.verify("run.jsonl")
print(result.ok, result.break_at)   # True None
```

Add signed checkpoints so a verifier can prove the log was not rewritten by someone without the key:

```bash
chainlog keygen --out ~/.config/chainlog/key         # writes key (0600) and key.pub
chainlog checkpoint run.jsonl --key ~/.config/chainlog/key
chainlog verify run.jsonl --pubkey ~/.config/chainlog/key.pub
```

```python
# or have append() sign a checkpoint after every 100 records
chainlog.append("run.jsonl", record, checkpoint_every=100, key="~/.config/chainlog/key")
```

## Commands

| Command | What it does |
|---|---|
| `chainlog append FILE [--json JSON]` | Append one object record (from `--json` or stdin). `--key` with `--checkpoint-every N` adds signed checkpoints. |
| `chainlog verify FILE` | Check the chain. Exit 0 intact, 1 broken, 2 usage or IO error. `--json` for machine output; `--pubkey KEY.pub` checks every checkpoint; `--anchor FILE` checks the log still matches each anchored hash; `--strict` (with `--pubkey`) fails if records follow the last checkpoint. |
| `chainlog keygen [--out PATH]` | Make an ed25519 key pair. The private key is written with mode 0600; existing files are never overwritten. |
| `chainlog checkpoint FILE --key KEY` | Append a signed checkpoint covering the current head. |
| `chainlog anchor FILE --to git REPO` | Append the head hash to `<log name>.anchors.jsonl` in a local git repo and commit it. Never pushes. |
| `chainlog anchor FILE --to file PATH` | Append the head hash to a plain file. |
| `chainlog hook FILE` | Claude Code hook: read hook JSON on stdin and append it. |
| `chainlog import-mcp-gate IN.jsonl --out OUT.jsonl` | Wrap a plain JSONL audit log (one JSON object per line) into a new chain. |

`verify` reports the first break only, with its line number, `seq` and a reason:

| Reason | Meaning |
|---|---|
| `edited` | A line's content no longer matches its hash, its bytes are not canonical, or an earlier line was rewritten and rehashed. |
| `deleted` | `seq` jumps: lines are missing. |
| `reordered` | Lines are out of order or repeated. |
| `truncated` | A partial last line, a missing final newline, an anchor beyond the end of the log, or (`--strict`) records after the last signed checkpoint. |
| `bad_genesis` | The first line does not start from the all-zero genesis hash (for example the first lines were deleted). |
| `bad_json` | A line is not a well-formed chain line. |
| `bad_checkpoint` | A checkpoint points at a hash that is not in the chain. |
| `bad_signature` | A checkpoint signature is wrong, forged, or made by a different key. |

## Use it with Claude Code

Claude Code can run a command after every tool call. `chainlog hook` reads the hook JSON on stdin and appends it. Add this to `.claude/settings.json` (or your user settings):

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "chainlog hook /var/log/agent/run.jsonl" }
        ]
      }
    ]
  }
}
```

The hook exits 1 (never 2) on failure, so a logging problem shows as a non-blocking error and does not stop the tool call. Each hook line is stored as `{"kind": "claude_code.hook", "event": ..., "tool": ..., "payload": <the full hook JSON>}`.

For a plain JSONL audit log (for example the one an MCP approval proxy writes), run `chainlog import-mcp-gate audit.jsonl --out audit.chain.jsonl`.

## Threat model

chainlog gives you evidence that a log has not been changed since it was written. It is not access control.

**What it detects**

- An edited line, including a whitespace-only change.
- A deleted, inserted, duplicated or reordered line.
- A partial or cut-off last line.
- Lines deleted from the start (bad genesis).
- With signed checkpoints: a rewrite by someone who does not hold the private key. They can recompute every hash, but cannot sign a checkpoint.
- With an anchor: truncation of the tail, and a wholesale rewrite of the file, provided the anchor is kept somewhere the writer cannot change.

**What it cannot stop**

- **Deleting the whole file**, or replacing it. Without an anchor or an earlier copy there is nothing to compare against.
- **Truncating or appending after the last checkpoint**, or before the first anchor. Hashes are public maths: anyone can drop the last lines and the shorter log is still a valid chain. Only a checkpoint or anchor made earlier exposes it.
- **Rewriting the whole file before any anchor exists.** If an attacker rebuilds a complete, self-consistent chain and no signed checkpoint or anchor was made first, `verify` passes.
- **An attacker who holds the signing key.** They can sign whatever they like.
- **Lies at write time.** chainlog records what it is given. If the agent controls what is appended, it can log false records; the chain only proves they were not changed afterwards.

**Why keys must live outside the agent's reach.** The agent's user account can read anything the agent can run. If the private key sits in the agent's workspace or home directory, the agent (or anything that compromises it) can read the key, rewrite the log and sign new checkpoints, and verification will pass. Keep the signing key in another account, a separate machine or a signing service, and have that side run `chainlog checkpoint` on a schedule. Keep anchors in a place the agent cannot write (another account's git repo, a remote you push to from outside the agent's sandbox). Check the public key out of band.

## File format

A log is UTF-8 text with one JSON object per line, each ending in `\n`. A line has exactly five fields:

| Field | Type | Meaning |
|---|---|---|
| `seq` | integer | 0 for the first line, then +1 per line, with no gaps. |
| `ts` | string | UTC time in ISO 8601 with microseconds, for example `2026-12-29T10:15:30.123456Z`. |
| `prev` | string | Hash of the previous line (hex). 64 zeros for the first line. |
| `record` | object | The caller's data. |
| `hash` | string | `SHA-256` hex of the canonical JSON of `{"seq", "ts", "prev", "record"}`. |

**Canonical JSON** (used for hashing and for the bytes written to disk): keys sorted, separators `,` and `:` with no whitespace, UTF-8 with non-ASCII characters written as themselves (not `\u` escapes), and `NaN` and `Infinity` rejected. Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)` defines it, including float formatting. `verify` also requires each line's bytes to be exactly the canonical form, so reformatting a line counts as an edit.

**Checkpoints** are ordinary lines whose record is:

```json
{"kind": "chainlog.checkpoint", "upto_seq": 99, "upto_hash": "<hash of line 99>", "key_id": "<first 16 hex of sha256(public key)>", "sig": "<base64 ed25519 signature>"}
```

The signature covers the bytes `chainlog/checkpoint/v1\n<upto_seq>\n<upto_hash>`. Key files hold the raw 32-byte ed25519 key as base64 (`KEY`, mode 0600, and `KEY.pub`).

**Anchors** are lines in a separate file: `{"file": "run.jsonl", "hash": "...", "seq": 41, "ts": "..."}`.

**Concurrency.** `append` takes an exclusive `flock` on the log, reads the last line under the lock, and writes the new line with a single `write`. It refuses to extend a log that ends in a partial line. Network file systems are not supported.

## Demo

![chainlog catching a tampered line](demo/demo.gif)

The GIF is not committed yet; it is made with `vhs demo/demo.tape`. To see the same thing in a terminal, run `./demo/demo.sh`: it builds a five-record log, verifies it, edits one line with `sed`, and shows `verify` failing at the right line with exit code 1.

## Development

```bash
python3 -m unittest discover -s tests -t .
```

The signing tests are skipped unless `cryptography` is installed.

## Licence

MIT. See `LICENSE`.
