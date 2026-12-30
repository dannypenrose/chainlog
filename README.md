# chainlog

A tamper-evident log for agent runs. Every record (tool call, result, approval) is written as one line of JSONL, and each line commits to the SHA-256 hash of the line before it. Edit, delete, reorder or cut off any part of the log and `chainlog verify` tells you where the chain first breaks and why.

- Standard library only for the core. `cryptography` is needed only for signing.
- Safe for many writers: several threads and processes can append to one file at once.
- macOS and Linux (it uses `fcntl.flock`). Python 3.10 or later.

## Demo

To see it catch a tampered log, run `./demo/demo.sh` from a checkout. It builds a five-record log, verifies it, edits one line with `sed`, and shows `verify` failing at the right line with exit code 1. (A recorded GIF is planned.)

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
pip install "git+https://github.com/dannypenrose/chainlog"                  # core
pip install "chainlog[sign] @ git+https://github.com/dannypenrose/chainlog"  # adds ed25519 checkpoints (installs cryptography)
```

A PyPI release is coming; until then install from GitHub as above. (The name `chainlog` on PyPI belongs to a different, unrelated package, so `pip install chainlog` will not give you this tool.)

From a checkout: `pip install -e ".[sign]"`.

## Quick start (60 seconds)

```bash
# 1. Record some agent activity
chainlog append run.jsonl --json '{"kind":"tool_call","tool":"bash","args":{"cmd":"ls"}}'
chainlog append run.jsonl --json '{"kind":"tool_result","tool":"bash","ok":true}'

# 2. Check it
chainlog verify run.jsonl
# OK: 2 records, head seq 1 fe2497cf06bdcf5e...   (your hash will differ)

# 3. Tamper with it, then check again
sed -i.bak 's/"ls"/"rm"/' run.jsonl
chainlog verify run.jsonl
# BROKEN at line 1, seq 0: edited
#   line content does not match its hash
echo $?   # 1

# 4. Put the original back (used again below)
mv run.jsonl.bak run.jsonl
```

The same from Python:

```python
import chainlog

chainlog.append("py-run.jsonl", {"kind": "tool_call", "tool": "bash", "args": {"cmd": "ls"}})
result = chainlog.verify("py-run.jsonl")
print(result.ok, result.break_at)  # True None
```

Add signed checkpoints so a verifier can prove the log was not rewritten by someone without the key:

```bash
chainlog keygen --out ~/.config/chainlog/key         # writes key (0600) and key.pub
chainlog checkpoint run.jsonl --key ~/.config/chainlog/key
chainlog verify run.jsonl --pubkey ~/.config/chainlog/key.pub
```

```python
import chainlog

# or have append() sign a checkpoint after every 100 records
record = {"kind": "tool_call", "tool": "bash", "args": {"cmd": "ls"}}
chainlog.append("py-run.jsonl", record, checkpoint_every=100, key="~/.config/chainlog/key")
```

## How it works

Each record is wrapped in a line with a sequence number, a UTC timestamp, the hash of the previous line and its own SHA-256 hash. Change any byte and that line's hash no longer matches; delete or reorder lines and the numbering or the links break. `chainlog verify` walks the file once and reports the first line where it stops adding up. Signed checkpoints and anchors extend this to catch someone who rebuilds the whole chain; see the threat model below.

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

## How it compares

| Tool | Pick it when | chainlog instead when |
|---|---|---|
| A plain append-only log (`chattr +a`, or a file only a logging service can write) | The writer is trusted and the file's permissions are enough. | You also want to prove to someone else, afterwards, that the content was not changed, or you cannot control the file's permissions. |
| Sigstore Rekor or another public transparency log | You want a public, independently operated log with third-party witnesses, for example for software artifacts. | You want something local and private that needs no service or network: one file, one command. |
| Signed git commits | Your records already live in a git repo and a commit per record is acceptable. | You have many small, frequent records from concurrent writers, and you want a per-record check that names the first broken line. |
| Trillian (and similar Merkle-tree logs) | You run a server and need proofs of inclusion and consistency for very large logs. | You want a single-file log with no server to run. |

chainlog is deliberately smaller than all of these: tamper evidence for one agent run, on one machine, checked with one command. For the strongest guarantees, keep an anchor or signed checkpoint somewhere the agent cannot write (see the threat model).

## Pairs with

**mcp-gate** (planned, not released yet) will be an approval proxy for MCP tool calls: it will decide which calls an agent may make and write each decision as a log that chainlog can chain and verify. `chainlog import-mcp-gate` already reads a plain JSONL audit log. No link until it exists.

## Development

```bash
python3 -m unittest discover -s tests -t .
```

The signing tests are skipped unless `cryptography` is installed (`pip install -e ".[sign]"`); with it installed, one test (the clear error when `cryptography` is missing) is skipped instead. Lint with `uvx ruff check .` and `uvx ruff format --check .`.

## Contributing

Issues and small pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).
