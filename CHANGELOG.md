# Changelog

All notable changes to this project are recorded here, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## [Unreleased]

### Added

- Hash-chained JSONL log with concurrent-writer-safe `append`.
- `chainlog verify` with exact break position and reason, and `--json` output.
- Signed ed25519 checkpoints, `keygen`, and `verify --pubkey`.
- `chainlog anchor` to a git repository or a plain file.
- Claude Code hook adapter and `import-mcp-gate`.
