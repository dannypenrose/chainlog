# Changelog

All notable changes to this project are recorded here, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## [Unreleased]

## [0.1.0] - 2026-12-30

### Added

- Hash-chained JSONL log with concurrent-writer-safe `append`.
- `chainlog verify` with exact break position and reason, and `--json` output.
- Signed ed25519 checkpoints, `keygen`, and `verify --pubkey`.
- `chainlog anchor` to a git repository or a plain file.
- Claude Code hook adapter and `import-mcp-gate`.
- Contributor files: security policy, contributing guide, code of conduct, issue and pull request templates.

### Changed

- Install instructions now use the GitHub URL; the `chainlog` name on PyPI belongs to an unrelated package.
- CI runs `ruff check` and `ruff format --check`, pins actions to commit SHAs, uses read-only permissions, and also runs the tests without the `sign` extra.
- Package metadata: project URLs, classifiers, SPDX licence.
- README: how chainlog compares with nearby tools, and a note on the planned mcp-gate pairing.

[Unreleased]: https://github.com/dannypenrose/chainlog/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/dannypenrose/chainlog/releases/tag/v0.1.0
