# Security policy

## Reporting a vulnerability

Please report security issues privately, through GitHub's
[Report a vulnerability](https://github.com/dannypenrose/chainlog/security/advisories/new)
form (private vulnerability reporting). Do not open a public issue.

Include what you found, how to reproduce it, and the version or commit. I aim to reply within a week.

## What counts

chainlog is a tamper-evidence tool, so the interesting reports are ways to change, remove or add log
content that `chainlog verify` still accepts, or ways to forge a checkpoint or anchor. The README's
threat model lists what chainlog is known not to stop; those cases are documented limits, not
vulnerabilities.

## Supported versions

Only the latest minor release receives fixes.
