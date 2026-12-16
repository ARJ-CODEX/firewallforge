# Contributing to FirewallForge

Owner and author: A.R.J. Official GitHub: https://github.com/ARJ-CODEX
Repository: https://github.com/ARJ-CODEX/firewallforge

## Reporting bugs

Open an issue in the repository with your Linux distribution and version,
the FirewallForge version, what you did, what you expected, and what
happened. Never include passwords, private keys, or other secrets. If a
report involves firewall rules, remove addresses you consider private.

## Contributor credit policy

A verified bug reporter may opt in to be credited by chosen display name
and GitHub profile as a development contributor in CONTRIBUTORS.md and the
app guide. Credit is added only with explicit consent and after the report
is verified. A.R.J remains the owner and author; contributor credit does
not transfer ownership.

## Code contributions

FirewallForge is proprietary software under the A.R.J license. Code
contributions are accepted only by prior agreement with A.R.J. Any agreed
contribution must keep the safety model intact: plan-first changes, exact
command preview, confirmation, single-use expiring plan tokens, pkexec-only
privilege, argument arrays without a shell, strict input validation, and
fail-closed behavior when UFW or pkexec is unavailable. Tests must never
change the real firewall of the machine running them; use mocked command
output and dry-run plans.
