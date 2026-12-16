# Rust Assessment - FirewallForge

Date: 2026-12-16. Owner: A.R.J.

## Candidate workloads

FirewallForge has no bulk file or network workload. The heaviest local
computation is parsing UFW status output, filtering the rule list while
typing, and building a change plan (including the SSH-exposure check over
all rules). The privileged work itself is done by UFW through pkexec, so a
Rust component could not speed up the actual firewall change.

## Measurement

JavaScript core (`core.js`), Node 24, three runs, on a synthetic status
with 5,000 rules (far beyond a typical desktop rule set; the parser caps
at 5,000 rules):

| Operation | Run 1 | Run 2 | Run 3 |
| --- | ---: | ---: | ---: |
| Parse 5,000 rules | 18.52 ms | 17.91 ms | 37.64 ms |
| Filter 5,000 rules (average of 100) | 2.958 ms | 2.756 ms | 4.208 ms |
| Build enable plan incl. SSH check (average of 1,000) | 0.584 ms | 0.453 ms | 1.192 ms |

All operations complete well within one display frame budget at realistic
rule counts (tens of rules parse in under a millisecond). The Rust
toolchain is also not installed in the build environment, so a Rust binary
could not be built or verified here.

## Decision

Do not ship Rust in FirewallForge 1.0.0. There is no measured benefit:
parsing, filtering, and plan building are already interactive, and the
dominant cost of any change is the system administrator prompt and UFW
itself. Adding a native binary would enlarge the trusted code surface of a
security tool without improving speed, memory, or reliability. The
JavaScript implementation is the shipped implementation, not a fallback.
Reassess only if a future feature adds a genuinely heavy local workload,
and then measure first, as required by the standing rule.
