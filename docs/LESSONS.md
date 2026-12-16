# Lessons - FirewallForge

Owner: A.R.J. Recorded during the 1.0.0 build (2026-12-16).

## Mistakes, risks, and solutions

- **A firewall manager can lock the user out of their own computer.**
  Enabling the firewall without an SSH rule, denying port 22, deleting the
  SSH rule, or setting a blocking default policy are the dangerous paths.
  Solution: every change is a plan with exact command preview,
  plain-English effect, and warnings; high-risk plans require a second
  confirmation about lockout risk; the enable and default-policy plans
  check whether any rule currently allows SSH and warn specifically.
- **Reading UFW status may itself need root.** On many systems
  `ufw status` refuses unprivileged reads. Solution: try unprivileged
  first; if refused, show the exact read-only pkexec command and let the
  user explicitly load status with administrator approval. Never escalate
  silently, and never plan a change against an unknown current state.
- **Rule numbers shift after deletion.** Deleting by a stale number can
  remove the wrong rule. Solution: the delete plan carries a snapshot of
  the selected rule text and the main process refuses the plan if the
  current rule at that number no longer matches; the user must refresh
  and review again.
- **Confirmation tokens must not be replayable.** A captured or repeated
  execute request must not re-apply a change. Solution: plan tokens are
  random 192-bit values, single-use (consuming destroys them), expire
  after two minutes, and are deleted on cancel. Verified by unit tests
  for replay, expiry, and cancel.
- **Renderer input is an injection surface.** Ports, addresses, profile
  names, and comments all end up in a privileged argv. Solution: strict
  allowlist validation in the main process (port digits only, IP/CIDR
  parsing with leading-zero rejection, profile names checked against the
  installed list, comment charset), execution with `spawn` argument arrays
  and `shell: false`, and hostile-input unit tests covering semicolons,
  command substitution, pipes, and option-style profile names.
- **Tests must never touch the real firewall.** The build VM has no UFW
  or pkexec, which is itself a useful fail-closed test. Solution: all
  change paths are exercised through mocked UFW output fixtures
  (active, inactive, many rules, hostile output) and dry-run plans;
  simulation mode is enabled only through the environment, never from
  the renderer, shows a banner, and cannot execute privileged commands.
- **Tool output is untrusted text.** Rule comments and program names come
  from the system and could contain terminal escapes or markup. Solution:
  control characters are stripped during parsing, list sizes are capped,
  and the renderer escapes all interpolated values.
- **A test expectation was wrong, not the code.** The filter test expected
  three rules to match the search "ssh"; only two contain the text (the
  comment "SSH access" and the OpenSSH profile). The expectation was
  corrected after checking the fixture, rather than changing the filter.
- **Child processes must not outlive the app.** Every spawned command is
  tracked, timed out, and killed on quit; a single-instance lock prevents
  duplicate windows. No zombie processes are left behind.
- **Rust is not automatically a win.** Parsing 5,000 rules takes roughly
  18-38 ms and filtering about 3 ms in JavaScript, while the real cost of
  a change is the administrator prompt and UFW. Shipping a native binary
  would add trusted surface to a security tool for no measured benefit.
  See RUST_ASSESSMENT.md.
- **fpm .deb build failed with ENOSPC, not a config error.** The first
  electron-builder run produced the AppImage, then fpm exited 1 while
  copying the unpacked app into its staging directory:
  `IO.copy_stream: No space left on device - sendfile (Errno::ENOSPC)`.
  Cause: `/tmp` on the build VM is a 512 MB tmpfs, too small to stage a
  ~275 MB Electron app plus the compressed package, especially with
  several builders running in parallel. Maintainer, compression, and
  package fields were all valid. Solution: build with `TMPDIR` pointing
  at a directory on the real disk inside the project
  (`mkdir -p .tmp && TMPDIR="$PWD/.tmp" ./node_modules/.bin/electron-builder --linux deb --x64`).
  The .deb then built successfully. Note xz compression of the Electron
  payload is slow on a throttled CPU (about 13 minutes here); allow a
  generous timeout so the build is not killed mid-compression.
