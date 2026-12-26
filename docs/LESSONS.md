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

## Back law (2026-12-17)

- **Lesson:** FirewallForge closed its window with no Stay/Exit question, so a stray
  close could discard unsaved work or stop a running operation silently, and
  child-process cleanup on quit was fire-and-forget.
- **Fix:** the main process intercepts window `close` (`back-law.js`),
  asks Stay / Exit (stronger wording when the renderer reports unsaved
  changes or running work, or the main process knows work is running), and
  after a confirmed Exit runs cleanup and awaits it (SIGTERM, bounded wait,
  then SIGKILL for survivors) so no zombie/orphaned processes remain.
  Internal Back/navigation is immediate unless unsaved data or a running
  operation would be lost. Smoke/simulation runs bypass the prompt.
- **Reuse:** keep the renderer dirty/running report honest whenever a new
  editor or long operation is added, and cover the guard with
  `tests/back-law.test.mjs`.

## Similar-bugs audit (2026-12-17, GameBoostForge patterns)

- **Spawn hang / orphaned grandchildren (present, fixed):** `run()` settled
  only on `close` and killed only the direct child, so a pipe-holding
  grandchild (for example under `pkexec`) could hang a plan forever and
  survive quit. Fix: `proc.js` process-group spawn/kill, settle on `exit`
  after a drain grace, group SIGKILL on quit. Real-grandchild tests added.
- **CSP inline styles (present, fixed):** four `style="..."` attributes in
  `app.js` were silently refused by `style-src 'self'`. Moved to stylesheet
  classes; CSP not weakened. Static test forbids style attributes.
- **Path guard (absent, hardened):** UFW profile names already came from a
  fixed folder with a strict name check; profile files that are symlinks
  or non-regular files are now skipped instead of followed.
- **Absent / not applicable:** pending journal overwrite (no on-disk
  pending record; plans are random single-use in-memory tokens),
  auto-restore timer (none — no automatic firewall revert exists),
  read-back sampling (every plan step's exit code is checked in order;
  nothing is sampled).

## Visual overflow audit (2026-12-17)

- Hostile-seed Electron audit added (`tools/ui-overflow.js` +
  `tools/ui-overflow-stub-preload.js`): every view plus plan modal and
  profile select at 800x600, 1024x768, 1280x800, each also at 22px root
  font, with long unbroken hostnames/rule targets/comments/profile names
  and huge rule numbers. No overflow found (44/44): table wraps, mono
  break-all, capped selects and `overflow-wrap:anywhere` already held.
  Keep the audit in the release gate so it stays that way.

## Permanent-test audit (2026-12-17, group C)

- **No main-process job claim:** two plans could interleave ufw steps.
  Fix: synchronous claim before token consumption. UFW profile file
  cap (100) now sets `profilesTruncated`, shown in the UI.

## Self bug-hunt (2026-12-25, before reviewer)

- **Direction semantics:** an outgoing address-restricted rule used
  `from <address>`, matching the local source instead of the chosen
  destination. Incoming restricts source, outgoing restricts
  destination; test both argv forms, not only incoming.
- **which() is not execution:** resolving a tool in fixed system dirs
  but spawning the bare name still searches PATH. Always execute the
  resolved absolute path (pkexec/ufw/ss) and preview that exact path.
- **Cached status goes stale:** delete snapshots and SSH warnings were
  checked against a status read arbitrarily long ago, and synthesized
  rule numbers from the verbose listing could drive a delete. Plans
  now require fresh status, a snapshot, and a truly numbered listing.
- **Partial multi-step failure:** earlier applied steps were not stated
  and the stale cache survived. Say what was applied; invalidate.
- **SSH detection:** multiport (`22,443/tcp`), range (`20:25/tcp`), and
  profile-port rules were invisible to the lockout check; FWD rules
  were dropped by the parser. Parse specs, do not regex one shape.
- **Render caps:** 2000 table rows scrolled at 66.6ms median frame
  (Xvfb software rendering); capping rendered rows at 500 with a plain
  note restored 16.7ms. Search still covers every rule.
- **Timer leak:** the back-law 30s cleanup bound timer was never
  cleared and held the test process for 30s. Clear race timers.
