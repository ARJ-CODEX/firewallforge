# Changelog

## 1.0.12 — 2026-12-27

- Backups and saved profiles work again on systems where reading the
  firewall status needs administrator approval: saving falls back to
  the disclosed read-only approved status read instead of refusing
  forever because the unprivileged refresh marked the last approved
  status stale. Cancelling the approval saves nothing.
- Caps agree with each other: multiport duplicate rules are recorded
  as one aggregated skipped entry per listed rule, expanded backup
  rules are capped at the restore limit with the omission stated in
  the file, backups/profiles can hold up to the rule-reading limit,
  and the blocked-attempts log keeps the newest entries at its cap.
- A restore or profile switch needing more than 64 steps now runs
  as reviewed batches of at most 64 steps (adds first, then deletes,
  default policies in the final batch); repeating the same restore
  or profile switch applies the next batch until the rules match.
- Editing only the comment of the last rule appends the replacement
  instead of inserting past the end of the rule list, which UFW
  could refuse after the original was already deleted.
- Existing settings and user data are preserved.

## 1.0.11 — 2026-12-27

- A backup with more than 500 skipped entries (for example many IPv6
  companion entries) can now be restored again: the restore validator
  and the import size limit accept the largest backup FirewallForge
  itself can write, instead of rejecting its own file.
- Status reads are serialized, so an administrator-approved read that
  waits on the system prompt is always cached when it completes; a
  refresh in between can no longer leave the stale status in place
  and make backups, profiles, and plans refuse after approval.
- Administrator approval is fully disclosed before any prompt: both
  read-only status commands, the multi-step batch runner, and the
  status re-read/read-back around applying a plan.
- Updated the bundled Electron runtime from the end-of-life 35 series
  to the supported 45 series.
- Existing settings and user data are preserved.

## 1.0.10 — 2026-12-27

- Backups and saved profiles can no longer be written from the stale
  last-approved status: the stale marker is preserved in the status
  cache and honoured when a current read is required, instead of
  being dropped so the refusal never fired.
- When the firewall status cannot be read, the rule count is shown
  as unknown instead of a fabricated 0, the rules list says it is
  unknown rather than empty, and no empty backup or profile can be
  saved from an unreadable status.
- Existing settings and user data are preserved.

## 1.0.9 — 2026-12-27

- Adding a rule that already exists (or the same rule twice in one
  plan, backup, or profile) is refused, because UFW would skip it and
  report success while changing nothing.
- The protection shield is honest: an active firewall with a
  default-allow incoming policy or an allow-all incoming rule shows
  NOT PROTECTED, and a stale status shows CHECK STATUS.
- Editing a rule to an unrestricted specification no longer uses
  numbered insert, which could create an IPv6 companion and delete
  the wrong entry; it adds first and deletes the old rule by its
  exact specification.
- Backups and saved profiles are never written from the stale
  last-approved status; a current read is required first.
- Multi-step plans run after one administrator approval instead of
  prompting for every step, stopping at the first failure.
- Profile replace is count-aware: duplicate copies and excess IPv6
  companions are removed instead of being reported as already
  matching.
- Existing settings and user data are preserved.

## 1.0.8 — 2026-12-27

- Saved network profiles are fully validated (including the total rule
  cap) before anything is written, so an over-limit save is refused
  with the existing profiles untouched instead of writing a file that
  could not be loaded back.
- Deleting an unrestricted rule also removes orphan extra IPv6
  companion entries and interface-bound companions, and Anywhere-target
  deletions are verified by the exact listed rule.
- Move up/down and comment-only edits delete first and re-insert,
  because UFW skips inserting a rule that already exists; editing a
  rule into a specification that already exists is refused instead of
  silently deleting it.
- A plan is re-checked against a fresh status read immediately before
  execution and refused if the firewall changed since review; the
  review window locks itself when the plan expires.
- Existing settings and user data are preserved.

## 1.0.7 — 2026-12-27

- Deleting a rule now deletes its IPv6 companion entry in the same
  reviewed plan, so traffic is not left allowed over IPv6, and the
  read-back verification checks the companion is gone.
- On systems where reading the firewall status needs administrator
  approval, a refresh no longer wipes the last approved rule list; it
  is shown marked as the last approved status, and plan read-back
  verification falls back to an approved read.
- Backups and saved profiles state plainly when the rule list was
  truncated or holds more rules than a restore accepts, instead of
  presenting a partial copy as complete.
- The log allow-plan shortcut is offered only for inbound blocks with
  a valid source address; comment-only edits that could delete the
  rule on IPv6 systems are refused with a safe alternative; changes
  that cannot be verified automatically say so.
- Existing settings and user data are preserved.

## 1.0.6 — 2026-12-27

- Rules backup to a validated JSON file and restore-import as a reviewed
  plan that adds only missing rules and applies saved default policies.
- Blocked-attempts log viewer with search, blocked/allowed filter, and an
  allow-plan shortcut for a blocked source address and port.
- Edit, duplicate, and reorder (move up/down) rules through the plan flow,
  with numbered reordering refused where IPv6 companion entries would make
  it unsafe.
- Temporary rules (15 minutes to 7 days) marked with their expiry time;
  expired rules are shown for a reviewed deletion plan and never delete
  themselves silently without administrator approval.
- Named network profiles (for example Home and Public) saved locally;
  switching replaces the rule set through a reviewed plan, or adds only
  the missing rules.
- Applied plans are read back and verified against the reviewed plan
  where the status can be read.
- Existing settings and user data are preserved.

## 1.0.5 — 2026-12-27

- Removed the redundant author byline from the interface; the © A.R.J
  credit remains under the three link icons in the menu.
- Existing settings and user data are preserved.

## 1.0.4 — 2026-12-26

- Updated the A.R.J link icons in the menu (GitHub, apps home, and donate), with the apps-home icon showing the complete A/J mark inside its circle.
- Existing settings and user data are preserved.

## 1.0.3 — 2026-12-25

- Outgoing address-restricted rules now restrict the destination address
  (previously the local source was matched instead).
- SSH lockout detection covers multiport, range, and application-profile
  rules; forwarded (FWD) rules are listed instead of dropped.
- Plans are checked against fresh status, delete requires the numbered
  rule list and an exact snapshot, and partial multi-step failures state
  which steps were already applied.
- System tools run by absolute path, plan previews show the exact
  commands, report export is atomic, and Escape cancels an open plan.

- Unsigned Linux x86_64 AppImage and .deb; verify the SHA-256 checksums.

## 1.0.2 — 2026-12-18

- Scrollability fix (2026-12-18 audit): the fixed-height navigation
  drawer now scrolls internally (`overflow-y:auto`), so navigation
  items below the window height are reachable at short window heights
  and larger font sizes instead of being clipped with no scroller.
- Unsigned Linux x86_64 AppImage and .deb; verify the SHA-256 checksums.

## 1.0.1

- Back law: closing the FirewallForge window now asks Stay / Exit first, with
  stronger wording when unsaved changes or a running operation would be
  lost. Internal Back/navigation stays immediate unless unsaved data or a
  running operation is at stake, then it asks with clear options.
- Confirmed exit runs cleanup and waits for helper processes to end, so
  no zombie or orphaned processes remain. Saved data/config preserved.
- Similar-bugs audit fixes (process-group kill, CSP-safe styles,
  canonical path guards, full read-back verification where applicable).
- Unsigned Linux x86_64 AppImage and .deb; verify the SHA-256 checksums.

- Permanent-test audit: firewall plans take a main-process claim before token consumption, and the profile-file cap reports truncation.

## 1.0.0 - 2026-12-16

First release of FirewallForge.

- Firewall status overview with UFW detection and default policy view.
- Active rules list with search and action/direction filters.
- Listening ports and services overview with exposure labels.
- Allow, deny, reject, and limit rules for ports, ranges, and installed
  application profiles, with optional source address or network.
- Delete rule with snapshot checking against the current rule list.
- Enable and disable the firewall; change default incoming and outgoing
  policies.
- Presets: SSH, SSH with rate limiting, web server (HTTP/HTTPS), file
  sharing (Samba/SMB ports), printing, and custom port.
- Plan-first safety: exact command preview, plain-English effect,
  warnings, confirmation checkbox, extra confirmation for lockout risks,
  expiring single-use plan tokens, pkexec-only privilege, fail-closed
  behavior when UFW or pkexec is unavailable.
- Export a plain-text rules report, generated and saved locally.
- Complete user guide in the app and in GUIDE.md.
- Native Linux AppImage and .deb builds (x86_64, unsigned).
