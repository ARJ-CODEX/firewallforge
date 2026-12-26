# Changelog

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

First release of FirewallForge by A.R.J.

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
