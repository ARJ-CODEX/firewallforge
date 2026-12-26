# FirewallForge 1.0.4

Icon-update release by A.R.J. Native Linux desktop application: AppImage and
.deb (x64), unsigned; verify downloads against SHA256SUMS.

- Updated the A.R.J link icons in the menu (GitHub, apps home, and donate),
  with the apps-home icon showing the complete A/J mark inside its circle.
- The free version is complete and no feature is locked. No Pro checkout or
  license activation is active in this release. You can support A.R.J
  voluntarily through the coffee icon in the app, which opens the official
  donate page: https://arj-donate.pages.dev. No feature is locked behind a
  donation.
- Existing settings and user data are preserved.

## Assets

- `FirewallForge-1.0.4-linux-x86_64.AppImage`
- `FirewallForge-1.0.4-linux-amd64.deb`
- `RELEASE_NOTES.md`
- `SHA256SUMS`

---

# FirewallForge 1.0.3

Hardening release by A.R.J. Native Linux desktop application: AppImage and
.deb (x64), unsigned; verify downloads against SHA256SUMS.

- Outgoing address-restricted rules now restrict the destination address
  (previously the local source was matched instead).
- SSH lockout detection covers multiport, range, and application-profile
  rules; forwarded (FWD) rules are listed instead of dropped.
- Plans are checked against fresh status, delete requires the numbered
  rule list and an exact snapshot, and partial multi-step failures state
  which steps were already applied.
- System tools run by absolute path, plan previews show the exact
  commands, report export is atomic, and Escape cancels an open plan.
- Existing settings and user data are preserved.

## Assets

- `FirewallForge-1.0.3-linux-x86_64.AppImage`
- `FirewallForge-1.0.3-linux-amd64.deb`
- `SHA256SUMS` — verify downloads against these checksums.

---

# FirewallForge 1.0.2

Release date: 2026-12-18. Owner and author: A.R.J.

Scrollability fix release. Native Linux desktop application: AppImage and
.deb (x86_64), **unsigned**; verify downloads against SHA256SUMS before
installing or running.

- Navigation drawer scroll fix: the fixed-height drawer now scrolls
  internally (`overflow-y:auto`), so navigation items below the window
  height are reachable at short window heights and larger font sizes
  instead of being clipped with no scroller.
- Assets: `FirewallForge-1.0.2-linux-x86_64.AppImage`, `FirewallForge-1.0.2-linux-amd64.deb`, and `SHA256SUMS`.
- Existing settings and user data are preserved.


---

# FirewallForge 1.0.1

Back-law release by A.R.J. Native Linux desktop application: AppImage and
.deb (x64), unsigned; verify downloads against SHA256SUMS.

- Closing the window now asks Stay / Exit first, with stronger wording when
  unsaved changes or a running operation would be lost.
- Internal Back/navigation is immediate unless unsaved data or a running
  operation is at stake, then it asks with clear Keep/Discard options.
- A confirmed exit runs cleanup and waits for helper processes to end, so
  no zombie or orphaned processes remain. Saved data and settings are
  preserved.
- Similar-bugs audit fixes: helper commands run in their own process
  group and are group-killed on timeout/quit; inline styles blocked by
  the strict CSP moved to stylesheet classes; symlinked UFW profile files
  are skipped instead of followed.

- Permanent-test audit: firewall plans take a main-process claim before token consumption, and the profile-file cap reports truncation.

---

# FirewallForge 1.0.0 - Release Notes

By A.R.J. Official GitHub: https://github.com/ARJ-CODEX
Repository: https://github.com/ARJ-CODEX/firewallforge

First release of FirewallForge, a friendly UFW firewall manager for
Ubuntu and similar Linux systems.

## Highlights

- Firewall status overview: active/inactive state, default incoming and
  outgoing policies, rule count, listening port count, and warnings.
- Rules list with search and action/direction filters; delete by exact
  rule with snapshot checking so a shifted list cannot delete the
  wrong rule.
- Add allow, deny, reject, or limit rules for ports, port ranges, and
  installed application profiles, optionally restricted to one IP
  address or network, with an optional comment.
- Presets: SSH, SSH with rate limiting, web server (HTTP/HTTPS), file
  sharing (Samba/SMB), printing, and custom port.
- Listening ports view with program names and exposure labels, with
  one-click allow/deny plan preparation.
- Enable/disable the firewall and change default policies.
- Export a plain-text rules report, generated and saved locally.

## Safety model

Every change is a plan first: exact command preview, plain-English
effect, and warnings, with a confirmation checkbox and a second
lockout confirmation for high-risk changes (enabling/disabling,
denying SSH, deleting the SSH rule, dangerous default policies).
Plans expire after two minutes and are single-use. Cancelling leaves
the system unchanged. Privileged actions run only through the system
administrator prompt (pkexec) with argument arrays and no shell;
FirewallForge never asks for or stores a password and never runs
privileged commands silently. If UFW or pkexec is missing, it fails
closed and changes nothing. All inputs are strictly validated in the
main process; injection-style input is rejected before a plan exists.

## Downloads (Linux x86_64, unsigned)

- `FirewallForge-1.0.0-linux-x86_64.AppImage` - make executable and run.
- `FirewallForge-1.0.0-linux-amd64.deb` - install with
  `sudo apt install ./FirewallForge-1.0.0-linux-amd64.deb`.

This build is **unsigned**: there is no code-signing certificate.
Verify downloads against the published `SHA256SUMS` file
(`sha256sum -c SHA256SUMS`).

## Requirements

- Ubuntu or a similar Linux system (x86_64)
- UFW (package name: `ufw`) for viewing and changing rules
- pkexec (package name: `policykit-1`) for administrator approval

Without UFW or pkexec, FirewallForge still opens, explains what is
missing, and can list listening ports, but it will not change anything.

## License and support

Proprietary A.R.J license (see LICENSE). The free version is complete
for everyday firewall management. A Pro and sponsor path is prepared
in the app; no checkout, wallet address, or price is active until
A.R.J publishes official details.
