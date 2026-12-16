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
