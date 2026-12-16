# Changelog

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
