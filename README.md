# FirewallForge

A friendly firewall manager for Ubuntu and similar Linux systems.

Owner: A.R.J.

FirewallForge shows whether the UFW firewall is on, the current rules,
default incoming and outgoing policies, installed application profiles, and
the ports your computer is listening on. It can add and delete rules, apply
presets (SSH, SSH with rate limiting, web server, file sharing, printing,
custom port), change default policies, turn the firewall on or off, search
and filter rules, edit, duplicate, and reorder rules, back up and restore
rules to a JSON file, search the blocked-attempts firewall log with an
allow-plan shortcut, create temporary rules with an expiry marker, save
network profiles (such as Home and Public) and switch between them, and
export a plain-text rules report. Every change is read back and verified
against the reviewed plan where the status can be read.

- Owner: A.R.J
- GitHub: https://github.com/ARJ-CODEX
- Repository: https://github.com/ARJ-CODEX/firewallforge
- License: proprietary A.R.J license (see LICENSE)
- Version: 1.0.12, unsigned Linux build (AppImage and .deb, x86_64)

## Safety model

Every change is a plan first. Before anything runs, FirewallForge shows the
exact command, a plain-English explanation of the effect, and any warnings.
You must tick a confirmation box; high-risk changes (turning the firewall
on or off, denying SSH, deleting the SSH rule, dangerous default policies)
require a second confirmation about lockout and protection risks. Plans
expire after two minutes and can be used only once. Cancelling leaves the
system unchanged.

Privileged actions run only through the system administrator prompt
(pkexec), with argument arrays and no shell. FirewallForge never asks for
or stores your password and never runs privileged commands silently. If
UFW or pkexec is missing, it fails closed with a clear message and changes
nothing. All ports, protocols, IP addresses, networks, profile names, and
comments are strictly validated in the main process; injection-style input
is rejected before a plan exists.

The renderer is sandboxed with context isolation and no Node integration,
the interface works fully offline, and child processes are tracked, timed
out, and killed on quit.

## Requirements

- Ubuntu or a similar Linux system (x86_64)
- UFW installed (package name: `ufw`) for viewing and changing rules
- pkexec (package name: `policykit-1`) for administrator approval

Without UFW or pkexec, FirewallForge still opens, explains what is missing,
and can list listening ports, but it will not change anything.

## Install

AppImage: make the file executable and run it.

```sh
chmod +x FirewallForge-1.0.12-linux-x86_64.AppImage
./FirewallForge-1.0.12-linux-x86_64.AppImage
```

Debian package:

```sh
sudo apt install ./FirewallForge-1.0.12-linux-amd64.deb
```

The build is unsigned; verify downloads with the published SHA256SUMS.

## Development

```sh
npm install
npm test
npm start
npm run dist:linux
```

For interface testing without touching a real firewall, simulation mode
uses sample data and dry-run plans only:

```sh
FF_MOCK=active npm start        # also: inactive, many, missing
FF_DRY_RUN=1 npm start          # review real status, never execute
```

## Documentation

- GUIDE.md: complete user guide (also available inside the app)
- CONTRIBUTING.md: contribution and contributor-credit policy
- docs/RUST_ASSESSMENT.md: measured Rust assessment
- docs/LESSONS.md: mistakes, risks, and solutions recorded during the build
- release/RELEASE_NOTES.md: release notes and checksums

## Support and Pro

FirewallForge is free to use and the free version is complete for everyday
firewall management. A Pro path is prepared in the architecture; no Pro
checkout, price, or license activation is active in this release. You can
support A.R.J voluntarily through the coffee icon in the app, which opens
the official donate page: https://arj-donate.pages.dev. No feature is
locked behind a donation.

## Version 1.0.1 — closing and unsaved changes

Closing the FirewallForge window always asks **Stay** or **Exit** first, so the
app never closes by accident from its main screen. The question is
stronger when there are unsaved changes or work is running, and choosing
Stay leaves everything untouched. Internal Back/navigation is immediate
unless unsaved data or a running operation would be lost. Leaving the Add Rule form with unsaved changes asks whether to discard them or keep editing.
After you confirm Exit, FirewallForge stops its own helper processes and waits
for cleanup, so no zombie or orphaned processes are left behind. Saved
data and settings are preserved.

Download FirewallForge 1.0.12 (AppImage or .deb, Linux x86_64, unsigned) from
the official releases page:
https://github.com/ARJ-CODEX/firewallforge/releases — verify your download
against the published `SHA256SUMS` before installing.
