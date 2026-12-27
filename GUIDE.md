# FirewallForge User Guide

Version 1.0.12. Download: https://github.com/ARJ-CODEX/firewallforge/releases

Owner: A.R.J. Official GitHub: https://github.com/ARJ-CODEX
Repository: https://github.com/ARJ-CODEX/firewallforge

This guide is also available inside the app (Guide view).

## What FirewallForge does

FirewallForge is a friendly manager for the UFW firewall on Ubuntu and similar Linux systems. It shows whether the firewall is on, the current rules, default policies, application profiles, and the ports your computer is listening on. It can add, edit, duplicate, reorder, and delete rules, apply presets, change default policies, turn the firewall on or off, back up and restore rules, show blocked attempts from the firewall log, create temporary rules, save network profiles such as Home and Public, and export a rules report. Viewing information never changes anything.

## Every change is a plan first

No change runs immediately. FirewallForge first builds a plan that shows the exact command that will run, a plain-English explanation of the effect, and any warnings. You must tick the confirmation box before the execute button becomes available. Plans expire after two minutes and each plan can be used only once, so an old or replayed confirmation cannot change your firewall. Before a plan is applied, the current status is re-read and compared with the reviewed plan; if the firewall changed in the meantime, the plan is refused and must be reviewed again. Cancelling a plan (Cancel button, Escape key, or clicking outside the plan) leaves the system completely unchanged.

## Administrator approval (pkexec)

Changing firewall rules needs administrator rights. FirewallForge asks through the system administrator prompt (pkexec) for each approved plan. It never asks for your password itself, never stores it, and never runs privileged commands silently. If pkexec or UFW is missing, FirewallForge fails closed: it explains the problem and changes nothing. A multi-step plan runs its reviewed steps in order under one approval through a fixed batch runner (pkexec python3 -c with the exact reviewed steps as data; no shell), and this is disclosed in the plan window. On systems where reading the status needs approval, applying a plan may also ask approval for the read-only commands pkexec ufw status verbose and pkexec ufw status numbered before and after the change, to re-check and read back the result. Saving a backup or a network profile needs a current rule list, so on such systems it may ask approval for the same two read-only status commands first; this is shown in the Rules and Network Profiles views, and cancelling saves nothing. Nothing else ever runs with administrator rights.

## Lockout safety

Turning the firewall on, denying SSH (port 22), deleting the rule that allows SSH, or setting a blocking default policy can lock you out of a computer you manage remotely. FirewallForge warns strongly in these cases and requires a second confirmation. Before such a change, allow SSH first, keep your current session open, test a new connection before disconnecting, or make sure you have physical access to the computer.

## Overview

The Overview shows the firewall state, default incoming and outgoing policies, rule count, listening port count, and warnings that need attention. If reading the status needs administrator approval on your system, use the button provided; the exact read-only commands (status verbose, then status numbered) are shown first, and the system may ask approval for each. If UFW is not installed, the Overview explains how to install it and no change is possible until then.

## Rules

The Rules view lists every rule with its number, target, action, direction, and source. Use search and the action and direction filters to find rules quickly, even with hundreds of rules. Deleting a rule always goes through a plan that names the exact rule; if the list changed since you selected it, the plan is refused and you must review again. After a deletion, later rules move up one number.

## Add Rule

Choose allow, deny, reject, or limit; incoming or outgoing; then either a port (or range such as 8000:8010) with TCP, UDP, or both, or an installed application profile. You can restrict a port rule to one IP address or network such as 192.168.1.0/24 (the source for incoming rules, the destination for outgoing rules), which is safer than opening a port to everyone. An optional short comment helps you remember why the rule exists. Invalid ports, addresses, or profile names are rejected before any plan is created.

## Backup and restore

In the Rules view, "Back up rules" saves your current rules and default policies to a JSON backup file you choose. Rules that cannot be recreated safely (for example forwarded rules) are listed inside the file with the reason; IPv6 companion entries are recreated by UFW with their main rule. "Restore backup" lets you choose a backup file, validates it strictly, and shows a plan that adds only the rules that are missing and applies the saved default policies. Existing rules are kept, nothing runs until you confirm the exact commands, and the result is read back and checked against the plan. A restore or profile switch that needs more than 64 steps is applied as reviewed batches of at most 64 steps: after each batch, restore the same backup file (or switch/apply the profile) again to review and apply the next batch, until FirewallForge reports that the current rules already match.

## Blocked attempts log

The Blocked Attempts view reads the recent firewall log (/var/log/ufw.log), newest first, with search and a blocked/allowed filter. If reading the log needs administrator approval, the exact read-only command is shown first. On a blocked entry, "Allow plan" prepares a reviewed rule allowing that source address to that port; it never applies anything by itself.

## Edit, duplicate, and reorder rules

Each rule row has Edit, Duplicate, Move up, Move down, and Delete. Edit opens the rule in the form and submitting builds a replacement plan: for a real change the new rule is added or inserted before the old one is deleted; a comment-only edit and a move delete first and re-insert at the same or new position, so the rule is briefly absent between the two reviewed steps (UFW would skip inserting a rule that already exists). Duplicate opens a copy in the form for you to adjust, then review as a plan. Move up/down swaps a rule with its neighbour through a plan, because rules are evaluated in number order. Where IPv6 companion entries would make numbered reordering unsafe, FirewallForge refuses and explains why instead of guessing.

## Temporary rules

In Add Rule you can mark a rule temporary for 15 minutes, 1 hour, 4 hours, 24 hours, or 7 days. The expiry time is stored in the rule comment, so it survives closing the app. When a temporary rule expires, FirewallForge shows it on the Overview and asks you to review a deletion plan. Deletion still needs your confirmation and administrator approval; a temporary rule never deletes itself silently, and if the app is closed it stays until you next open FirewallForge and approve its removal.

## Network profiles

The Network Profiles view saves the current rules and default policies under a name such as Home or Public, stored locally on this computer. "Switch to this profile" shows a plan that adds the profile rules, deletes current rules that are not in the profile, and applies its default policies. "Add missing rules" only adds what is missing and keeps everything else. Both are reviewed plans with exact commands, extra confirmation for a full switch, lockout warnings, and read-back verification.

## Presets

Presets prepare reviewed plans for common needs: SSH, SSH with rate limiting, a web server (HTTP and HTTPS), file sharing (Samba/SMB ports), and printing. A preset never runs by itself; it opens the same plan review as any other change. File sharing should only be allowed on networks you trust.

## Listening Ports

This view lists ports where programs on this computer accept connections, the program when known, and whether the port is reachable only from this computer or from the network. A listening port is not automatically reachable from outside: the firewall rules decide that. Use the buttons on a row to prepare an allow or deny plan for that port.

## Default policies

The default policy decides what happens to traffic that matches no rule. A typical safe setup denies incoming and allows outgoing. Changing a default is a plan like any other change, with extra warnings for choices that remove protection or break applications.

## Exporting a report

Export saves a plain-text report with the firewall status, defaults, every rule, listening ports, and application profiles. The report is generated and saved locally; nothing is sent anywhere. FirewallForge works fully offline.

## Simulation and dry run

For testing, FirewallForge can be started in a simulation mode with sample data. A banner is shown, and executing a plan only simulates it: the real firewall is never touched. Normal use does not enable simulation.

## Troubleshooting

If the status cannot be read, check that UFW is installed and use the administrator-approval read button. If a plan expired, review the change again; this is intentional. If administrator approval was cancelled, nothing was changed. If a service stops working after a rule change, check the Rules view and the default policies, and remember that rules are evaluated in order.

## Support and Pro

FirewallForge is free to use and the free version is complete for everyday firewall management. A Pro path is prepared in the architecture, but no Pro checkout, price, or license activation is active in this release. You can support A.R.J voluntarily through the coffee icon in the app, which opens the official donate page: https://arj-donate.pages.dev. No feature is locked behind a donation.

## Contributor credit

A verified bug reporter may opt in to be credited by chosen display name and GitHub profile as a development contributor. A.R.J remains the owner. Official GitHub: https://github.com/ARJ-CODEX and this project: https://github.com/ARJ-CODEX/firewallforge

## Closing the app and unsaved changes

Closing the FirewallForge window always asks Stay or Exit first, so the app never closes by accident from its main screen. The question is stronger when there are unsaved changes or work is running, and choosing Stay leaves everything untouched. Leaving the Add Rule form with unsaved changes asks whether to discard them or keep editing. Refreshing preserves the form values. If a firewall plan is being applied, the exit question warns before the command is stopped. After you confirm Exit, FirewallForge stops its own helper processes and waits for cleanup, so no zombie or orphaned processes are left behind. Your saved data and settings are preserved.
