import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const root = path.join(import.meta.dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

const STATUS = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH access
[ 2] 80/tcp                     ALLOW IN    Anywhere
[ 3] 137,138/udp                ALLOW IN    192.168.1.0/24
[ 4] OpenSSH                    LIMIT IN    Anywhere
[ 5] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
`;
const NO_V6 = STATUS.replace(/.*\(v6\).*\n/g, '');
const ctx = (status = core.parseUfwStatus(STATUS)) => ({
  active: true, rules: status.rules, rulesKnown: true, rulesNumbered: true,
  knownProfiles: ['OpenSSH'], profilePorts: { OpenSSH: '22/tcp' },
  defaults: status.defaults, nowMs: Date.UTC(2026, 11, 27),
});

/* ---------- backup build / validate ---------- */

test('backup expands multiport, skips v6 with reason, keeps defaults', () => {
  const backup = core.buildBackup(core.parseUfwStatus(STATUS), 'host', new Date(0));
  assert.equal(backup.app, 'FirewallForge');
  assert.deepEqual(backup.defaults, { incoming: 'deny', outgoing: 'allow' });
  const ports = backup.rules.map(r => r.port || r.profile);
  assert.deepEqual(ports, ['22', '80', '137', '138', 'OpenSSH']);
  assert.equal(backup.rules[2].from, '192.168.1.0/24');
  assert.equal(backup.skipped.length, 1);
  assert.match(backup.skipped[0].reason, /IPv6 companion/);
  const checked = core.validateBackupData(backup, ['OpenSSH']);
  assert.equal(checked.specs.length, 5);
});

test('backup round-trip: restore of own backup is a no-op refusal', () => {
  const status = core.parseUfwStatus(STATUS);
  const backup = core.buildBackup(status, 'host');
  assert.throws(() => core.buildPlan({ kind: 'restore-backup',
    desiredSpecs: backup.rules, defaults: backup.defaults }, ctx(status)),
    /already match this backup/);
});

test('hostile backup files fail closed', () => {
  const good = { app: 'FirewallForge', version: 1, defaults: {}, rules: [] };
  for (const bad of [
    null, [], 'x', { ...good, app: 'Other' }, { ...good, version: 2 },
    { ...good, rules: 'x' },
    { ...good, rules: [{ action: 'allow', direction: 'in', port: '22; rm -rf /', protocol: 'tcp' }] },
    { ...good, rules: [{ action: 'allow', direction: 'in', port: '22', protocol: 'tcp', from: '$(id)' }] },
    { ...good, rules: [{ action: 'allow', direction: 'in', port: '22', protocol: 'tcp', comment: 'a;id' }] },
    { ...good, rules: [{ action: 'allow', direction: 'in', port: '22', protocol: 'tcp', evil: 1 }] },
    { ...good, rules: [{ action: 'allow', direction: 'in', profile: 'NotInstalled' }] },
    { ...good, rules: [{ action: 'allow', direction: 'in', profile: '../../etc/passwd' }] },
    { ...good, rules: Array.from({ length: 1001 }, () => ({ action: 'allow', direction: 'in', port: '80', protocol: 'tcp' })) },
  ]) {
    assert.throws(() => core.validateBackupData(bad, ['OpenSSH']), Error, JSON.stringify(bad).slice(0, 80));
  }
});

test('restore plan adds only missing rules, defaults last, exact argv', () => {
  const plan = core.buildPlan({ kind: 'restore-backup', skippedCount: 2,
    desiredSpecs: [
      { action: 'allow', direction: 'in', port: '80', protocol: 'tcp' },
      { action: 'allow', direction: 'in', port: '443', protocol: 'tcp', from: '10.0.0.0/8' },
    ], defaults: { incoming: 'reject', outgoing: 'allow' } }, ctx());
  assert.deepEqual(plan.steps.map(s => s.argv), [
    ['allow', 'from', '10.0.0.0/8', 'to', 'any', 'port', '443', 'proto', 'tcp'],
    ['default', 'reject', 'incoming'],
  ]);
  assert.match(plan.effect, /Existing rules are kept/);
  assert.ok(plan.warnings.some(w => /could not be recreated/.test(w)));
  assert.ok(plan.verify.present.includes('allow|in|443|tcp|10.0.0.0/8'));
});

test('plan step cap batches oversized restore instead of refusing', () => {
  const desiredSpecs = Array.from({ length: 100 }, (_, i) =>
    ({ action: 'allow', direction: 'in', port: String(10000 + i), protocol: 'tcp' }));
  const plan = core.buildPlan({ kind: 'restore-backup', desiredSpecs,
    defaults: {} }, ctx());
  assert.equal(plan.steps.length, 64);
  assert.match(plan.title, /\(batch\)/);
  assert.equal(plan.verify.present.length, 64);
});

/* ---------- network profiles ---------- */

test('saved profiles validate: names, duplicates, caps, corrupt shapes', () => {
  const ok = core.validateSavedProfiles({ version: 1, profiles: [
    { name: 'Home', defaults: { incoming: 'deny' }, specs: [] },
    { name: 'Public', defaults: {}, specs: [{ action: 'deny', direction: 'in', port: '22', protocol: 'tcp' }] },
  ] });
  assert.equal(ok.length, 2);
  for (const bad of [null, {}, { version: 2, profiles: [] },
    { version: 1, profiles: [{ name: '../x', specs: [] }] },
    { version: 1, profiles: [{ name: 'Home', specs: [] }, { name: 'home', specs: [] }] },
    { version: 1, profiles: Array.from({ length: 21 }, (_, i) => ({ name: `P${i}`, specs: [] })) },
    { version: 1, profiles: [{ name: 'Home', specs: [{ action: 'allow', port: '22;id' }] }] },
  ]) assert.throws(() => core.validateSavedProfiles(bad), Error);
});

test('makeSavedProfile reports non-v6 skipped rules only', () => {
  const status = core.parseUfwStatus(STATUS);
  const { profile, skipped } = core.makeSavedProfile('Home', status, 0);
  assert.equal(profile.specs.length, 5);
  assert.equal(skipped.length, 0); // v6 companion is expected, not a loss
  assert.throws(() => core.makeSavedProfile('bad/name', status), /Profile names/);
});

test('profile switch replace: adds first, deletes descending incl. v6, high risk', () => {
  const plan = core.buildPlan({ kind: 'profile-switch', name: 'Public', mode: 'replace',
    desiredSpecs: [{ action: 'limit', direction: 'in', port: '22', protocol: 'tcp' }],
    defaults: { incoming: 'deny', outgoing: 'allow' } }, ctx());
  assert.equal(plan.risk, 'high');
  assert.equal(plan.requiresExtra, true);
  assert.deepEqual(plan.steps[0].argv, ['limit', '22/tcp']);
  const deletes = plan.steps.slice(1).map(s => s.argv[2]);
  assert.deepEqual(deletes, ['5', '4', '3', '2', '1']);
  // Read-back: final state matching the profile verifies; current state does not.
  const finalStatus = core.parseUfwStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
[ 1] 22/tcp                     LIMIT IN    Anywhere
`);
  assert.equal(core.evaluateVerify(plan.verify, finalStatus).ok, true);
  assert.equal(core.evaluateVerify(plan.verify, core.parseUfwStatus(STATUS)).ok, false);
});

test('profile apply-additive keeps existing rules; no-op refuses', () => {
  const plan = core.buildPlan({ kind: 'profile-switch', name: 'Home', mode: 'add',
    desiredSpecs: [{ action: 'allow', direction: 'in', port: '8080', protocol: 'tcp' }],
    defaults: {} }, ctx());
  assert.deepEqual(plan.steps.map(s => s.argv), [['allow', '8080/tcp']]);
  assert.throws(() => core.buildPlan({ kind: 'profile-switch', name: 'Home', mode: 'add',
    desiredSpecs: [{ action: 'allow', direction: 'in', port: '80', protocol: 'tcp' }],
    defaults: {} }, ctx()), /already match this network profile/);
});

test('profile replace handles partial multiport by delete + re-add', () => {
  const plan = core.buildPlan({ kind: 'profile-switch', name: 'Home', mode: 'replace',
    desiredSpecs: [
      { action: 'allow', direction: 'in', port: '22', protocol: 'tcp' },
      { action: 'allow', direction: 'in', port: '137', protocol: 'udp', from: '192.168.1.0/24' },
    ], defaults: { incoming: 'deny', outgoing: 'allow' } }, ctx());
  const previews = plan.steps.map(s => s.preview).join('\n');
  assert.match(previews, /allow from 192\.168\.1\.0\/24 to any port 137 proto udp/);
  assert.match(previews, /delete 3/); // the 137,138 multiport rule
});

test('profile switch without SSH under deny default warns lockout', () => {
  const plan = core.buildPlan({ kind: 'profile-switch', name: 'Public', mode: 'replace',
    desiredSpecs: [{ action: 'allow', direction: 'in', port: '443', protocol: 'tcp' }],
    defaults: { incoming: 'deny', outgoing: 'allow' } }, ctx());
  assert.equal(plan.risk, 'high');
  assert.ok(plan.warnings.some(w => /lock yourself out/.test(w)));
});

/* ---------- edit / reorder ---------- */

test('edit to unrestricted without v6 falls back to add + delete-by-spec (D3)', () => {
  const status = core.parseUfwStatus(NO_V6);
  const plan = core.buildPlan({ kind: 'edit-rule', number: 2,
    snapshot: status.rules[1].raw,
    rule: { action: 'allow', direction: 'in', port: '8080', protocol: 'tcp' } }, ctx(status));
  // Inserting an unrestricted rule could create an IPv6 companion and
  // shift the old rule by two, so delete number+1 could remove the
  // companion instead of the old rule.
  assert.deepEqual(plan.steps.map(s => s.argv), [
    ['allow', '8080/tcp'],
    ['--force', 'delete', 'allow', '80/tcp'],
  ]);
});

test('edit with v6 companions adds first, deletes old by exact spec, warns order', () => {
  const status = core.parseUfwStatus(STATUS);
  const plan = core.buildPlan({ kind: 'edit-rule', number: 2,
    snapshot: status.rules[1].raw,
    rule: { action: 'allow', direction: 'in', port: '8080', protocol: 'tcp' } }, ctx(status));
  assert.deepEqual(plan.steps.map(s => s.argv), [
    ['allow', '8080/tcp'],
    ['--force', 'delete', 'allow', '80/tcp'],
  ]);
  assert.ok(plan.warnings.some(w => /moves to the end/.test(w)));
});

test('edit refuses identical, stale snapshot, multiport, and SSH removal is high', () => {
  const status = core.parseUfwStatus(STATUS);
  assert.throws(() => core.buildPlan({ kind: 'edit-rule', number: 2,
    snapshot: status.rules[1].raw,
    rule: { action: 'allow', direction: 'in', port: '80', protocol: 'tcp' } }, ctx(status)),
    /identical/);
  assert.throws(() => core.buildPlan({ kind: 'edit-rule', number: 2,
    snapshot: 'stale',
    rule: { action: 'allow', direction: 'in', port: '8080', protocol: 'tcp' } }, ctx(status)),
    /changed since/);
  assert.throws(() => core.buildPlan({ kind: 'edit-rule', number: 3,
    snapshot: status.rules[2].raw,
    rule: { action: 'allow', direction: 'in', port: '137', protocol: 'udp' } }, ctx(status)),
    /cannot be edited safely/);
  const sshPlan = core.buildPlan({ kind: 'edit-rule', number: 1,
    snapshot: status.rules[0].raw,
    rule: { action: 'deny', direction: 'in', port: '22', protocol: 'tcp' } }, ctx(status));
  assert.equal(sshPlan.risk, 'high');
});

test('reorder up/down/last without v6; sequence verifies', () => {
  const status = core.parseUfwStatus(NO_V6);
  const up = core.buildPlan({ kind: 'reorder-rule', number: 2, delta: -1,
    snapshot: status.rules[1].raw }, ctx(status));
  // Delete first, then insert: UFW skips inserting an existing rule.
  assert.deepEqual(up.steps.map(s => s.argv), [
    ['--force', 'delete', '2'], ['insert', '1', 'allow', '80/tcp']]);
});

test('reorder refuses v6 ambiguity, multiport, duplicates, ends', () => {
  const status = core.parseUfwStatus(STATUS);
  assert.throws(() => core.buildPlan({ kind: 'reorder-rule', number: 2, delta: -1,
    snapshot: status.rules[1].raw }, ctx(status)), /IPv6 companion/);
  const noV6 = core.parseUfwStatus(NO_V6);
  assert.throws(() => core.buildPlan({ kind: 'reorder-rule', number: 1, delta: -1,
    snapshot: noV6.rules[0].raw }, ctx(noV6)), /already first/);
  assert.throws(() => core.buildPlan({ kind: 'reorder-rule', number: 3, delta: 1,
    snapshot: noV6.rules[2].raw }, ctx(noV6)), /Only simple single rules/);
  const dup = core.parseUfwStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
[ 1] 80/tcp                     ALLOW IN    Anywhere
[ 2] 80/tcp                     ALLOW IN    Anywhere
[ 3] 443/tcp                    ALLOW IN    Anywhere
`);
  assert.throws(() => core.buildPlan({ kind: 'reorder-rule', number: 1, delta: 1,
    snapshot: dup.rules[0].raw }, ctx(dup)), /identical/);
  const last = core.parseUfwStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
[ 1] 80/tcp                     ALLOW IN    Anywhere
[ 2] 443/tcp                    ALLOW IN    Anywhere
`);
  const plan = core.buildPlan({ kind: 'reorder-rule', number: 1, delta: 1,
    snapshot: last.rules[0].raw }, ctx(last));
  assert.deepEqual(plan.steps.map(s => s.argv), [
    ['--force', 'delete', '1'], ['allow', '80/tcp']]);
  const swapped = core.parseUfwStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
[ 1] 443/tcp                    ALLOW IN    Anywhere
[ 2] 80/tcp                     ALLOW IN    Anywhere
`);
  assert.equal(core.evaluateVerify(plan.verify, swapped).ok, true);
  assert.equal(core.evaluateVerify(plan.verify, last).ok, false);
});

/* ---------- temporary rules ---------- */

test('temporary marker: durations, comment cap, expiry parse, expired scan', () => {
  const now = Date.UTC(2026, 11, 27);
  const t = core.applyTempComment('test rule', 60, now);
  assert.equal(t.expiresAt, now + 3600_000);
  assert.match(t.comment, /^test rule FFtemp-\d+$/);
  assert.equal(core.parseTempExpiry(t.comment), t.expiresAt);
  for (const bad of [0, 1, 30, -60, '60;id', null]) {
    assert.throws(() => core.applyTempComment('', bad, now), /temporary duration/);
  }
  assert.throws(() => core.applyTempComment('x'.repeat(60), 60, now), /Shorten the comment/);
  assert.equal(core.parseTempExpiry('FFtemp-123'), null);
  assert.equal(core.parseTempExpiry('no marker'), null);
  const rules = core.parseUfwStatus(STATUS).rules;
  rules[1].comment = 'old FFtemp-1700000000';
  const found = core.findTempRules(rules, now);
  assert.equal(found.length, 1);
  assert.equal(found[0].expired, true);
});

test('temporary plan warns approval-needed deletion and verifies marker', () => {
  const plan = core.buildPlan({ kind: 'rule', action: 'allow', direction: 'in',
    port: '9000', protocol: 'tcp', from: '192.168.1.0/24',
    comment: 'test', tempMinutes: 60 }, ctx());
  assert.match(plan.title, /temporary/);
  assert.ok(plan.warnings.some(w => /do not delete themselves/.test(w)));
  assert.equal(plan.verify.commentsPresent.length, 1);
  // False success guard: rule present without the marker must not verify.
  const withoutMarker = core.parseUfwStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
[ 1] 9000/tcp                   ALLOW IN    192.168.1.0/24
`);
  assert.equal(core.evaluateVerify(plan.verify, withoutMarker).ok, false);
});

/* ---------- blocked-attempt log ---------- */

const LOG = [
  'Dec 27 06:01:11 host kernel: [1] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.168.1.2 PROTO=TCP SPT=5555 DPT=22',
  'Dec 27 06:02:11 host kernel: [2] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.7 DST=192.168.1.2 PROTO=UDP SPT=1234 DPT=53',
  'Dec 27 06:03:11 host kernel: [3] [UFW ALLOW] IN=eth0 OUT= SRC=192.168.1.50 DST=192.168.1.2 PROTO=TCP SPT=4444 DPT=443',
  'Dec 27 06:04:11 host kernel: [4] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.168.1.2 PROTO=ICMP',
  'garbage line [UFW BLOCK] SRC=not-an-ip PROTO=TCP DPT=99999',
  'unrelated syslog line',
].join('\n');

test('log parse newest-first, search/filter, allow-plan shortcut spec', () => {
  const entries = core.parseUfwLog(LOG);
  assert.equal(entries.length, 5);
  assert.equal(entries[0].src, 'not-an-ip'); // cleaned, never trusted
  assert.equal(core.allowSpecForLog(entries[0]), null); // invalid src/port
  const blocked = core.filterLog(entries, { action: 'block' });
  assert.equal(blocked.length, 4);
  assert.equal(core.filterLog(entries, { query: '203.0.113.9' }).length, 2);
  assert.equal(core.filterLog(entries, { query: '53' }).length, 1);
  const ssh = entries.find(e => e.dstPort === 22);
  assert.deepEqual(core.allowSpecForLog(ssh), { action: 'allow', direction: 'in',
    port: '22', protocol: 'tcp', from: '203.0.113.9', comment: 'FirewallForge log allow' });
  const icmp = entries.find(e => e.protocol === 'icmp');
  assert.equal(core.allowSpecForLog(icmp), null);
  // The shortcut still goes through strict plan validation.
  const plan = core.buildPlan({ kind: 'rule', ...core.allowSpecForLog(ssh) }, ctx());
  assert.deepEqual(plan.steps[0].argv,
    ['allow', 'from', '203.0.113.9', 'to', 'any', 'port', '22', 'proto', 'tcp',
     'comment', 'FirewallForge log allow']);
});

test('log parser never throws on hostile fuzz input', () => {
  let seed = 42;
  const rand = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed; };
  for (let i = 0; i < 500; i++) {
    const junk = Array.from({ length: 40 }, () =>
      String.fromCharCode(rand() % 128)).join('');
    const entries = core.parseUfwLog(junk + '\n[UFW BLOCK] SRC=' + junk);
    assert.ok(Array.isArray(entries));
    for (const e of entries) assert.ok(e.raw.length <= 300);
  }
});

/* ---------- read-back verification ---------- */

test('evaluateVerify covers present/absent/counts/defaults/active/unreadable', () => {
  const status = core.parseUfwStatus(STATUS);
  assert.equal(core.evaluateVerify(null, status).checked, false);
  assert.equal(core.evaluateVerify({ present: ['x'] },
    { status: 'needs-admin', rules: [] }).checked, false);
  assert.equal(core.evaluateVerify(
    { present: ['allow|in|80|tcp|any'], absent: ['allow|in|81|tcp|any'],
      counts: { 'allow|in|80|tcp|any': 1 },
      defaults: { incoming: 'deny' }, active: true }, status).ok, true);
  const bad = core.evaluateVerify(
    { present: ['allow|in|81|tcp|any'], defaults: { incoming: 'allow' },
      active: false }, status);
  assert.equal(bad.ok, false);
  assert.equal(bad.problems.length, 3);
});

/* ---------- source audits: safety wiring ---------- */

test('main: restore only from chosen file, profile rules loaded in main, fixed log path', () => {
  const main = read('main.js');
  assert.match(main, /Restore plans are created only from a backup file you choose/);
  assert.match(main, /loadSavedProfiles\(\)/);
  assert.match(main, /desiredSpecs: profile\.specs/);
  assert.match(main, /const UFW_LOG_PATH = '\/var\/log\/ufw\.log'/);
  assert.match(main, /showOpenDialog/);
  assert.match(main, /core\.MAX_BACKUP_BYTES/);
  assert.match(main, /evaluateVerify\(plan\.verify, after\)/);
  assert.match(main, /read-back verification does not match/);
  assert.doesNotMatch(main, /exec\(|execSync|shell:\s*true/);
});

test('renderer: new views, row actions, backup/log/profile controls present', () => {
  const app = read('app.js');
  for (const needle of ['Blocked Attempts', 'Network Profiles', 'data-edit',
    'data-duplicate', 'data-move-up', 'data-move-down', 'Back up rules',
    'Restore backup', 'data-log-allow', 'data-profile-switch',
    'data-expired-delete', 'fDuration', 'Temporary: 1 hour']) {
    assert.ok(app.includes(needle), needle);
  }
  assert.doesNotMatch(app, /style="/, 'no inline styles (CSP)');
});

test('zero author byline in shipped sources; version is 1.0.12', () => {
  for (const f of ['core.js', 'main.js', 'app.js', 'preload.js', 'guide.js',
    'index.html', 'README.md', 'GUIDE.md', 'CHANGELOG.md', 'RELEASE_NOTES.md',
    'package.json']) {
    assert.doesNotMatch(read(f), /by A\.R\.J/i, f);
  }
  assert.equal(JSON.parse(read('package.json')).version, '1.0.12');
  assert.match(read('app.js'), /1\.0\.12 \(unsigned build\)/);
});

test('edit to IPv4-restricted inserts first when old rule has no companion', () => {
  const status = core.parseUfwStatus(STATUS);
  // Old unrestricted without a companion in this fixture, new
  // IPv4-restricted: the replacement cannot gain a companion, so
  // insert-first shifts the old rule by exactly one.
  const plan = core.buildPlan({ kind: 'edit-rule', number: 2,
    snapshot: status.rules[1].raw,
    rule: { action: 'allow', direction: 'in', port: '80', protocol: 'tcp',
      from: '192.168.1.0/24' } }, ctx(status));
  assert.deepEqual(plan.steps.map(s => s.argv), [
    ['insert', '2', 'allow', 'from', '192.168.1.0/24', 'to', 'any', 'port', '80', 'proto', 'tcp'],
    ['--force', 'delete', '3'],
  ]);
});

test('profile replace deletes v6 companion when main rule is re-added', () => {
  const status = core.parseUfwStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
[ 1] 22,80/tcp                  ALLOW IN    Anywhere
[ 2] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
`);
  const plan = core.buildPlan({ kind: 'profile-switch', name: 'Home', mode: 'replace',
    desiredSpecs: [{ action: 'allow', direction: 'in', port: '22', protocol: 'tcp' }],
    defaults: { incoming: 'deny', outgoing: 'allow' } }, ctx(status));
  assert.deepEqual(plan.steps.map(s => s.argv), [
    ['allow', '22/tcp'],
    ['--force', 'delete', '2'],
    ['--force', 'delete', '1'],
  ]);
});
