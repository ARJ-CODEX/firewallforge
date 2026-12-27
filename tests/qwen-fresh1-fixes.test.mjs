import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const root = path.join(import.meta.dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

const BASE = 'Status: active\nLogging: on (low)\n'
  + 'Default: deny (incoming), allow (outgoing), disabled (routed)\n';
const ctx = status => ({ active: true, rules: status.rules, rulesKnown: true,
  rulesNumbered: true, knownProfiles: ['OpenSSH'],
  profilePorts: { OpenSSH: '22/tcp' }, defaults: status.defaults });

/* B1: unprivileged refresh must not wipe a recent good admin-read cache */
test('B1 mergeStatusCache keeps recent good status, marked stale', () => {
  const good = core.parseUfwStatus(BASE
    + '[ 1] 22/tcp                     ALLOW IN    Anywhere\n');
  const needsAdmin = { status: 'needs-admin', rules: [], error: 'needs approval' };
  const merged = core.mergeStatusCache(good, 1000, needsAdmin, 2000, 5 * 60 * 1000);
  assert.equal(merged.cache, false);
  assert.equal(merged.status.stale, true);
  assert.equal(merged.status.rules.length, 1);
  assert.match(merged.status.staleReason, /needs approval/);
  // Aged-out good status is replaced, so approval is asked again.
  const aged = core.mergeStatusCache(good, 0, needsAdmin, 10 * 60 * 1000, 5 * 60 * 1000);
  assert.equal(aged.cache, true);
  assert.equal(aged.status.status, 'needs-admin');
  // A fresh good read always replaces and clears stale.
  const fresh = core.mergeStatusCache(good, 0, { ...good, stale: true }, 1000, 5000);
  assert.equal(fresh.cache, true);
  assert.equal(fresh.status.stale, false);
  // No previous good status: unreadable result is cached as before.
  assert.equal(core.mergeStatusCache(null, 0, needsAdmin, 0, 5000).cache, true);
  // Main wires the merge and falls back to an approved read-back.
  const main = read('main.js');
  assert.match(main, /mergeStatusCache\(lastStatus, lastStatusAt/);
  assert.match(main, /readStatusWithAdmin\(\)\.catch/);
  assert.match(read('app.js'), /Showing the last approved status/);
});

/* B2: deleting a main rule deletes its IPv6 companion in the same plan */
test('B2 delete includes IPv6 companion first and verifies it is gone', () => {
  const status = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere\n'
    + '[ 2] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n'
    + '[ 3] 443/tcp                    ALLOW IN    Anywhere\n');
  const plan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: status.rules[0].raw }, ctx(status));
  assert.deepEqual(plan.steps.map(s => s.argv),
    [['--force', 'delete', '2'], ['--force', 'delete', '1']]);
  assert.match(plan.effect, /IPv6 companion rule 2/);
  assert.ok(plan.warnings.some(w => /IPv6 companion/.test(w)));
  const gone = core.parseUfwStatus(BASE
    + '[ 1] 443/tcp                    ALLOW IN    Anywhere\n');
  assert.equal(core.evaluateVerify(plan.verify, gone).ok, true);
  // Companion left behind (the old fail-open) now fails verification.
  const left = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n');
  const check = core.evaluateVerify(plan.verify, left);
  assert.equal(check.ok, false);
  assert.match(check.problems.join(' '), /IPv6 companion/);
  // Profile rule companion works the same way.
  const prof = core.parseUfwStatus(BASE
    + '[ 1] OpenSSH                    LIMIT IN    Anywhere\n'
    + '[ 2] OpenSSH (v6)               LIMIT IN    Anywhere (v6)\n');
  const profPlan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: prof.rules[0].raw }, ctx(prof));
  assert.equal(profPlan.steps.length, 2);
  // Address-restricted rule has no companion: single step, unchanged.
  const restricted = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    192.168.1.0/24\n'
    + '[ 2] 443/tcp (v6)               ALLOW IN    Anywhere (v6)\n');
  const single = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: restricted.rules[0].raw }, ctx(restricted));
  assert.deepEqual(single.steps.map(s => s.argv), [['--force', 'delete', '1']]);
  // Deleting the v6 row itself warns the main rule remains.
  const v6Only = core.buildPlan({ kind: 'delete-rule', number: 2,
    snapshot: status.rules[1].raw }, ctx(status));
  assert.deepEqual(v6Only.steps.map(s => s.argv), [['--force', 'delete', '2']]);
  assert.ok(v6Only.warnings.some(w => /main rule in place/.test(w)));
  // Duplicate identical pairs: deleting one pair verifies against the other.
  const dup = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere\n'
    + '[ 2] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n'
    + '[ 3] 80/tcp                     ALLOW IN    Anywhere\n'
    + '[ 4] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n');
  const dupPlan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: dup.rules[0].raw }, ctx(dup));
  const dupAfter = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere\n'
    + '[ 2] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n');
  assert.equal(core.evaluateVerify(dupPlan.verify, dupAfter).ok, true);
});

/* B3: Anywhere targets never become a fake application profile */
test('B3 Anywhere / Anywhere on eth0 targets are skipped, not profiled', () => {
  for (const to of ['Anywhere', 'Anywhere on eth0', 'anywhere on wlan0']) {
    const converted = core.ruleToSpecs({ number: 1, to, action: 'allow',
      direction: 'in', from: 'Anywhere', comment: null, raw: 'x' });
    assert.deepEqual(converted.specs, [], to);
    assert.match(converted.reason, /cannot be recreated safely/);
  }
  assert.throws(() => core.normalizeRule(
    { action: 'allow', direction: 'in', profile: 'Anywhere' }, null), /not valid/);
  // A real profile still converts.
  const ok = core.ruleToSpecs({ number: 1, to: 'OpenSSH', action: 'limit',
    direction: 'in', from: 'Anywhere', comment: null, raw: 'x' });
  assert.equal(ok.specs[0].profile, 'OpenSSH');
  // Backup of an Anywhere-target rule lists it as skipped.
  const status = core.parseUfwStatus(BASE
    + '[ 1] Anywhere                   ALLOW IN    Anywhere\n');
  const backup = core.buildBackup(status, 'host');
  assert.equal(backup.rules.length, 0);
  assert.equal(backup.skipped.length, 1);
});

/* B4: log allow only for inbound blocks with a valid source */
test('B4 allowSpecForLog requires inbound block; renderer shares the guard', () => {
  const entry = { action: 'block', ifaceIn: 'eth0', ifaceOut: '',
    protocol: 'tcp', dstPort: 22, src: '203.0.113.9' };
  assert.equal(core.allowSpecForLog(entry).from, '203.0.113.9');
  assert.equal(core.allowSpecForLog({ ...entry, ifaceIn: '', ifaceOut: 'eth0' }), null);
  assert.equal(core.allowSpecForLog({ ...entry, ifaceOut: 'eth0' }), null);
  assert.equal(core.allowSpecForLog({ ...entry, ifaceIn: '' }), null);
  assert.equal(core.allowSpecForLog({ ...entry, src: '999.1.1.1' }), null);
  assert.equal(core.allowSpecForLog({ ...entry, src: 'not-an-ip' }), null);
  const app = read('app.js');
  assert.match(app, /function logAllowSpec\(e\)/);
  assert.match(app, /if \(!e\.ifaceIn \|\| e\.ifaceOut\) return null;/);
  assert.match(app, /const canAllow = Boolean\(logAllowSpec\(e\)\);/);
});

/* B5 + Fresh6 M2: oversized profile switch/restore runs as a real
   reviewed batch (<=64 steps) with a repeat path, not a dead end. */
test('B5 profile switch over the step cap is a reviewed batch', () => {
  const lines = Array.from({ length: 70 }, (_, i) =>
    `[ ${i + 1}] ${1000 + i}/tcp                    ALLOW IN    10.0.0.0/8`).join('\n');
  const status = core.parseUfwStatus(BASE + lines + '\n');
  const plan = core.buildPlan({ kind: 'profile-switch', name: 'X',
    mode: 'replace', desiredSpecs: [], defaults: {} }, ctx(status));
  assert.equal(plan.steps.length, 64);
  assert.match(plan.effect, /batch applies 64 of 70 remaining steps/);
  assert.ok(plan.warnings.some(w => /switch to \/ apply this profile again/.test(w)));
  const restore = core.buildPlan({ kind: 'restore-backup',
    desiredSpecs: Array.from({ length: 100 }, (_, i) =>
      ({ action: 'allow', direction: 'in', port: String(20000 + i), protocol: 'tcp' })),
    defaults: {} }, ctx(status));
  assert.equal(restore.steps.length, 64);
  assert.ok(restore.warnings.some(w => /restore the same backup file again/.test(w)));
});

/* B6: truncation and over-limit backups are recorded, never silent */
test('B6 buildBackup records truncation and over-import-limit counts', () => {
  const status = core.parseUfwStatus(BASE
    + '[ 1] 22/tcp                     ALLOW IN    Anywhere\n');
  const truncated = core.buildBackup({ ...status, rulesTruncated: true }, 'host');
  assert.equal(truncated.rulesTruncated, true);
  assert.ok(truncated.skipped.some(s => /truncated/.test(s.rule)
    && /may be incomplete/.test(s.reason)));
  const normal = core.buildBackup(status, 'host');
  assert.equal(normal.rulesTruncated, false);
  assert.equal(normal.skipped.length, 0);
  // Saved profile from a truncated list reports the truncation as skipped.
  const { skipped } = core.makeSavedProfile('Home',
    { ...status, rulesTruncated: true }, 0);
  assert.ok(skipped.some(s => /truncated/.test(s.rule)));
  // Fresh6 M1: >1000 rules now back up and restore (in batches);
  // only expansion past the 5000-spec restore cap is omitted+flagged.
  const many = { ...status, rules: Array.from({ length: 1001 }, (_, i) => ({
    number: i + 1, to: `${1000 + i}/tcp`, action: 'allow', direction: 'in',
    from: '10.0.0.0/8', comment: null, raw: `${1000 + i}/tcp ALLOW IN 10.0.0.0/8`,
  })) };
  const big = core.buildBackup(many, 'host');
  assert.equal(big.rules.length, 1001);
  assert.equal(big.specsTruncated, false);
  assert.equal(core.validateBackupData(big, null).specs.length, 1001);
  assert.match(read('main.js'), /rulesTruncated: backup\.rulesTruncated/);
});

/* B7: comment-only edit on a v6 system cannot delete the rule */
test('B7 comment-only edit refused where add+delete-by-spec would lose it', () => {
  const status = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere                   # old\n'
    + '[ 2] 80/tcp (v6)                ALLOW IN    Anywhere (v6)              # old\n');
  assert.throws(() => core.buildPlan({ kind: 'edit-rule', number: 1,
    snapshot: status.rules[0].raw,
    rule: { action: 'allow', direction: 'in', port: '80', protocol: 'tcp',
      comment: 'new' } }, ctx(status)), /comment-only edit cannot be applied safely/);
  // A real change on the same system still uses add + delete-by-spec.
  const changed = core.buildPlan({ kind: 'edit-rule', number: 1,
    snapshot: status.rules[0].raw,
    rule: { action: 'allow', direction: 'in', port: '8080', protocol: 'tcp',
      comment: 'new' } }, ctx(status));
  assert.deepEqual(changed.steps.map(s => s.argv[0]), ['allow', '--force']);
  // Comment-only edit without v6 companions still works: delete first,
  // then re-add (inserting the existing spec would be skipped by UFW
  // and the delete would remove the original). This single rule is
  // also the last rule, so Fresh6 M3 appends instead of inserting
  // past the end.
  const noV6 = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere                   # old\n');
  const plan = core.buildPlan({ kind: 'edit-rule', number: 1,
    snapshot: noV6.rules[0].raw,
    rule: { action: 'allow', direction: 'in', port: '80', protocol: 'tcp',
      comment: 'new' } }, ctx(noV6));
  assert.deepEqual(plan.steps.map(s => s.argv),
    [['--force', 'delete', '1'],
     ['allow', '80/tcp', 'comment', 'new']]);
});

/* B8: unverifiable deletes report unverified; multiport deletes verify */
test('B8 multiport and unsupported deletes build verification', () => {
  const status = core.parseUfwStatus(BASE
    + '[ 1] 137,138/udp                ALLOW IN    192.168.1.0/24\n');
  const plan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: status.rules[0].raw }, ctx(status));
  assert.ok(plan.verify, 'multiport delete must carry verification');
  assert.equal(core.evaluateVerify(plan.verify, core.parseUfwStatus(BASE)).ok, true);
  assert.equal(core.evaluateVerify(plan.verify, status).ok, false);
  const unsupported = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW FWD   Anywhere\n');
  const fwdPlan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: unsupported.rules[0].raw }, ctx(unsupported));
  // Unsupported rules verify by listed identity: the exact rule is gone.
  assert.ok(fwdPlan.verify.identityCounts);
  assert.equal(core.evaluateVerify(fwdPlan.verify, core.parseUfwStatus(BASE)).ok, true);
  assert.equal(core.evaluateVerify(fwdPlan.verify, unsupported).ok, false);
  // Main reports verified:false instead of claiming a verified effect.
  const main = read('main.js');
  assert.match(main, /if \(!plan\.verify\) \{[\s\S]*?verified: false/);
  assert.match(main, /could not be verified/);
});

/* B9: no dangling CSS selector */
test('B9 style.css has no dangling body:has selector', () => {
  const css = read('style.css');
  assert.doesNotMatch(css, /body:has\(#drawer\.open\)\s*\n\s*\n/);
  assert.doesNotMatch(css, /body:has\(#drawer\.open\)$/m);
  // Every rule block is closed.
  assert.equal((css.match(/\{/g) || []).length, (css.match(/\}/g) || []).length);
});

/* B10: profile caps agree with the 1 MB file; read-back compares content */
test('B10 saved-profile caps are consistent and read-back is deep', () => {
  // Maximum-size specs at the total cap still fit the file limit.
  const maxSpec = { action: 'allow', direction: 'in', port: '65535',
    protocol: 'tcp', from: '192.168.100.0/24', comment: 'x'.repeat(64) };
  const profiles = Array.from({ length: 20 }, (_, i) => ({
    name: `Profile ${i} ${'n'.repeat(50)}`, createdAt: '2026-12-27T00:00:00.000Z',
    defaults: { incoming: 'deny', outgoing: 'allow' },
    specs: Array.from({ length: core.MAX_SAVED_PROFILE_SPECS_TOTAL / 20 },
      (_, j) => ({ ...maxSpec, port: String(10000 + j) })),
  }));
  const bytes = Buffer.byteLength(
    JSON.stringify({ version: 1, profiles }, null, 2) + '\n', 'utf8');
  assert.ok(bytes <= core.MAX_SAVED_PROFILES_BYTES, `${bytes} bytes`);
  assert.equal(core.validateSavedProfiles({ version: 1, profiles }).length, 20);
  // Over the total cap is refused even when each profile is under 1000.
  const over = { version: 1, profiles: Array.from({ length: 4 }, (_, i) => ({
    name: `P${i}`, defaults: {},
    specs: Array.from({ length: 1000 }, (_, j) => ({ ...maxSpec, port: String(10000 + j) })),
  })) };
  assert.throws(() => core.validateSavedProfiles(over), /in total, above the safety limit/);
  // A profile that could never be reloaded is refused before saving.
  const status = { status: 'active', defaults: {}, rules: Array.from({ length: 3001 }, (_, i) => ({
    number: i + 1, to: `${1000 + i}/tcp`, action: 'allow', direction: 'in',
    from: '10.0.0.0/8', comment: null, raw: 'x' })) };
  assert.throws(() => core.makeSavedProfile('Big', status, 0),
    /above the 3000-rule profile limit/);
  const main = read('main.js');
  assert.match(main, /core\.serializeSavedProfiles\(list\)/);
  assert.match(main, /JSON\.stringify\(p\.defaults\)/);
  assert.match(main, /JSON\.stringify\(p\.specs\)/);
});

/* B11: limit rejects UDP and port ranges, in input and round-trip */
test('B11 limit with UDP or a port range is rejected', () => {
  assert.throws(() => core.normalizeRule(
    { action: 'limit', direction: 'in', port: '53', protocol: 'udp' }, null),
    /only for TCP/);
  assert.throws(() => core.normalizeRule(
    { action: 'limit', direction: 'in', port: '8000:8010', protocol: 'tcp' }, null),
    /single TCP port/);
  assert.equal(core.normalizeRule(
    { action: 'limit', direction: 'in', port: '22', protocol: 'tcp' }, null).action,
    'limit');
  const udp = core.ruleToSpecs({ number: 1, to: '53/udp', action: 'limit',
    direction: 'in', from: 'Anywhere', comment: null, raw: 'x' });
  assert.deepEqual(udp.specs, []);
  assert.match(udp.reason, /cannot be recreated safely/);
  const range = core.ruleToSpecs({ number: 1, to: '8000:8010/tcp', action: 'limit',
    direction: 'in', from: 'Anywhere', comment: null, raw: 'x' });
  assert.deepEqual(range.specs, []);
});

/* B12: no mojibake, correct © A.R.J, no author byline */
test('B12 shipped text is clean UTF-8 with © A.R.J and no byline', () => {
  for (const f of ['index.html', 'README.md', 'CHANGELOG.md', 'RELEASE_NOTES.md',
    'GUIDE.md', 'app.js', 'core.js', 'main.js', 'guide.js']) {
    const text = read(f);
    assert.doesNotMatch(text, /\u00c2\u00a9|\u00c3|\ufffd/, f);
    assert.doesNotMatch(text, /by A\.R\.J/i, f);
  }
  assert.match(read('index.html'), /© A\.R\.J/);
});
