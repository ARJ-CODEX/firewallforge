import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const root = path.join(import.meta.dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const ctx = (rules = []) => ({ active: true, rules, rulesKnown: true,
  rulesNumbered: true, knownProfiles: [], profilePorts: {},
  defaults: { incoming: 'deny', outgoing: 'allow' } });
const rule = (number, port, extra = {}) => ({ number, to: `${port}/tcp`,
  action: 'allow', direction: 'in', from: '10.0.0.0/8', comment: null,
  raw: `[ ${number}] ${port}/tcp ALLOW IN 10.0.0.0/8`, ...extra });

/* B1 (fresh6): backup/profile saving was dead on approval-to-read
   systems. The unprivileged fresh attempt inside ensureFreshStatus
   always re-marked the last approved status stale, and the
   require-current check then refused -- even right after the user
   loaded the status with administrator approval. */
test('B1 current export falls back to disclosed approved read', () => {
  const good = { status: 'active', active: true, rules: [rule(1, 22)],
    defaults: { incoming: 'deny', outgoing: 'allow' } };
  const needsAdmin = { status: 'needs-admin', rules: [],
    error: 'Reading firewall status needs administrator approval on this system.' };
  // Approved read cached, then the export's unprivileged attempt
  // marks it stale: an approved re-read is required, not a refusal.
  const merged = core.mergeStatusCache(good, 1000, needsAdmin, 2000, 300000);
  assert.equal(merged.status.stale, true);
  assert.equal(core.needsAdminReadForCurrent(merged.status, 1000, 300000), true);
  assert.equal(core.needsAdminReadForCurrent(needsAdmin, 0, 300000), true);
  assert.equal(core.needsAdminReadForCurrent(
    { status: 'unknown', rules: [] }, 0, 300000), true);
  // A fresh readable status needs no prompt; an aged one does;
  // a missing UFW never prompts.
  assert.equal(core.needsAdminReadForCurrent(
    { ...good, stale: false }, 1000, 300000), false);
  assert.equal(core.needsAdminReadForCurrent(
    { ...good, stale: false }, 300001, 300000), true);
  assert.equal(core.needsAdminReadForCurrent(
    { status: 'missing', rules: [] }, 999999, 300000), false);
  assert.equal(core.needsAdminReadForCurrent(null, 0, 300000), true);
  // Main wires the fallback into require-current exports only, and
  // the exact read-only commands are disclosed before the click.
  const main = read('main.js');
  assert.match(main, /requireCurrent && status\.ufwInstalled/);
  assert.match(main, /core\.needsAdminReadForCurrent\(status,/);
  assert.match(main, /status = await readStatusWithAdmin\(\)\.catch\(\(\) => status\);/);
  assert.equal((main.match(/ensureFreshStatus\(true\)/g) || []).length, 2);
  const app = read('app.js');
  assert.ok((app.match(/pkexec ufw status verbose/g) || []).length >= 3,
    'backup + profile disclosures name both commands');
  assert.ok((app.match(/pkexec ufw status numbered/g) || []).length >= 3);
  for (const f of ['guide.js', 'GUIDE.md']) {
    assert.match(read(f), /Saving a backup or a network profile needs a current rule list/);
  }
  // Stale/unreadable statuses still can never be saved directly.
  assert.throws(() => core.buildBackup(merged.status, 'h'), /could not be read/);
  assert.throws(() => core.makeSavedProfile('Home', needsAdmin, 0),
    /could not be read/);
});

/* M1 (fresh6): caps disagreed -- multiport duplicates expanded to
   one skipped record per port (own backup unrestorable), expanded
   specs could exceed the restore cap, and the log cap kept the
   oldest entries instead of the newest. */
test('M1 caps agree: aggregated skipped, capped specs, newest log', () => {
  const ports = Array.from({ length: 30 }, (_, i) => 1000 + i).join(',');
  const rules = Array.from({ length: 500 }, (_, i) => ({
    number: i + 1, to: `${ports}/tcp`, action: 'allow', direction: 'in',
    from: 'Anywhere', comment: 'x',
    raw: `[ ${i + 1}] ${ports}/tcp ALLOW IN Anywhere # x` }));
  const backup = core.buildBackup({ status: 'active', active: true, rules,
    defaults: { incoming: 'deny', outgoing: 'allow' } }, 'host', new Date());
  assert.equal(backup.rules.length, 30);
  assert.ok(backup.skipped.length <= core.MAX_BACKUP_SKIPPED,
    `${backup.skipped.length} skipped within cap`);
  assert.ok(backup.skipped.some(s => /30 exact duplicate expanded/.test(s.reason)));
  assert.equal(core.validateBackupData(
    JSON.parse(JSON.stringify(backup)), null).specs.length, 30);
  assert.ok(Buffer.byteLength(JSON.stringify(backup, null, 2))
    < core.MAX_BACKUP_BYTES);

  // Expansion past the restore cap is omitted and stated, and the
  // resulting file still validates/restores.
  const wide = Array.from({ length: 200 }, (_, r) => ({
    number: r + 1,
    to: `${Array.from({ length: 30 }, (_, i) => 1000 + r * 30 + i).join(',')}/tcp`,
    action: 'allow', direction: 'in', from: 'Anywhere', comment: null,
    raw: `wide ${r}` }));
  const capped = core.buildBackup({ status: 'active', active: true,
    rules: wide, defaults: {} }, 'host', new Date());
  assert.equal(capped.rules.length, core.MAX_IMPORT_RULES);
  assert.equal(capped.specsTruncated, true);
  assert.ok(capped.skipped.some(s => /1000 expanded rule\(s\).*omitted/.test(s.reason)));
  assert.equal(core.validateBackupData(capped, null).specsTruncated, true);

  // Log cap keeps the newest blocked attempts.
  const lines = Array.from({ length: 6000 }, (_, i) =>
    `Dec 27 06:00:00 host kernel: [${i}.1] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.168.1.2 PROTO=TCP SPT=${10000 + i} DPT=22`);
  const entries = core.parseUfwLog(lines.join('\n'));
  assert.equal(entries.length, core.MAX_LOG_ENTRIES);
  assert.equal(entries[0].srcPort, 15999, 'newest first');
  assert.equal(entries.at(-1).srcPort, 11000, 'oldest kept is 5000th newest');
});

/* M2 (fresh6): restore/profile differences over 64 steps were
   refused with batch advice the importer could never select. They
   now run as real reviewed batches that make progress on repeat. */
test('M2 restore batches progress to completion on repeat', () => {
  const desiredSpecs = Array.from({ length: 100 }, (_, i) =>
    ({ action: 'allow', direction: 'in', port: String(10000 + i),
      protocol: 'tcp', from: '10.0.0.0/8', comment: null }));
  let current = [];
  let batches = 0;
  let defaults = { incoming: 'deny', outgoing: 'allow' };
  for (;;) {
    let plan;
    try {
      plan = core.buildPlan({ kind: 'restore-backup', desiredSpecs,
        defaults: { incoming: 'reject', outgoing: 'allow' } },
        { ...ctx(current), defaults });
    } catch (e) {
      assert.match(e.message, /already match this backup/);
      break;
    }
    batches++;
    assert.ok(plan.steps.length <= 64);
    if (batches < 2) {
      assert.match(plan.title, /\(batch\)/);
      assert.ok(!plan.steps.some(s => s.argv[0] === 'default'),
        'defaults wait for the final batch');
    }
    // Simulate applying the batch: adds append, defaults are final.
    for (const step of plan.steps) {
      if (step.argv[0] === 'default') defaults[step.argv[2]] = step.argv[1];
      if (step.argv[0] === 'allow') {
        const port = step.argv[step.argv.indexOf('port') + 1];
        current.push(rule(current.length + 1, Number(port)));
      }
    }
    assert.ok(batches < 5, 'must converge');
  }
  assert.equal(batches, 2);
  assert.equal(current.length, 100);
});

test('M2 profile replace batch adds, deletes, then defaults last', () => {
  const current = Array.from({ length: 70 }, (_, i) => rule(i + 1, 1000 + i));
  const desiredSpecs = Array.from({ length: 10 }, (_, i) =>
    ({ action: 'allow', direction: 'in', port: String(20000 + i),
      protocol: 'tcp', from: '10.0.0.0/8', comment: null }));
  const plan = core.buildPlan({ kind: 'profile-switch', name: 'Home',
    mode: 'replace', desiredSpecs,
    defaults: { incoming: 'reject', outgoing: 'allow' } }, ctx(current));
  assert.equal(plan.steps.length, 64);
  assert.equal(plan.steps.filter(s => s.argv[0] === 'allow').length, 10);
  assert.equal(plan.steps.filter(s => s.argv[1] === 'delete').length, 54);
  assert.ok(!plan.steps.some(s => s.argv[0] === 'default'));
  assert.equal(plan.verify.present.length, 10);
  assert.equal(Object.keys(plan.verify.identityCounts).length, 54);
  assert.match(plan.effect, /64 of 81 remaining steps/);
});

/* M3 (fresh6): comment-only edit of the last rule deleted it and
   then inserted past the end of the list. */
test('M3 last-rule comment edit appends; non-last inserts in place', () => {
  const rules = [rule(1, 22, { comment: 'old' }),
    rule(2, 80, { comment: 'old' }), rule(3, 443, { comment: 'old' })];
  const edit = (number, port) => core.buildPlan({ kind: 'edit-rule', number,
    snapshot: rules[number - 1].raw,
    rule: { action: 'allow', direction: 'in', port: String(port),
      protocol: 'tcp', from: '10.0.0.0/8', comment: 'new' } }, ctx(rules));
  assert.deepEqual(edit(3, 443).steps.map(s => s.argv),
    [['--force', 'delete', '3'],
     ['allow', 'from', '10.0.0.0/8', 'to', 'any', 'port', '443',
      'proto', 'tcp', 'comment', 'new']]);
  assert.deepEqual(edit(2, 80).steps.map(s => s.argv[0]),
    ['--force', 'insert']);
  assert.equal(edit(2, 80).steps[1].argv[1], '2');
  // A real change to the last rule still inserts first, deletes old.
  const changed = core.buildPlan({ kind: 'edit-rule', number: 3,
    snapshot: rules[2].raw,
    rule: { action: 'allow', direction: 'in', port: '8443',
      protocol: 'tcp', from: '10.0.0.0/8', comment: 'old' } }, ctx(rules));
  assert.deepEqual(changed.steps.map(s => s.argv.slice(0, 3)),
    [['insert', '3', 'allow'], ['--force', 'delete', '4']]);
});

test('fresh6 version is consistent', () => {
  const pkg = JSON.parse(read('package.json'));
  const lock = JSON.parse(read('package-lock.json'));
  assert.equal(pkg.version, '1.0.12');
  assert.equal(lock.version, '1.0.12');
  assert.equal(lock.packages[''].version, '1.0.12');
  assert.match(read('app.js'), /1\.0\.12 \(unsigned build\)/);
  assert.match(read('GUIDE.md'), /Version 1\.0\.12/);
});
