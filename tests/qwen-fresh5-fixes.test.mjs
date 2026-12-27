import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const root = path.join(import.meta.dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

/* 1.1 (fresh5): buildBackup records a skipped entry per IPv6
   companion / unsupported rule (up to ~2 per listed rule), but
   validateBackupData capped skipped at 500 and import capped the
   file at 512 KB, so FirewallForge's own backup was unrestorable
   (and export read-back reported failure after writing the file). */
test('1.1 own backup with >500 skipped entries validates and restores', () => {
  const rules = [];
  for (let i = 0; i < 10; i++) rules.push({ number: i + 1, to: `${8000 + i}/tcp`,
    action: 'allow', direction: 'in', from: 'Anywhere',
    raw: `${8000 + i}/tcp ALLOW IN Anywhere`, comment: '' });
  for (let i = 0; i < 600; i++) rules.push({ number: 11 + i, to: `${9000 + i}/tcp (v6)`,
    action: 'allow', direction: 'in', from: 'Anywhere (v6)',
    raw: `${9000 + i}/tcp (v6) ALLOW IN Anywhere (v6)`, comment: '' });
  const backup = core.buildBackup({ status: 'active', active: true, rules,
    defaults: { incoming: 'deny', outgoing: 'allow' } }, 'host', new Date());
  assert.equal(backup.rules.length, 10);
  assert.equal(backup.skipped.length, 600);
  const checked = core.validateBackupData(
    JSON.parse(JSON.stringify(backup)), null);
  assert.equal(checked.specs.length, 10);
  assert.equal(checked.skippedCount, 600);
  // Caps agree: validator accepts the most buildBackup can emit, and
  // the import byte cap covers that file.
  assert.equal(core.MAX_BACKUP_SKIPPED, 2 * core.MAX_RULES + 2);
  const worst = { app: 'FirewallForge', version: 1, rules: [],
    skipped: Array.from({ length: core.MAX_BACKUP_SKIPPED },
      () => ({ rule: 'x'.repeat(300), reason: 'y'.repeat(500) })) };
  assert.equal(core.validateBackupData(worst, null).skippedCount,
    core.MAX_BACKUP_SKIPPED);
  assert.ok(Buffer.byteLength(JSON.stringify(worst)) < core.MAX_BACKUP_BYTES);
  // Over-cap and malformed skipped entries still fail closed.
  assert.throws(() => core.validateBackupData({ ...worst,
    skipped: [...worst.skipped, { rule: 'a', reason: 'b' }] }, null),
    /invalid/);
  assert.throws(() => core.validateBackupData({ app: 'FirewallForge',
    version: 1, rules: [], skipped: [{ rule: 1, reason: 'b' }] }, null),
    /invalid/);
  assert.throws(() => core.validateBackupData({ app: 'FirewallForge',
    version: 1, rules: [], skipped: ['nope'] }, null), /invalid/);
  // Main import uses the shared byte cap, not the old 512 KB.
  const main = read('main.js');
  assert.match(main, /st\.size > core\.MAX_BACKUP_BYTES/);
  assert.doesNotMatch(main, /512 \* 1024/);
});

/* 1.2 (fresh5): an admin read waits on the pkexec prompt; an
   unprivileged refresh starting meanwhile bumped statusReadSeq, so
   the approved result was displayed but never cached and the stale
   cache kept refusing backup/profile/plan. Reads are serialized. */
test('1.2 status reads are serialized through one lock', () => {
  const main = read('main.js');
  assert.match(main, /function withStatusReadLock\(fn\)/);
  assert.match(main, /function readStatus\(\) \{ return withStatusReadLock\(readStatusLocked\); \}/);
  assert.match(main, /function readStatusWithAdmin\(\) \{ return withStatusReadLock\(readStatusWithAdminLocked\); \}/);
  // Mock admin path must not re-enter the lock (deadlock).
  assert.match(main, /if \(MOCK\) return readStatusLocked\(\);/);
  // Behavioural model of the lock: overlapping reads run in order,
  // never concurrently, and a failure does not jam the queue.
  return (async () => {
    let chain = Promise.resolve();
    const lock = fn => {
      const run = chain.then(fn, fn);
      chain = run.then(() => {}, () => {});
      return run;
    };
    const order = [];
    const slow = lock(async () => {
      order.push('admin-start');
      await new Promise(r => setTimeout(r, 30));
      order.push('admin-end');
      return 'admin';
    });
    const fast = lock(async () => { order.push('refresh'); return 'refresh'; });
    assert.deepEqual(await Promise.all([slow, fast]), ['admin', 'refresh']);
    assert.deepEqual(order, ['admin-start', 'admin-end', 'refresh']);
    await assert.rejects(lock(async () => { throw new Error('cancelled'); }));
    assert.equal(await lock(async () => 'after'), 'after');
  })();
});

/* 1.3 (fresh5): pkexec disclosure was incomplete — the status alert
   named only `status verbose` while the app also runs
   `status numbered`, the stale alert named neither, and the plan
   window did not disclose the batch runner or the guard/read-back
   approved re-reads. */
test('1.3 every pkexec command is disclosed before the prompt', () => {
  const app = read('app.js');
  const numbered = app.match(/status numbered/g) || [];
  assert.ok(numbered.length >= 3,
    'needs-admin alert, stale alert, and plan disclosure');
  assert.match(app, /may ask for administrator approval for each one/);
  assert.match(app, /Administrator approval disclosure:/);
  assert.match(app, /fixed batch runner \(pkexec python3 -c/);
  assert.match(app, /pkexec ufw status verbose/);
  for (const f of ['guide.js', 'GUIDE.md']) {
    const text = read(f);
    assert.match(text, /status verbose, then status numbered/);
    assert.match(text, /fixed batch runner/);
    assert.match(text, /Nothing else ever runs with administrator rights/);
  }
});

/* 1.4 (fresh5): Electron 35 is end-of-life; the bundled runtime
   must be a supported series, pinned consistently in the lockfile. */
test('1.4 Electron is a supported series in package and lockfile', () => {
  const pkg = JSON.parse(read('package.json'));
  const lock = JSON.parse(read('package-lock.json'));
  const range = pkg.devDependencies.electron;
  const major = Number(range.replace(/^[^\d]*/, '').split('.')[0]);
  assert.ok(major >= 43, `electron ${range} must not be EOL`);
  assert.equal(lock.packages[''].devDependencies.electron, range);
  const locked = lock.packages['node_modules/electron'].version;
  assert.equal(Number(locked.split('.')[0]), major);
  assert.equal(pkg.version, '1.0.12');
  assert.equal(lock.version, '1.0.12');
  assert.equal(lock.packages[''].version, '1.0.12');
});
