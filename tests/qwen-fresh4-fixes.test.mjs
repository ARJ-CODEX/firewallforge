import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const root = path.join(import.meta.dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const BASE = `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
[ 1] 80/tcp                     ALLOW IN    Anywhere
`;

/* B1 (fresh4): the D4 stale-backup refusal was dead code. The cache
   kept the original unmarked status object and ensureFreshStatus
   fell back to it when the fresh read was stale, dropping the stale
   flag, so a backup/profile was saved from the last-approved rules
   stamped as current. */
test('B1 stale last-approved status can never be saved as a backup/profile', () => {
  const MAX = 5 * 60 * 1000;
  const good = { ...core.parseUfwStatus(BASE), ufwInstalled: true };
  // Approved read cached.
  let merged = core.mergeStatusCache(null, 0, good, 1000, MAX);
  assert.equal(merged.cache, true);
  let lastStatus = merged.status;
  const lastStatusAt = 1000;
  assert.equal(lastStatus.stale, false);
  // Unprivileged refresh cannot read: last approved kept, marked stale.
  merged = core.mergeStatusCache(lastStatus, lastStatusAt,
    { status: 'needs-admin', rules: [], error: 'needs approval' }, 2000, MAX);
  assert.equal(merged.cache, false);
  assert.equal(merged.status.stale, true);
  assert.equal(merged.status.rules.length, 1);
  // Main now stores the merged status, preserving the stale flag,
  // and ensureFreshStatus picks the fresh (stale) read, never the
  // unmarked cached object.
  lastStatus = merged.status;
  const picked = core.pickFreshStatus(merged.status,
    { ...good, stale: false });
  assert.equal(picked.stale, true);
  assert.throws(() => core.buildBackup(picked, 'host'),
    /possibly out-of-date.*Nothing was saved/s);
  assert.throws(() => core.makeSavedProfile('Home', picked, 0),
    /possibly out-of-date.*Nothing was saved/s);
  assert.throws(() => core.buildBackup(lastStatus, 'host'),
    /possibly out-of-date/);
  // A failed fresh read falls back to the cache marked stale.
  const fallback = core.pickFreshStatus(null, { ...good, stale: false });
  assert.equal(fallback.stale, true);
  assert.throws(() => core.buildBackup(fallback, 'host'),
    /possibly out-of-date/);
  assert.equal(core.pickFreshStatus(null, null), null);
  // A fresh readable read clears stale and backs up normally.
  merged = core.mergeStatusCache(lastStatus, lastStatusAt, good, 3000, MAX);
  assert.equal(merged.status.stale, false);
  assert.equal(core.buildBackup(merged.status, 'host').rules.length, 1);
  // Main-process wiring: merged status stored, fresh status picked.
  const main = read('main.js');
  assert.match(main, /lastStatus = merged\.status;\s*\n\s*if \(merged\.cache\) lastStatusAt = Date\.now\(\);/);
  assert.match(main, /core\.pickFreshStatus\(fresh, lastStatus\)/);
  assert.doesNotMatch(main, /\(fresh && !fresh\.stale\) \? fresh/);
});

/* M1 (fresh4): an unreadable status has rules: [] because the rules
   are unknown. It must not be shown as 0 rules / "No rules yet", and
   must not produce an empty 0-rule backup or profile. A genuinely
   readable inactive firewall with no rules still backs up as empty. */
test('M1 unreadable status is unknown, never a fabricated 0 rules', () => {
  for (const status of ['needs-admin', 'unknown', 'missing']) {
    const unreadable = { status, rules: [], defaults: {} };
    assert.throws(() => core.buildBackup(unreadable, 'host'),
      /could not be read.*Nothing was saved/s, status);
    assert.throws(() => core.makeSavedProfile('Home', unreadable, 0),
      /could not be read/, status);
  }
  assert.throws(() => core.buildBackup(null, 'host'), /could not be read/);
  const inactive = core.parseUfwStatus('Status: inactive\n');
  assert.equal(core.buildBackup(inactive, 'host').rules.length, 0);
  const app = read('app.js');
  assert.match(app, /const rulesUnreadable = s\.status !== 'active' && s\.status !== 'inactive';/);
  assert.match(app, /rulesUnreadable \? 'Unknown'/);
  assert.match(app, /count is unknown\. This does not mean there are no rules/);
  assert.match(app, /this list is unknown\. Load the status with administrator approval/);
  // Report already states incompleteness; keep it that way.
  const report = core.buildReport({ generatedAt: new Date(0), hostname: 'h',
    status: { status: 'needs-admin', rules: [], defaults: {} },
    listening: [], profiles: [] });
  assert.match(report, /INCOMPLETE/);
  assert.doesNotMatch(report, /Rules \(0\)/);
});

test('fresh4 version is consistent across package and interface', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.match(read('app.js'), new RegExp(`Version</dt><dd>${pkg.version.replace(/\./g, '\\.')} `));
  assert.match(read('README.md'), new RegExp(`Version: ${pkg.version.replace(/\./g, '\\.')},`));
  assert.match(read('GUIDE.md'), new RegExp(`Version ${pkg.version.replace(/\./g, '\\.')}\\.`));
});
