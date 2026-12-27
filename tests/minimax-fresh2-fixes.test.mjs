import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const root = path.join(path.dirname(new URL(import.meta.url).pathname), '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const BASE = 'Status: active\nLogging: on (low)\n'
  + 'Default: deny (incoming), allow (outgoing), disabled (routed)\n';
const ctx = status => ({ active: true, rules: status.rules, rulesKnown: true,
  rulesNumbered: true, knownProfiles: ['OpenSSH'],
  profilePorts: { OpenSSH: '22/tcp' }, defaults: status.defaults });
const R = (n, to, act, from) => `[${n}] ${to}  ${act}  ${from}\n`;

/* BL1: total-spec cap must refuse BEFORE writing, not on read-back */
test('BL1 serializeSavedProfiles refuses over-total-cap small specs pre-write', () => {
  const spec = { action: 'allow', direction: 'in', port: '80', protocol: 'tcp',
    from: null, comment: null };
  const profiles = [0, 1, 2, 3].map(i => ({ name: `P${i}`, createdAt: '',
    defaults: { incoming: 'deny', outgoing: 'allow' },
    specs: Array.from({ length: 900 }, (_, j) => ({ ...spec, port: String(1000 + j) })) }));
  // 3600 specs serialize well under 1 MB, so the old byte-only check wrote
  // the file and the read-back then rejected it, losing every profile.
  assert.ok(Buffer.byteLength(JSON.stringify({ version: 1, profiles }, null, 2))
    < core.MAX_SAVED_PROFILES_BYTES);
  assert.throws(() => core.serializeSavedProfiles(profiles),
    /3600 rules in total, above the safety limit of 3000/);
  // At the cap it serializes and round-trips.
  const atCap = profiles.slice(0, 3).map(p => ({ ...p,
    specs: p.specs.slice(0, 1000).map((s, j) => ({ ...s, port: String(1000 + j) })) }));
  const { profiles: normalized, text } = core.serializeSavedProfiles(atCap);
  assert.equal(normalized.length, 3);
  assert.equal(core.validateSavedProfiles(JSON.parse(text)).length, 3);
  // Main validates before the atomic write, never after.
  const main = read('main.js');
  assert.ok(main.indexOf('core.serializeSavedProfiles(list)')
    < main.indexOf('core.atomicWriteFile(file, text)'));
});

/* BL2: Anywhere-target / orphan / interface companions */
test('BL2 Anywhere companion deletes and identity-verifies', () => {
  const status = core.parseUfwStatus(BASE
    + R(1, 'Anywhere', 'ALLOW IN', 'Anywhere')
    + R(2, 'Anywhere (v6)', 'ALLOW IN', 'Anywhere (v6)')
    + R(3, '443/tcp', 'ALLOW IN', 'Anywhere'));
  const plan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: status.rules[0].raw }, ctx(status));
  assert.deepEqual(plan.steps.map(s => s.argv),
    [['--force', 'delete', '2'], ['--force', 'delete', '1']]);
  assert.ok(plan.verify.identityCounts, 'Anywhere delete must verify');
  const gone = core.parseUfwStatus(BASE + R(1, '443/tcp', 'ALLOW IN', 'Anywhere'));
  assert.equal(core.evaluateVerify(plan.verify, gone).ok, true);
  const left = core.parseUfwStatus(BASE
    + R(1, 'Anywhere (v6)', 'ALLOW IN', 'Anywhere (v6)'));
  assert.equal(core.evaluateVerify(plan.verify, left).ok, false);
});

test('BL2 orphan extra companion is deleted; duplicate pairs keep one', () => {
  const orphan = core.parseUfwStatus(BASE
    + R(1, '80/tcp', 'ALLOW IN', 'Anywhere')
    + R(2, '80/tcp (v6)', 'ALLOW IN', 'Anywhere (v6)')
    + R(3, '80/tcp (v6)', 'ALLOW IN', 'Anywhere (v6)'));
  const plan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: orphan.rules[0].raw }, ctx(orphan));
  assert.deepEqual(plan.steps.map(s => s.argv),
    [['--force', 'delete', '3'], ['--force', 'delete', '2'],
     ['--force', 'delete', '1']]);
  const left = core.parseUfwStatus(BASE
    + R(1, '80/tcp (v6)', 'ALLOW IN', 'Anywhere (v6)'));
  assert.equal(core.evaluateVerify(plan.verify, left).ok, false);
  // Two mains + two companions: deleting one main removes one companion.
  const dup = core.parseUfwStatus(BASE
    + R(1, '80/tcp', 'ALLOW IN', 'Anywhere')
    + R(2, '80/tcp (v6)', 'ALLOW IN', 'Anywhere (v6)')
    + R(3, '80/tcp', 'ALLOW IN', 'Anywhere')
    + R(4, '80/tcp (v6)', 'ALLOW IN', 'Anywhere (v6)'));
  const dupPlan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: dup.rules[0].raw }, ctx(dup));
  assert.equal(dupPlan.steps.length, 2);
  const dupAfter = core.parseUfwStatus(BASE
    + R(1, '80/tcp', 'ALLOW IN', 'Anywhere')
    + R(2, '80/tcp (v6)', 'ALLOW IN', 'Anywhere (v6)'));
  assert.equal(core.evaluateVerify(dupPlan.verify, dupAfter).ok, true);
  // Interface-bound source companion is recognised.
  const iface = core.parseUfwStatus(BASE
    + R(1, '22/tcp', 'ALLOW IN', 'Anywhere on eth0')
    + R(2, '22/tcp (v6)', 'ALLOW IN', 'Anywhere (v6) on eth0'));
  assert.equal(core.findV6Companions(iface.rules, iface.rules[0]).length, 1);
});

/* BL3: numbered edit/reorder must not rely on inserting an existing rule */
test('BL3 reorder deletes first, then inserts at the swapped position', () => {
  const status = core.parseUfwStatus(BASE
    + R(1, '80/tcp', 'ALLOW IN', '192.168.1.0/24')
    + R(2, '443/tcp', 'ALLOW IN', '192.168.1.0/24')
    + R(3, '22/tcp', 'ALLOW IN', '192.168.1.0/24')
    + R(4, '53/udp', 'ALLOW IN', '192.168.1.0/24'));
  const up = core.buildPlan({ kind: 'reorder-rule', number: 2, delta: -1,
    snapshot: status.rules[1].raw }, ctx(status));
  assert.deepEqual(up.steps.map(s => s.argv.slice(0, 3)),
    [['--force', 'delete', '2'], ['insert', '1', 'allow']]);
  const down = core.buildPlan({ kind: 'reorder-rule', number: 2, delta: 1,
    snapshot: status.rules[1].raw }, ctx(status));
  assert.deepEqual(down.steps.map(s => s.argv.slice(0, 3)),
    [['--force', 'delete', '2'], ['insert', '3', 'allow']]);
  const downLast = core.buildPlan({ kind: 'reorder-rule', number: 3, delta: 1,
    snapshot: status.rules[2].raw }, ctx(status));
  assert.deepEqual(downLast.steps.map(s => s.argv.slice(0, 3)),
    [['--force', 'delete', '3'], ['allow', 'from', '192.168.1.0/24']]);
  assert.ok(up.warnings.some(w => /briefly absent/.test(w)));
});

test('BL3 edit into an existing spec is refused; comment-only deletes first', () => {
  const status = core.parseUfwStatus(BASE
    + R(1, '80/tcp', 'ALLOW IN', '192.168.1.0/24')
    + R(2, '443/tcp', 'ALLOW IN', '192.168.1.0/24'));
  assert.throws(() => core.buildPlan({ kind: 'edit-rule', number: 1,
    snapshot: status.rules[0].raw,
    rule: { action: 'allow', direction: 'in', port: '443', protocol: 'tcp',
      from: '192.168.1.0/24' } }, ctx(status)), /already exists/);
  const commentOnly = core.buildPlan({ kind: 'edit-rule', number: 1,
    snapshot: status.rules[0].raw,
    rule: { action: 'allow', direction: 'in', port: '80', protocol: 'tcp',
      from: '192.168.1.0/24', comment: 'new' } }, ctx(status));
  assert.deepEqual(commentOnly.steps.map(s => s.argv.slice(0, 3)),
    [['--force', 'delete', '1'], ['insert', '1', 'allow']]);
  // Real change still inserts first (no lapse).
  const real = core.buildPlan({ kind: 'edit-rule', number: 1,
    snapshot: status.rules[0].raw,
    rule: { action: 'allow', direction: 'in', port: '8080', protocol: 'tcp',
      from: '192.168.1.0/24' } }, ctx(status));
  assert.deepEqual(real.steps.map(s => s.argv.slice(0, 3)),
    [['insert', '1', 'allow'], ['--force', 'delete', '2']]);
});

/* BL4: stale plan cannot execute against a changed firewall */
test('BL4 plan guard detects rule/default/active changes; peek is safe', () => {
  const status = core.parseUfwStatus(BASE
    + R(1, '80/tcp', 'ALLOW IN', 'Anywhere')
    + R(2, '443/tcp', 'ALLOW IN', 'Anywhere'));
  const plan = core.buildPlan({ kind: 'delete-rule', number: 1,
    snapshot: status.rules[0].raw }, ctx(status));
  assert.equal(core.checkPlanGuard(plan, status).ok, true);
  const changed = core.parseUfwStatus(BASE
    + R(1, '22/tcp', 'ALLOW IN', 'Anywhere')
    + R(2, '80/tcp', 'ALLOW IN', 'Anywhere')
    + R(3, '443/tcp', 'ALLOW IN', 'Anywhere'));
  const check = core.checkPlanGuard(plan, changed);
  assert.equal(check.ok, false);
  assert.match(check.problems.join(' '), /rule list changed/);
  const defaultsChanged = { ...status,
    defaults: { incoming: 'allow', outgoing: 'allow', routed: null } };
  assert.equal(core.checkPlanGuard(plan, defaultsChanged).ok, false);
  assert.equal(core.checkPlanGuard(plan, { ...status, active: false }).ok, false);
  assert.equal(core.checkPlanGuard(plan,
    { status: 'needs-admin', rules: [] }).checked, false);
  // Peek does not consume; consume still works once after a peek.
  let now = 1000;
  const store = new core.PlanStore({ now: () => now, randomHex: () => 'abc' });
  const { planId } = store.create(plan);
  assert.equal(store.peek(planId), plan);
  assert.equal(store.consume(planId), plan);
  assert.throws(() => store.peek(planId), /no longer valid/);
  // Main re-reads and checks the guard before consuming the token, and
  // planning always attempts a fresh status read first.
  const main = read('main.js');
  assert.ok(main.indexOf('core.checkPlanGuard(reviewed, nowStatus)')
    < main.indexOf('planStore.consume(planId)'));
  assert.match(main, /const fresh = await readStatus\(\)/);
  assert.match(main, /readStatusWithAdmin\(\)\.catch\(\(\) => null\)/);
});

/* MJ1: showPlan expiry, re-entry, and executing guards */
test('MJ1 showPlan locks on expiry, refuses re-entry, guards executing', () => {
  const app = read('app.js');
  assert.match(app, /activePlanOpen/);
  assert.match(app, /A plan is already open for review/);
  assert.match(app, /id="planExpiry"/);
  assert.match(app, /This plan has expired and can no longer be/);
  assert.match(app, /confirmBox\.disabled = true/);
  assert.match(app, /setTimeout\(expire/);
  assert.match(app, /if \(cancelling \|\| executing\) return/);
  assert.match(app, /if \(executing \|\| expired\) return/);
  assert.match(app, /re-read and compared with this reviewed plan/);
  const main = read('main.js');
  assert.match(main, /expiredPlanDisabled/);
  assert.match(main, /planReentryGuarded/);
});
