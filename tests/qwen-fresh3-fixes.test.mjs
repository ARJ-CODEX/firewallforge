import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const root = path.join(import.meta.dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const BASE = `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
`;
const ctx = status => ({ active: true, rules: status.rules, rulesKnown: true,
  rulesNumbered: true, knownProfiles: ['OpenSSH'],
  defaults: status.defaults, nowMs: Date.UTC(2026, 11, 27) });

/* D1: duplicate add must not verify as success while changing nothing */
test('D1 duplicate rule add and duplicate spec lists are refused', () => {
  const status = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere\n');
  assert.throws(() => core.buildPlan({ kind: 'rule', action: 'allow',
    direction: 'in', port: '80', protocol: 'tcp' }, ctx(status)),
    /already exists/);
  assert.throws(() => core.buildPlan({ kind: 'multi-rule', rules: [
    { action: 'allow', direction: 'in', port: '81', protocol: 'tcp' },
    { action: 'allow', direction: 'in', port: '81', protocol: 'tcp', comment: 'copy' },
  ] }, ctx(status)), /same rule twice/);
  assert.throws(() => core.validateSpecList([
    { action: 'allow', direction: 'in', port: '80', protocol: 'tcp' },
    { action: 'allow', direction: 'in', port: '80', protocol: 'tcp' },
  ], null), /same rule twice/);
  assert.throws(() => core.validateBackupData({ app: 'FirewallForge',
    version: 1, defaults: {}, rules: [
      { action: 'allow', direction: 'in', port: '80', protocol: 'tcp' },
      { action: 'allow', direction: 'in', port: '80', protocol: 'tcp' },
    ] }, null), /same rule twice/);
  const plan = core.buildPlan({ kind: 'rule', action: 'allow',
    direction: 'in', port: '81', protocol: 'tcp' }, ctx(status));
  assert.deepEqual(plan.verify.counts, { 'allow|in|81|tcp|any': 1 });
});

/* D2: PROTECTED only when actually protected */
test('D2 protectionState is honest for allow-all, default-allow, stale', () => {
  const good = core.parseUfwStatus(BASE
    + '[ 1] 22/tcp                     ALLOW IN    Anywhere\n');
  assert.equal(core.protectionState(good).label, 'PROTECTED');
  const defaultAllow = core.parseUfwStatus(
    'Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n');
  assert.equal(core.protectionState(defaultAllow).label, 'NOT PROTECTED');
  const allowAll = core.parseUfwStatus(BASE
    + '[ 1] Anywhere                   ALLOW IN    Anywhere\n');
  assert.equal(core.protectionState(allowAll).label, 'NOT PROTECTED');
  const allowRange = core.parseUfwStatus(BASE
    + '[ 1] 1:65535/tcp                ALLOW IN    Anywhere\n');
  assert.equal(core.protectionState(allowRange).label, 'NOT PROTECTED');
  assert.equal(core.protectionState({ ...good, stale: true }).label, 'CHECK STATUS');
  assert.equal(core.protectionState(core.parseUfwStatus('Status: inactive\n')).label,
    'NOT PROTECTED');
  const app = read('app.js');
  assert.match(app, /exposedProtection/);
  assert.match(app, /NOT PROTECTED/);
  assert.doesNotMatch(app, /s\.active \? 'PROTECTED'/);
  const report = core.buildReport({ generatedAt: new Date(0), hostname: 'h',
    status: { ...defaultAllow }, listening: [], profiles: [] });
  assert.match(report, /Protection: NOT PROTECTED/);
});

/* D3: edit insert must not delete a newly created companion */
test('D3 edit to unrestricted uses add + delete-by-spec, never delete number+1', () => {
  const status = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    10.0.0.1\n'
    + '[ 2] 443/tcp                    ALLOW IN    Anywhere\n');
  const plan = core.buildPlan({ kind: 'edit-rule', number: 1,
    snapshot: status.rules[0].raw,
    rule: { action: 'allow', direction: 'in', port: '8080', protocol: 'tcp' } },
    ctx(status));
  assert.deepEqual(plan.steps.map(s => s.argv), [
    ['allow', '8080/tcp'],
    ['--force', 'delete', 'allow', 'from', '10.0.0.1', 'to', 'any',
      'port', '80', 'proto', 'tcp'],
  ]);
  // IPv4-restricted replacement with no old companion still inserts first.
  const plan2 = core.buildPlan({ kind: 'edit-rule', number: 2,
    snapshot: status.rules[1].raw,
    rule: { action: 'allow', direction: 'in', port: '8443', protocol: 'tcp',
      from: '10.0.0.0/8' } }, ctx(status));
  assert.deepEqual(plan2.steps.map(s => s.argv[0]), ['insert', '--force']);
  assert.deepEqual(plan2.steps[1].argv, ['--force', 'delete', '3']);
});

/* D4: stale status must not be saved as a current backup/profile */
test('D4 backup and profile save require a current status read', () => {
  const main = read('main.js');
  assert.match(main, /requireCurrent && status\.stale/);
  assert.match(main, /ensureFreshStatus\(true\)/g);
  assert.equal((main.match(/ensureFreshStatus\(true\)/g) || []).length, 2);
  assert.match(main, /possibly out-of-date/);
  const report = core.buildReport({ generatedAt: new Date(0), hostname: 'h',
    status: { ...core.parseUfwStatus(BASE), stale: true },
    listening: [], profiles: [] });
  assert.match(report, /may be out of date/);
});

/* D5: one pkexec approval for multi-step plans, real runner execution */
test('D5 batch runner executes steps in order and stops at first failure', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ff-batch-'));
  const fakeUfw = path.join(dir, 'ufw');
  const log = path.join(dir, 'log.txt');
  fs.writeFileSync(fakeUfw,
    '#!/bin/sh\n'
    + `echo "$@" >> ${log}\n`
    + 'case "$*" in *FAIL*) echo "boom" >&2; exit 1;; esac\n'
    + 'echo ok\n');
  fs.chmodSync(fakeUfw, 0o755);
  const python = execFileSync('which', ['python3'], { encoding: 'utf8' }).trim();
  const steps = [
    { argv: ['allow', '80/tcp', 'comment', 'a b; $(id)'], preview: 'p1' },
    { argv: ['allow', 'FAIL'], preview: 'p2' },
    { argv: ['allow', '443/tcp'], preview: 'p3' },
  ];
  const argv = core.buildBatchArgv(python, fakeUfw, steps);
  const run = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8' });
  assert.equal(run.status, 3);
  const results = core.parseBatchOutput(run.stdout, steps);
  assert.equal(results.length, 2);
  assert.equal(results[0].ok, true);
  assert.equal(results[1].ok, false);
  const logged = fs.readFileSync(log, 'utf8');
  assert.match(logged, /a b; \$\(id\)/); // literal argv, never shell-evaluated
  assert.doesNotMatch(logged, /443/); // later step never ran
  assert.throws(() => core.buildBatchArgv('python3', fakeUfw, steps),
    /absolute tool paths/);
  assert.throws(() => core.buildBatchArgv(python, fakeUfw,
    [{ argv: ['allow', 'x\0y'] }]), /Invalid batch step/);
  const main = read('main.js');
  assert.match(main, /buildBatchArgv\(pythonPath, ufwPath, plan\.steps\)/);
  assert.equal((main.match(/run\(pkexecPath/g) || []).length, 5,
    'status verbose/numbered, batch, single-step, log tail only');
  fs.rmSync(dir, { recursive: true, force: true });
});

/* D6: replace is count-aware for duplicates and excess companions */
test('D6 profile replace removes duplicate copies and excess companions', () => {
  const dup = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere\n'
    + '[ 2] 80/tcp                     ALLOW IN    Anywhere\n');
  const plan = core.buildPlan({ kind: 'profile-switch', name: 'P',
    mode: 'replace',
    desiredSpecs: [{ action: 'allow', direction: 'in', port: '80', protocol: 'tcp' }],
    defaults: { incoming: 'deny', outgoing: 'allow' } }, ctx(dup));
  assert.deepEqual(plan.steps.map(s => s.argv), [['--force', 'delete', '2']]);
  assert.deepEqual(plan.verify.counts, { 'allow|in|80|tcp|any': 1 });

  const excess = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere\n'
    + '[ 2] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n'
    + '[ 3] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n');
  const plan2 = core.buildPlan({ kind: 'profile-switch', name: 'P',
    mode: 'replace',
    desiredSpecs: [{ action: 'allow', direction: 'in', port: '80', protocol: 'tcp' }],
    defaults: { incoming: 'deny', outgoing: 'allow' } }, ctx(excess));
  assert.deepEqual(plan2.steps.map(s => s.argv), [['--force', 'delete', '3']]);

  const pair = core.parseUfwStatus(BASE
    + '[ 1] 80/tcp                     ALLOW IN    Anywhere\n'
    + '[ 2] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n');
  assert.throws(() => core.buildPlan({ kind: 'profile-switch', name: 'P',
    mode: 'replace',
    desiredSpecs: [{ action: 'allow', direction: 'in', port: '80', protocol: 'tcp' }],
    defaults: { incoming: 'deny', outgoing: 'allow' } }, ctx(pair)),
    /already match/);
});
