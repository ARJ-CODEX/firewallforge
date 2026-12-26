import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');

const ACTIVE = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH access
[ 2] 80/tcp                     ALLOW IN    Anywhere
[ 3] 443/tcp                    ALLOW IN    Anywhere
[ 4] 137,138/udp                ALLOW IN    192.168.1.0/24
[ 5] OpenSSH                    LIMIT IN    Anywhere
[ 6] 631/tcp                    DENY IN     Anywhere
[ 7] 53/udp                     ALLOW OUT   Anywhere
[ 8] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
`;
const ACTIVE_NO_SSH = ACTIVE.replace(/.*22\/tcp.*\n/g, '').replace(/.*OpenSSH.*\n/g, '');

/* ---------- validation: hostile inputs fail closed ---------- */

test('port validation accepts only clean ports', () => {
  assert.equal(core.validatePort('22'), 22);
  assert.equal(core.validatePort(443), 443);
  assert.equal(core.validatePort('65535'), 65535);
  for (const bad of ['0', '65536', '-22', '+22', '22.0', '22; rm -rf /', '22 && id',
    '$(id)', '`id`', '22/tcp', '', '  ', 'abc', '22\n80', '0x16', '２２', null, undefined, {}, [22], 22.5, NaN]) {
    assert.equal(core.validatePort(bad), null, JSON.stringify(bad));
  }
});

test('port ranges validate bounds and order', () => {
  assert.deepEqual(core.validatePortSpec('8000:8010'), { text: '8000:8010', start: 8000, end: 8010 });
  for (const bad of ['8010:8000', '8000:8000', '0:80', '80:70000', '80:', ':80', '80:90:100',
    '80-90', '80:90;id', '1:65535']) {
    assert.equal(core.validatePortSpec(bad), null, bad);
  }
});

test('IP and CIDR validation rejects injection and malformed values', () => {
  assert.equal(core.validateIpOrCidr('192.168.1.0/24').text, '192.168.1.0/24');
  assert.equal(core.validateIpOrCidr('10.0.0.5').text, '10.0.0.5');
  assert.equal(core.validateIpOrCidr('2001:db8::/32').text, '2001:db8::/32');
  assert.equal(core.validateIpOrCidr('').text, null);
  for (const bad of ['999.1.1.1', '192.168.1.0/33', '192.168.01.1', '1.2.3', 'example.com',
    '10.0.0.1; id', '10.0.0.1/24 extra', '$(id)', '::ffff:999.1.1.1', '2001:db8::/129',
    '-1.2.3.4', '10.0.0.1|cat', null === null ? '10.0.0.1`id`' : '']) {
    assert.equal(core.validateIpOrCidr(bad), null, bad);
  }
  assert.equal(core.validateIpOrCidr(12345), null);
  assert.equal(core.validateIpOrCidr({}), null);
});

test('profile and comment validation reject shell text', () => {
  assert.equal(core.validateProfileName('Apache Full'), 'Apache Full');
  assert.equal(core.validateProfileName('OpenSSH'), 'OpenSSH');
  for (const bad of ['-rf', '--force', 'a;id', 'a|b', '$(id)', 'a/b', '..', '', 'x'.repeat(80)]) {
    assert.equal(core.validateProfileName(bad), null, bad);
  }
  assert.equal(core.validateComment('Web server').text, 'Web server');
  assert.equal(core.validateComment('x; rm -rf /'), null);
  assert.equal(core.validateComment('x'.repeat(65)), null);
});

test('rule numbers validate', () => {
  assert.equal(core.validateRuleNumber(3), 3);
  assert.equal(core.validateRuleNumber('12'), 12);
  for (const bad of [0, -1, 5001, '1;id', 'a', 1.5, null]) {
    assert.equal(core.validateRuleNumber(bad), null, String(bad));
  }
});

/* ---------- parsing ---------- */

test('parses active verbose numbered status', () => {
  const s = core.parseUfwStatus(ACTIVE);
  assert.equal(s.active, true);
  assert.equal(s.status, 'active');
  assert.equal(s.logging, 'on (low)');
  assert.deepEqual(s.defaults, { incoming: 'deny', outgoing: 'allow', routed: 'disabled' });
  assert.equal(s.rules.length, 8);
  assert.equal(s.rules[0].number, 1);
  assert.equal(s.rules[0].to, '22/tcp');
  assert.equal(s.rules[0].comment, 'SSH access');
  assert.equal(s.rules[3].from, '192.168.1.0/24');
  assert.equal(s.rules[6].direction, 'out');
});

test('parses inactive and unnumbered status', () => {
  assert.equal(core.parseUfwStatus('Status: inactive\n').status, 'inactive');
  const plain = core.parseUfwStatus(
    'Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n');
  assert.equal(plain.rules.length, 1);
  assert.equal(plain.rules[0].number, 1);
});

test('permission and garbage output fail closed', () => {
  assert.equal(core.parseUfwStatus('ERROR: You must be root to run this script').status, 'needs-admin');
  assert.equal(core.parseUfwStatus('').status, 'unknown');
  assert.equal(core.parseUfwStatus('hello world').status, 'unknown');
  assert.equal(core.parseUfwStatus(null).status, 'unknown');
});

test('hostile rule output is sanitized and capped', () => {
  const hostile = 'Status: active\n' + Array.from({ length: 6000 }, (_, i) =>
    `[ ${i + 1}] 80/tcp\x1b[31m<script>                     ALLOW IN    Anywhere`).join('\n');
  const s = core.parseUfwStatus(hostile);
  assert.ok(s.rules.length <= core.MAX_RULES);
  assert.ok(!s.rules[0].to.includes('\x1b'));
});

test('parses many rules quickly and correctly', () => {
  const many = 'Status: active\n' + Array.from({ length: 2000 }, (_, i) =>
    `[ ${i + 1}] ${1000 + i}/tcp                     ALLOW IN    10.0.0.0/8`).join('\n');
  const s = core.parseUfwStatus(many);
  assert.equal(s.rules.length, 2000);
  assert.equal(s.rules[1999].number, 2000);
});

test('parses application profiles and app list', () => {
  const profiles = core.parseAppProfiles(
    '[OpenSSH]\ntitle=Secure shell\nports=22/tcp\n\n[Apache Full]\ntitle=Web\nports=80,443/tcp\n[Bad;Name]\nports=1/tcp\n');
  assert.deepEqual(profiles.map(p => p.name), ['OpenSSH', 'Apache Full']);
  assert.equal(profiles[1].ports, '80,443/tcp');
  assert.deepEqual(core.parseAppList('Available applications:\n  OpenSSH\n  Samba\n'),
    ['OpenSSH', 'Samba']);
});

test('parses ss listening output with exposure', () => {
  const rows = core.parseListening([
    'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
    'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))',
    'tcp LISTEN 0 511 [::]:443 [::]:* users:(("nginx",pid=901,fd=7))',
    'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*',
    'tcp LISTEN 0 4096 192.168.1.10:631 0.0.0.0:*',
    'garbage line here',
    'tcp LISTEN 0 4096 0.0.0.0:99999 0.0.0.0:*',
  ].join('\n'));
  assert.equal(rows.length, 4);
  assert.equal(rows[0].port, 22);
  assert.equal(rows[0].service, 'SSH');
  assert.equal(rows[0].process, 'sshd');
  assert.equal(rows[0].exposure, 'All network interfaces');
  assert.equal(rows.find(r => r.port === 53).loopback, true);
  assert.equal(rows.find(r => r.port === 631).exposure, 'One network interface');
});

/* ---------- plan building ---------- */

test('enable plan warns about SSH lockout only when SSH is not allowed', () => {
  const withSsh = core.buildPlan({ kind: 'enable' },
    { active: false, rules: core.parseUfwStatus(ACTIVE).rules });
  assert.deepEqual(withSsh.steps[0].argv, ['--force', 'enable']);
  assert.equal(withSsh.steps[0].preview, 'pkexec ufw --force enable');
  assert.equal(withSsh.requiresExtra, true);
  assert.ok(!withSsh.warnings.some(w => w.includes('No rule currently allows SSH')));
  const noSsh = core.buildPlan({ kind: 'enable' },
    { active: false, rules: core.parseUfwStatus(ACTIVE_NO_SSH).rules });
  assert.ok(noSsh.warnings.some(w => w.includes('lock you out')));
});

test('disable plan is high risk with protection warning', () => {
  const plan = core.buildPlan({ kind: 'disable' }, { active: true, rules: [] });
  assert.deepEqual(plan.steps[0].argv, ['disable']);
  assert.equal(plan.risk, 'high');
  assert.equal(plan.requiresExtra, true);
});

test('allow port rule plan has exact argv and effect', () => {
  const plan = core.buildPlan(
    { kind: 'rule', action: 'allow', direction: 'in', port: '8080', protocol: 'tcp', comment: 'Test server' },
    { active: true, rules: [] });
  assert.deepEqual(plan.steps[0].argv, ['allow', '8080/tcp', 'comment', 'Test server']);
  assert.equal(plan.steps[0].preview, "pkexec ufw allow 8080/tcp comment 'Test server'");
  assert.match(plan.effect, /Allow incoming connections to port 8080 \(TCP\)/);
  assert.equal(plan.risk, 'medium');
});

test('restricted source rule uses from/to form and lowers risk', () => {
  const plan = core.buildPlan(
    { kind: 'rule', action: 'allow', direction: 'in', port: '22', protocol: 'tcp', from: '192.168.1.0/24' },
    { active: true, rules: [] });
  assert.deepEqual(plan.steps[0].argv,
    ['allow', 'from', '192.168.1.0/24', 'to', 'any', 'port', '22', 'proto', 'tcp']);
  assert.equal(plan.risk, 'low');
});

test('denying SSH is high risk with lockout warning and extra confirmation', () => {
  for (const request of [
    { kind: 'rule', action: 'deny', direction: 'in', port: '22', protocol: 'tcp' },
    { kind: 'rule', action: 'reject', direction: 'in', port: '20:25', protocol: 'tcp' },
    { kind: 'rule', action: 'deny', direction: 'in', profile: 'OpenSSH' },
  ]) {
    const plan = core.buildPlan(request,
      { active: true, rules: [], knownProfiles: ['OpenSSH'] });
    assert.equal(plan.risk, 'high', JSON.stringify(request));
    assert.equal(plan.requiresExtra, true);
    assert.ok(plan.warnings.some(w => w.includes('lock yourself out')));
  }
});

test('profile rules must be installed when the list is known', () => {
  const ok = core.buildPlan(
    { kind: 'rule', action: 'allow', direction: 'in', profile: 'Samba' },
    { active: true, rules: [], knownProfiles: ['Samba', 'OpenSSH'] });
  assert.deepEqual(ok.steps[0].argv, ['allow', 'Samba']);
  assert.throws(() => core.buildPlan(
    { kind: 'rule', action: 'allow', direction: 'in', profile: 'NotInstalled' },
    { active: true, rules: [], knownProfiles: ['Samba'] }), /not installed/);
});

test('hostile rule requests are rejected before any plan exists', () => {
  const ctx = { active: true, rules: [], knownProfiles: ['OpenSSH'] };
  for (const request of [
    { kind: 'rule', action: 'allow; id', port: '22' },
    { kind: 'rule', action: 'allow', port: '22; rm -rf /' },
    { kind: 'rule', action: 'allow', port: '$(id)' },
    { kind: 'rule', action: 'allow', port: '22', protocol: 'tcp;id' },
    { kind: 'rule', action: 'allow', port: '22', from: '10.0.0.1; id' },
    { kind: 'rule', action: 'allow', profile: '--force' },
    { kind: 'rule', action: 'allow', port: '22', comment: 'x`id`' },
    { kind: 'rule', action: 'allow', direction: 'sideways', port: '22' },
    { kind: 'delete-rule', number: '1; id' },
    { kind: 'default-policy', policy: 'allow;id', direction: 'incoming' },
    { kind: 'default-policy', policy: 'allow', direction: 'routed' },
    { kind: 'nonsense' },
    null, 'allow 22', 42,
  ]) {
    assert.throws(() => core.buildPlan(request, ctx), Error, JSON.stringify(request));
  }
});

test('no plan argv ever contains shell metacharacters', () => {
  const ctx = { active: true, rules: core.parseUfwStatus(ACTIVE).rules, knownProfiles: ['OpenSSH', 'Samba'] };
  const requests = [
    { kind: 'enable' }, { kind: 'disable' },
    ...core.PRESETS.map(p => p.request),
    { kind: 'rule', action: 'allow', direction: 'out', port: '53', protocol: 'udp' },
    { kind: 'delete-rule', number: 2, snapshot: ctx.rules[1].raw },
    { kind: 'default-policy', policy: 'deny', direction: 'incoming' },
  ];
  for (const request of requests) {
    const plan = core.buildPlan(request, ctx);
    for (const step of plan.steps) {
      for (const arg of step.argv) assert.ok(!/[;|&$`\\<>\n]/.test(arg), arg);
      assert.ok(step.preview.startsWith('pkexec ufw '));
    }
  }
});

test('presets build the expected multi-step plans', () => {
  const ctx = { active: true, rules: [] };
  const byId = Object.fromEntries(core.PRESETS.map(p => [p.id, core.buildPlan(p.request, ctx)]));
  assert.equal(byId.ssh.steps.length, 1);
  assert.deepEqual(byId.ssh.steps[0].argv.slice(0, 2), ['allow', '22/tcp']);
  assert.deepEqual(byId['ssh-limit'].steps[0].argv.slice(0, 2), ['limit', '22/tcp']);
  assert.equal(byId.web.steps.length, 2);
  assert.equal(byId.samba.steps.length, 4);
  assert.deepEqual(byId.print.steps[0].argv.slice(0, 2), ['allow', '631/tcp']);
});

test('delete plan checks snapshot and SSH exposure', () => {
  const rules = core.parseUfwStatus(ACTIVE).rules;
  const plan = core.buildPlan({ kind: 'delete-rule', number: 2, snapshot: rules[1].raw },
    { active: true, rules, rulesKnown: true });
  assert.deepEqual(plan.steps[0].argv, ['--force', 'delete', '2']);
  assert.match(plan.effect, /80\/tcp/);
  const sshPlan = core.buildPlan({ kind: 'delete-rule', number: 1, snapshot: rules[0].raw },
    { active: true, rules, rulesKnown: true });
  assert.equal(sshPlan.risk, 'high');
  assert.throws(() => core.buildPlan({ kind: 'delete-rule', number: 2, snapshot: 'changed' },
    { active: true, rules, rulesKnown: true }), /changed/);
  assert.throws(() => core.buildPlan({ kind: 'delete-rule', number: 99 },
    { active: true, rules, rulesKnown: true }), /no longer exists/);
});

test('default policy plans warn on dangerous choices', () => {
  const rules = core.parseUfwStatus(ACTIVE).rules;
  const allowIn = core.buildPlan({ kind: 'default-policy', policy: 'allow', direction: 'incoming' },
    { active: true, rules });
  assert.equal(allowIn.risk, 'high');
  assert.deepEqual(allowIn.steps[0].argv, ['default', 'allow', 'incoming']);
  const denyOut = core.buildPlan({ kind: 'default-policy', policy: 'deny', direction: 'outgoing' },
    { active: true, rules });
  assert.equal(denyOut.risk, 'high');
  const denyInNoSsh = core.buildPlan({ kind: 'default-policy', policy: 'deny', direction: 'incoming' },
    { active: true, rules: core.parseUfwStatus(ACTIVE_NO_SSH).rules });
  assert.ok(denyInNoSsh.warnings.some(w => w.includes('SSH')));
});

/* ---------- plan tokens ---------- */

test('plan tokens are single-use, expiring, and cancellable', () => {
  let now = 1_000_000;
  const store = new core.PlanStore({ ttlMs: 120000, now: () => now });
  const { planId, expiresAt } = store.create({ title: 'x' });
  assert.equal(expiresAt, now + 120000);
  assert.equal(store.consume(planId).title, 'x');
  assert.throws(() => store.consume(planId), /no longer valid/); // replay blocked

  const second = store.create({ title: 'y' });
  now += 120001;
  assert.throws(() => store.consume(second.planId), /expired/);

  const third = store.create({ title: 'z' });
  assert.equal(store.cancel(third.planId), true);
  assert.throws(() => store.consume(third.planId), /no longer valid/);
  assert.equal(store.cancel('nonexistent'), false);
  assert.throws(() => store.consume(''), /no longer valid/);
  assert.throws(() => store.consume(null), /no longer valid/);
});

test('plan tokens are unique and unguessable length', () => {
  const store = new core.PlanStore();
  const ids = new Set(Array.from({ length: 200 }, () => store.create({}).planId));
  assert.equal(ids.size, 200);
  for (const id of ids) assert.match(id, /^[0-9a-f]{48}$/);
});

/* ---------- filter and report ---------- */

test('rule filtering by query, action, and direction', () => {
  const rules = core.parseUfwStatus(ACTIVE).rules;
  assert.equal(core.filterRules(rules, { query: '443' }).length, 1);
  assert.equal(core.filterRules(rules, { query: 'ssh' }).length, 2);
  assert.equal(core.filterRules(rules, { action: 'deny' }).length, 1);
  assert.equal(core.filterRules(rules, { direction: 'out' }).length, 1);
  assert.equal(core.filterRules(rules, { query: 'anywhere', action: 'allow' }).length, 5);
  assert.equal(core.filterRules(rules, {}).length, 8);
  assert.equal(core.filterRules(null, { query: 'x' }).length, 0);
});

test('report contains status, rules, listening ports, and ownership', () => {
  const report = core.buildReport({
    generatedAt: new Date('2026-12-16T10:00:00Z'),
    hostname: 'testbox',
    status: core.parseUfwStatus(ACTIVE),
    listening: core.parseListening('tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'),
    profiles: [{ name: 'OpenSSH', ports: '22/tcp' }],
  });
  assert.match(report, /FirewallForge rules report/);
  assert.match(report, /12\/16\/2026/);
  assert.match(report, /Firewall status: active/);
  assert.match(report, /\[1\] 22\/tcp/);
  assert.match(report, /TCP 0\.0\.0\.0:22/);
  assert.match(report, /A\.R\.J/);
  assert.match(report, /github\.com\/ARJ-CODEX\/firewallforge/);
  const missing = core.buildReport({ status: { available: false }, listening: [] });
  assert.match(missing, /UFW was not found/);
});

/* ---------- self bug-hunt 2026-12-25 regressions ---------- */

test('outgoing restricted rule restricts the destination, not the source', () => {
  const plan = core.buildPlan(
    { kind: 'rule', action: 'deny', direction: 'out', port: '443', protocol: 'tcp', from: '203.0.113.0/24' },
    { active: true, rules: [] });
  assert.deepEqual(plan.steps[0].argv,
    ['deny', 'out', 'from', 'any', 'to', '203.0.113.0/24', 'port', '443', 'proto', 'tcp']);
  assert.match(plan.effect, /only to 203\.0\.113\.0\/24/);
});

test('SSH exposure sees multiport, range, and profile-port rules', () => {
  for (const to of ['22,443/tcp', '20:25/tcp', '22/tcp (v6)', 'OpenSSH']) {
    assert.equal(core.sshExposure([{ direction: 'in', action: 'allow', to }]), true, to);
  }
  for (const to of ['2222/tcp', '22/udp', '443/tcp']) {
    assert.equal(core.sshExposure([{ direction: 'in', action: 'allow', to }]), false, to);
  }
  assert.equal(core.sshExposure(
    [{ direction: 'in', action: 'limit', to: 'CustomSsh' }],
    { CustomSsh: '22/tcp' }), true);
  const rules = core.parseUfwStatus(
    'Status: active\n[ 1] 22,443/tcp                 ALLOW IN    Anywhere\n').rules;
  const del = core.buildPlan({ kind: 'delete-rule', number: 1, snapshot: rules[0].raw },
    { active: true, rules, rulesKnown: true, rulesNumbered: true });
  assert.equal(del.risk, 'high');
  const denyProfile = core.buildPlan(
    { kind: 'rule', action: 'deny', direction: 'in', profile: 'CustomSsh' },
    { active: true, rules: [], knownProfiles: ['CustomSsh'],
      profilePorts: { CustomSsh: '22/tcp' } });
  assert.equal(denyProfile.risk, 'high');
});

test('forwarded (FWD) rules are parsed, not silently dropped', () => {
  const rules = core.parseUfwRules(
    '[ 1] 80/tcp                     ALLOW FWD   Anywhere\n' +
    '[ 2] 22/tcp                     ALLOW IN    Anywhere\n');
  assert.equal(rules.length, 2);
  assert.equal(rules[0].direction, 'fwd');
  assert.equal(core.filterRules(rules, { direction: 'fwd' }).length, 1);
});

test('delete requires a snapshot and truly numbered rules', () => {
  const rules = core.parseUfwStatus(ACTIVE).rules;
  assert.throws(() => core.buildPlan({ kind: 'delete-rule', number: 2 },
    { active: true, rules, rulesKnown: true, rulesNumbered: true }), /select the rule again/);
  assert.throws(() => core.buildPlan(
    { kind: 'delete-rule', number: 2, snapshot: rules[1].raw },
    { active: true, rules, rulesKnown: true, rulesNumbered: false }), /numbered rule list/);
});

test('profile rules reject a combined port or protocol', () => {
  const ctx = { active: true, rules: [], knownProfiles: ['OpenSSH'] };
  assert.throws(() => core.buildPlan(
    { kind: 'rule', action: 'allow', profile: 'OpenSSH', port: '22' }, ctx), /cannot be combined/);
  assert.throws(() => core.buildPlan(
    { kind: 'rule', action: 'allow', profile: 'OpenSSH', protocol: 'tcp' }, ctx), /cannot be combined/);
});

test('plan store is bounded and evicts the oldest plan', () => {
  const store = new core.PlanStore();
  const first = store.create({ title: 'first' });
  for (let i = 0; i < 100; i++) store.create({ title: String(i) });
  assert.ok(store.size <= 32);
  assert.throws(() => store.consume(first.planId), /no longer valid/);
});

test('report for an unreadable status is explicitly incomplete', () => {
  const report = core.buildReport({
    status: { available: true, status: 'needs-admin', defaults: {}, rules: [] },
    listening: [],
  });
  assert.match(report, /INCOMPLETE/);
  assert.doesNotMatch(report, /\(no rules\)/);
});

test('atomic report write replaces, keeps 0600, never follows a symlink', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ff-atomic-'));
  const target = path.join(dir, 'report.txt');
  fs.writeFileSync(target, 'old report');
  await core.atomicWriteFile(target, 'new report');
  assert.equal(fs.readFileSync(target, 'utf8'), 'new report');
  assert.equal(fs.statSync(target).mode & 0o777, 0o600);
  // Symlink target: the link itself is replaced, its victim untouched.
  const victim = path.join(dir, 'victim.txt');
  fs.writeFileSync(victim, 'victim');
  const link = path.join(dir, 'link.txt');
  fs.symlinkSync(victim, link);
  await core.atomicWriteFile(link, 'via link path');
  assert.equal(fs.readFileSync(victim, 'utf8'), 'victim');
  assert.equal(fs.lstatSync(link).isSymbolicLink(), false);
  assert.equal(fs.readFileSync(link, 'utf8'), 'via link path');
  // Failure (target is a directory) preserves it and cleans the temp file.
  const sub = path.join(dir, 'subdir');
  fs.mkdirSync(sub);
  await assert.rejects(core.atomicWriteFile(sub, 'nope'));
  assert.ok(fs.statSync(sub).isDirectory());
  assert.deepEqual(fs.readdirSync(dir).filter(f => f.endsWith('.tmp')), []);
});
