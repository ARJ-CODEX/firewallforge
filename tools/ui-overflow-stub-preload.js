'use strict';
/* FirewallForge overflow-audit stub by A.R.J. Hostile seeded data only:
   long unbroken hostnames, rule targets, comments, profile names and
   huge numbers. No system access. */
const { contextBridge } = require('electron');
const LONG = 'extremely-long-unbroken-hostile-label-that-must-never-overflow-its-frame-0123456789';
const overview = {
  status: {
    status: 'active', active: true, simulation: true, dryRun: false,
    hostname: LONG + '.example.invalid',
    logging: 'on (full) ' + LONG,
    defaults: { incoming: 'deny-' + LONG, outgoing: 'allow-' + LONG, routed: 'disabled' },
    pkexecInstalled: true, ufwInstalled: true,
    rules: [
      { number: 123456789, to: '22/tcp-' + LONG, action: 'allow', direction: 'in',
        from: '2001:0db8:85a3:0000:0000:8a2e:0370:7334/128-' + LONG,
        comment: LONG + ' ' + LONG, raw: 'rule-one' },
      { number: 987654321, to: LONG, action: 'deny', direction: 'out',
        from: 'Anywhere-' + LONG, comment: LONG, raw: 'rule-two' },
      { number: 555555555, to: '443/tcp', action: 'limit', direction: 'in',
        from: '192.168.100.0/24', comment: 'Normal comment', raw: 'rule-three' },
    ],
  },
  listening: [
    { port: 65535, protocol: 'tcp', address: '[2001:0db8:85a3::8a2e:370:7334%verylonginterfacename0]:65535',
      service: LONG, process: '/usr/libexec/' + LONG + '/daemon', loopback: false,
      exposure: 'Reachable-' + LONG },
    { port: 22, protocol: 'tcp', address: '0.0.0.0', service: 'ssh',
      process: 'sshd', loopback: false, exposure: 'Network' },
  ],
  profiles: [
    { name: LONG, title: LONG, description: LONG, ports: '8000:8010/tcp|' + LONG },
    { name: 'OpenSSH', title: 'Secure shell server', description: 'SSH', ports: '22/tcp' },
  ],
  presets: [
    { id: 'hostile', title: LONG, description: LONG + ' ' + LONG + ' ' + LONG,
      risk: 'high', request: { kind: 'preset', id: 'hostile' } },
    { id: 'ssh', title: 'Allow SSH', description: 'Permit secure shell access.',
      risk: 'medium', request: { kind: 'preset', id: 'ssh' } },
  ],
};
contextBridge.exposeInMainWorld('firewallForge', {
  reportExitState: () => {},
  overview: async () => overview,
  statusWithAdmin: async () => overview.status,
  planCreate: async () => ({
    planId: 'overflow-plan', expiresAt: Date.now() + 300000,
    title: 'Review this change: ' + LONG,
    effect: LONG + ' ' + LONG + ' ' + LONG,
    steps: [{ preview: 'pkexec /usr/sbin/ufw allow from 2001:0db8:85a3::8a2e:370:7334/128 ' +
      'to any port 65535 proto tcp comment ' + LONG }],
    warnings: [LONG + ' ' + LONG, 'Remote access may be interrupted.'],
    requiresExtra: true, risk: 'high', dryRun: false, simulation: true,
  }),
  planCancel: async () => ({ ok: true }),
  planExecute: async () => ({ ok: true, message: 'Simulated.' }),
  exportReport: async () => ({ ok: true, path: '/home/user/' + LONG + '/report.txt' }),
  openExternal: async () => ({ ok: true }),
});
