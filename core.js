'use strict';
/* FirewallForge core logic by A.R.J.
   Pure, testable functions: strict validation, UFW/ss output parsing,
   plan building (exact argv + plain-English effect + warnings),
   single-use expiring plan tokens, filtering, and report export.
   Nothing in this file executes commands. */
const net = require('net');
const fsp = require('fs/promises');
const path = require('path');

const ACTIONS = ['allow', 'deny', 'reject', 'limit'];
const DIRECTIONS = ['in', 'out'];
const PROTOCOLS = ['tcp', 'udp', 'any'];
const POLICIES = ['allow', 'deny', 'reject'];
const PLAN_TTL_MS = 2 * 60 * 1000;
const MAX_RULES = 5000;
const MAX_TEXT = 400;

function cleanText(value, max = MAX_TEXT) {
  // Strip control characters (including escape sequences) from tool output.
  return String(value == null ? '' : value)
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

/* ---------------- Validation (fail closed) ---------------- */

function validatePort(value) {
  if (typeof value === 'number') {
    return Number.isInteger(value) && value >= 1 && value <= 65535 ? value : null;
  }
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (!/^\d{1,5}$/.test(text)) return null; // rejects signs, spaces, shell text
  const port = Number(text);
  return port >= 1 && port <= 65535 ? port : null;
}

function validatePortSpec(value) {
  // A single port ("22") or an inclusive range ("8000:8010").
  if (typeof value === 'number') {
    const p = validatePort(value);
    return p ? { text: String(p), start: p, end: p } : null;
  }
  if (typeof value !== 'string') return null;
  const text = value.trim();
  const range = text.match(/^(\d{1,5}):(\d{1,5})$/);
  if (range) {
    const start = validatePort(range[1]);
    const end = validatePort(range[2]);
    if (!start || !end || end <= start || end - start > 10000) return null;
    return { text: `${start}:${end}`, start, end };
  }
  const p = validatePort(text);
  return p ? { text: String(p), start: p, end: p } : null;
}

function validateProtocol(value) {
  const p = String(value == null ? 'any' : value).toLowerCase();
  return PROTOCOLS.includes(p) ? p : null;
}

function validateIpOrCidr(value) {
  if (value == null || value === '' || value === 'any') return { text: null };
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (text.length > 64 || /[\s;|&$`\\'"<>(){}\[\]!]/.test(text)) return null;
  const slash = text.lastIndexOf('/');
  let ip = text;
  let prefix = null;
  if (slash !== -1) {
    ip = text.slice(0, slash);
    const prefixText = text.slice(slash + 1);
    if (!/^\d{1,3}$/.test(prefixText)) return null;
    prefix = Number(prefixText);
  }
  const version = net.isIP(ip);
  if (!version) return null;
  if (version === 4) {
    // Reject leading-zero octets that some parsers read as octal.
    for (const octet of ip.split('.')) {
      if (octet.length > 1 && octet.startsWith('0')) return null;
    }
    if (prefix !== null && (prefix < 0 || prefix > 32)) return null;
  } else if (prefix !== null && (prefix < 0 || prefix > 128)) return null;
  return { text: prefix === null ? ip : `${ip}/${prefix}`, version };
}

const PROFILE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,63}$/;
function validateProfileName(value) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (!PROFILE_PATTERN.test(text)) return null;
  if (text.includes('..')) return null;
  return text;
}

function validateComment(value) {
  if (value == null || value === '') return { text: null };
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (text.length > 64 || !/^[A-Za-z0-9 .,_\-]+$/.test(text)) return null;
  return { text };
}

function validateRuleNumber(value) {
  const n = typeof value === 'string' && /^\d{1,6}$/.test(value.trim())
    ? Number(value.trim()) : value;
  return Number.isInteger(n) && n >= 1 && n <= MAX_RULES ? n : null;
}

/* ---------------- Parsing UFW output ---------------- */

function parseUfwStatus(text) {
  const raw = String(text || '');
  const result = {
    available: true, active: false, status: 'unknown',
    logging: null, defaults: { incoming: null, outgoing: null, routed: null },
    rules: [], error: null,
  };
  if (/must be root|permission denied|not authorized/i.test(raw)) {
    result.status = 'needs-admin';
    result.error = 'Reading firewall status needs administrator approval on this system.';
    return result;
  }
  const statusMatch = raw.match(/^Status:\s*(active|inactive)/im);
  if (!statusMatch) {
    result.status = 'unknown';
    result.error = 'The firewall status could not be read.';
    return result;
  }
  result.active = statusMatch[1].toLowerCase() === 'active';
  result.status = result.active ? 'active' : 'inactive';
  const logging = raw.match(/^Logging:\s*(.+)$/im);
  if (logging) result.logging = cleanText(logging[1], 60);
  const defaults = raw.match(/^Default:\s*(.+)$/im);
  if (defaults) {
    for (const part of defaults[1].split(',')) {
      const m = part.trim().match(/^(allow|deny|reject|disabled)\s*\((incoming|outgoing|routed)\)$/i);
      if (m) result.defaults[m[2].toLowerCase()] = m[1].toLowerCase();
    }
  }
  result.rules = parseUfwRules(raw);
  return result;
}

function parseUfwRules(text) {
  const rules = [];
  const lines = String(text || '').split('\n').slice(0, MAX_RULES + 200);
  for (const line of lines) {
    if (rules.length >= MAX_RULES) break;
    // Numbered: "[ 1] 22/tcp   ALLOW IN   Anywhere"
    // Plain:    "22/tcp   ALLOW IN   Anywhere   # comment"
    const m = line.match(/^\s*(?:\[\s*(\d{1,6})\]\s*)?(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)\s{2,}(.+?)\s*$/i);
    if (!m) continue;
    const to = cleanText(m[2], 120);
    if (!to || /^-+$/.test(to) || /^to$/i.test(to)) continue;
    let from = cleanText(m[5], 160);
    let comment = null;
    const hash = from.indexOf('#');
    if (hash !== -1) {
      comment = cleanText(from.slice(hash + 1), 120) || null;
      from = cleanText(from.slice(0, hash), 120);
    }
    rules.push({
      number: m[1] ? Number(m[1]) : rules.length + 1,
      numbered: Boolean(m[1]),
      to,
      action: m[3].toLowerCase(),
      direction: m[4].toLowerCase(),
      from,
      comment,
      raw: cleanText(line, 300),
    });
  }
  return rules;
}

function parseAppProfiles(text) {
  // /etc/ufw/applications.d/* INI-style profile definitions.
  const profiles = [];
  let current = null;
  for (const rawLine of String(text || '').split('\n').slice(0, 4000)) {
    const line = rawLine.trim();
    const head = line.match(/^\[([^\]]{1,64})\]$/);
    if (head) {
      const name = validateProfileName(head[1]);
      current = name ? { name, title: '', description: '', ports: '' } : null;
      if (current) profiles.push(current);
      continue;
    }
    if (!current) continue;
    const kv = line.match(/^(title|description|ports)\s*=\s*(.+)$/i);
    if (kv) current[kv[1].toLowerCase()] = cleanText(kv[2], 200);
  }
  return profiles.slice(0, 300);
}

function parseAppList(text) {
  const names = [];
  for (const line of String(text || '').split('\n')) {
    const name = validateProfileName(line);
    if (name && !/^available applications:?$/i.test(name)) names.push(name);
  }
  return [...new Set(names)].slice(0, 300);
}

/* ---------------- Parsing listening sockets (ss) ---------------- */

const WELL_KNOWN = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP mail', 53: 'DNS',
  67: 'DHCP', 68: 'DHCP', 80: 'HTTP web', 110: 'POP3 mail',
  111: 'RPC', 123: 'NTP time', 135: 'RPC', 137: 'NetBIOS name',
  138: 'NetBIOS datagram', 139: 'SMB file sharing', 143: 'IMAP mail',
  161: 'SNMP', 389: 'LDAP', 443: 'HTTPS web', 445: 'SMB file sharing',
  465: 'SMTP mail (TLS)', 514: 'Syslog', 587: 'SMTP submission',
  631: 'Printing (IPP)', 993: 'IMAP mail (TLS)', 995: 'POP3 mail (TLS)',
  1194: 'VPN', 1723: 'VPN', 2049: 'NFS file sharing', 3306: 'Database',
  3389: 'Remote desktop', 5060: 'SIP voice', 5432: 'Database',
  5900: 'Remote desktop (VNC)', 6379: 'Database cache', 8080: 'HTTP web (alternate)',
  8443: 'HTTPS web (alternate)', 27017: 'Database',
};

function parseListening(text) {
  const rows = [];
  for (const line of String(text || '').split('\n').slice(0, 4000)) {
    const m = line.match(/^(tcp|udp)\s+\S+\s+\d+\s+\d+\s+(\S+)\s+\S+(?:\s+users:\(\("([^"]{1,80})".*)?$/i);
    if (!m) continue;
    const local = m[2];
    const portMatch = local.match(/:(\d{1,5})$/);
    if (!portMatch) continue;
    const port = validatePort(portMatch[1]);
    if (!port) continue;
    let address = local.slice(0, local.length - portMatch[0].length);
    address = address.replace(/^\[|\]$/g, '').replace(/%.*$/, '');
    const loopback = address === '127.0.0.1' || address.startsWith('127.') || address === '::1';
    const allInterfaces = address === '0.0.0.0' || address === '::' || address === '*';
    rows.push({
      protocol: m[1].toLowerCase(),
      address: cleanText(address, 64),
      port,
      process: m[3] ? cleanText(m[3], 80) : '',
      service: WELL_KNOWN[port] || '',
      exposure: loopback ? 'This computer only' : allInterfaces ? 'All network interfaces' : 'One network interface',
      loopback,
    });
    if (rows.length >= 1000) break;
  }
  return rows.sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol));
}

/* ---------------- Presets ---------------- */

const PRESETS = [
  {
    id: 'ssh', title: 'SSH remote access', risk: 'medium',
    description: 'Allow incoming SSH (port 22, TCP) so you can sign in to this computer from another device.',
    request: { kind: 'rule', action: 'allow', direction: 'in', port: '22', protocol: 'tcp', comment: 'FirewallForge SSH preset' },
  },
  {
    id: 'ssh-limit', title: 'SSH with rate limiting', risk: 'low',
    description: 'Allow incoming SSH (port 22, TCP) but limit repeated connection attempts, which slows password guessing.',
    request: { kind: 'rule', action: 'limit', direction: 'in', port: '22', protocol: 'tcp', comment: 'FirewallForge SSH limit preset' },
  },
  {
    id: 'web', title: 'Web server (HTTP and HTTPS)', risk: 'medium',
    description: 'Allow incoming HTTP (port 80, TCP) and HTTPS (port 443, TCP) for a website hosted on this computer.',
    request: { kind: 'multi-rule', rules: [
      { action: 'allow', direction: 'in', port: '80', protocol: 'tcp', comment: 'FirewallForge HTTP preset' },
      { action: 'allow', direction: 'in', port: '443', protocol: 'tcp', comment: 'FirewallForge HTTPS preset' },
    ] },
  },
  {
    id: 'samba', title: 'File sharing (Samba/SMB)', risk: 'high',
    description: 'Allow incoming file sharing ports (137 and 138 UDP, 139 and 445 TCP). Only use this on a network you trust.',
    request: { kind: 'multi-rule', rules: [
      { action: 'allow', direction: 'in', port: '137', protocol: 'udp', comment: 'FirewallForge file sharing preset' },
      { action: 'allow', direction: 'in', port: '138', protocol: 'udp', comment: 'FirewallForge file sharing preset' },
      { action: 'allow', direction: 'in', port: '139', protocol: 'tcp', comment: 'FirewallForge file sharing preset' },
      { action: 'allow', direction: 'in', port: '445', protocol: 'tcp', comment: 'FirewallForge file sharing preset' },
    ] },
  },
  {
    id: 'print', title: 'Printing (IPP)', risk: 'medium',
    description: 'Allow incoming printing (port 631, TCP) so other devices can use a printer shared by this computer.',
    request: { kind: 'rule', action: 'allow', direction: 'in', port: '631', protocol: 'tcp', comment: 'FirewallForge printing preset' },
  },
];

/* ---------------- Plan building ---------------- */

function shellPreview(argv) {
  // Display-only quoting. Execution always uses an argv array, never a shell.
  return argv.map(a => (/^[A-Za-z0-9_@%+=:,.\/-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`)).join(' ');
}

function ruleArgv(rule) {
  const argv = [rule.action];
  if (rule.direction === 'out') argv.push('out');
  if (rule.profile) {
    argv.push(rule.profile);
  } else if (rule.from) {
    // Incoming restricts the source; outgoing restricts the destination.
    // Using 'from' for an outgoing rule would match the local source
    // address instead of the remote address the user chose.
    if (rule.direction === 'out') argv.push('from', 'any', 'to', rule.from, 'port', rule.portSpec.text);
    else argv.push('from', rule.from, 'to', 'any', 'port', rule.portSpec.text);
    if (rule.protocol !== 'any') argv.push('proto', rule.protocol);
  } else {
    argv.push(rule.protocol === 'any' ? rule.portSpec.text : `${rule.portSpec.text}/${rule.protocol}`);
  }
  if (rule.comment) argv.push('comment', rule.comment);
  return argv;
}

function describeRule(rule) {
  const target = rule.profile
    ? `the "${rule.profile}" application profile`
    : `port ${rule.portSpec.text}${rule.protocol === 'any' ? ' (TCP and UDP)' : ` (${rule.protocol.toUpperCase()})`}`;
  const verb = { allow: 'Allow', deny: 'Deny', reject: 'Reject', limit: 'Allow with rate limiting' }[rule.action];
  const flow = rule.direction === 'in' ? 'incoming connections to' : 'outgoing connections from this computer to';
  const source = rule.from ? `, only ${rule.direction === 'in' ? 'from' : 'to'} ${rule.from}` : '';
  return `${verb} ${flow} ${target}${source}.`;
}

function normalizeRule(input, knownProfiles) {
  if (!input || typeof input !== 'object') throw new Error('Invalid rule request.');
  const action = String(input.action || '').toLowerCase();
  if (!ACTIONS.includes(action)) throw new Error('Choose allow, deny, reject, or limit.');
  const direction = String(input.direction || 'in').toLowerCase();
  if (!DIRECTIONS.includes(direction)) throw new Error('Direction must be incoming or outgoing.');
  const comment = validateComment(input.comment);
  if (!comment) throw new Error('Comments may use letters, numbers, spaces, and . , _ - only (64 characters maximum).');
  if (input.profile) {
    const profile = validateProfileName(String(input.profile));
    if (!profile) throw new Error('That application profile name is not valid.');
    if (Array.isArray(knownProfiles) && knownProfiles.length && !knownProfiles.includes(profile)) {
      throw new Error('That application profile is not installed on this system.');
    }
    if (input.from) throw new Error('A source address cannot be combined with an application profile here.');
    if (input.port || input.protocol) throw new Error('A port cannot be combined with an application profile here.');
    return { action, direction, profile, comment: comment.text };
  }
  const portSpec = validatePortSpec(input.port);
  if (!portSpec) throw new Error('Enter a port from 1 to 65535, or a range such as 8000:8010.');
  const protocol = validateProtocol(input.protocol);
  if (!protocol) throw new Error('Protocol must be TCP, UDP, or both.');
  if (portSpec.start !== portSpec.end && protocol === 'any') {
    throw new Error('A port range needs a specific protocol (TCP or UDP).');
  }
  const from = validateIpOrCidr(input.from);
  if (!from) throw new Error('Enter a valid IP address or network, such as 192.168.1.0/24.');
  return { action, direction, portSpec, protocol, from: from.text, comment: comment.text };
}

/* Does a UFW target/ports spec (e.g. "22,443/tcp", "20:25/tcp",
   "137,138/udp|139,445/tcp", "22/tcp (v6)") include TCP port 22?
   A plain regex missed multiport and range rules, which hid SSH
   lockout warnings when such a rule was deleted. */
function specIncludesSsh(spec) {
  for (const part of String(spec || '').split('|')) {
    const token = part.trim().split(/\s+/)[0].replace(/\(v6\)$/i, '');
    const slash = token.lastIndexOf('/');
    const ports = slash === -1 ? token : token.slice(0, slash);
    const proto = slash === -1 ? '' : token.slice(slash + 1).toLowerCase();
    if (proto && proto !== 'tcp') continue;
    for (const piece of ports.split(',')) {
      const range = piece.match(/^(\d{1,5}):(\d{1,5})$/);
      if (range) {
        if (Number(range[1]) <= 22 && Number(range[2]) >= 22) return true;
      } else if (piece === '22') return true;
    }
  }
  return false;
}

function sshExposure(rules, profilePorts) {
  return (rules || []).some(r => {
    if (r.direction !== 'in' || (r.action !== 'allow' && r.action !== 'limit')) return false;
    if (specIncludesSsh(r.to) || /openssh/i.test(r.to)) return true;
    const ports = profilePorts && profilePorts[r.to];
    return Boolean(ports && specIncludesSsh(ports));
  });
}

function touchesSsh(rule, profilePorts) {
  if (rule.profile) {
    if (/openssh/i.test(rule.profile)) return true;
    const ports = profilePorts && profilePorts[rule.profile];
    return Boolean(ports && specIncludesSsh(ports));
  }
  return rule.portSpec && rule.portSpec.start <= 22 && rule.portSpec.end >= 22
    && (rule.protocol === 'tcp' || rule.protocol === 'any');
}

/**
 * Build a reviewable plan. context: { active, rules, knownProfiles }
 * Returns { kind, title, effect, steps: [{argv, preview}], warnings,
 *           risk: 'low'|'medium'|'high', requiresExtra }
 */
function buildPlan(request, context = {}) {
  if (!request || typeof request !== 'object') throw new Error('Invalid plan request.');
  const rules = Array.isArray(context.rules) ? context.rules : [];
  const warnings = [];
  let steps = [];
  let title = '';
  let effect = '';
  let risk = 'low';

  const addStep = argv => steps.push({ argv, preview: shellPreview(['pkexec', 'ufw', ...argv]) });

  switch (request.kind) {
    case 'enable': {
      title = 'Turn the firewall on';
      effect = 'The firewall becomes active immediately and starts enforcing the current rules and default policies. '
        + 'Connections that no rule allows will be blocked according to the default incoming policy.';
      risk = 'high';
      if (!sshExposure(rules, context.profilePorts)) {
        warnings.push('No rule currently allows SSH (port 22). If you manage this computer remotely over SSH, '
          + 'turning the firewall on can lock you out. Allow SSH first, or make sure you have physical access.');
      }
      warnings.push('If you are connected remotely, keep this session open and test a new connection before disconnecting.');
      addStep(['--force', 'enable']);
      break;
    }
    case 'disable': {
      title = 'Turn the firewall off';
      effect = 'The firewall stops filtering traffic immediately. Rules are kept, but they are not enforced '
        + 'until the firewall is turned on again.';
      risk = 'high';
      warnings.push('While the firewall is off, every listening service on this computer is reachable from the network.');
      addStep(['disable']);
      break;
    }
    case 'rule':
    case 'multi-rule': {
      const inputs = request.kind === 'rule' ? [request] : request.rules;
      if (!Array.isArray(inputs) || !inputs.length || inputs.length > 8) {
        throw new Error('A plan may contain between 1 and 8 rules.');
      }
      const normalized = inputs.map(r => normalizeRule(r, context.knownProfiles));
      title = normalized.length === 1 ? 'Add one firewall rule' : `Add ${normalized.length} firewall rules`;
      effect = normalized.map(describeRule).join(' ')
        + (context.active === false
          ? ' The firewall is currently off, so the rule is stored and takes effect when the firewall is turned on.'
          : ' The rule takes effect immediately.');
      for (const rule of normalized) {
        if (rule.action === 'allow' && rule.direction === 'in' && !rule.from) {
          risk = risk === 'high' ? 'high' : 'medium';
          warnings.push('This opens a port to every device that can reach this computer. '
            + 'Restrict it to a trusted network address if possible.');
        }
        if ((rule.action === 'deny' || rule.action === 'reject') && rule.direction === 'in' && touchesSsh(rule, context.profilePorts)) {
          risk = 'high';
          warnings.push('This blocks SSH (port 22). If you manage this computer remotely over SSH, '
            + 'you can lock yourself out. Make sure you have physical access or another way in.');
        }
        if (rule.action === 'deny' && rule.direction === 'out') {
          risk = risk === 'high' ? 'high' : 'medium';
          warnings.push('Blocking outgoing traffic can break applications that depend on this port.');
        }
        addStep(ruleArgv(rule));
      }
      break;
    }
    case 'delete-rule': {
      const number = validateRuleNumber(request.number);
      if (!number) throw new Error('That rule number is not valid.');
      const snapshot = cleanText(request.snapshot || '', 300);
      const current = rules.find(r => r.number === number);
      if (context.rulesKnown && context.rulesNumbered === false) {
        throw new Error('The numbered rule list could not be read, so deleting by number is unsafe. Refresh the status first.');
      }
      if (context.rulesKnown && !current) {
        throw new Error('That rule no longer exists. Refresh the rule list and try again.');
      }
      if (context.rulesKnown && !snapshot) {
        throw new Error('Refresh the rule list and select the rule again, so the exact rule can be checked.');
      }
      if (current && snapshot && current.raw !== snapshot) {
        throw new Error('The rule list changed since you selected this rule. Refresh and review again.');
      }
      title = `Delete rule ${number}`;
      effect = current
        ? `Rule ${number} (${current.to}, ${current.action} ${current.direction === 'fwd' ? 'forwarded' : current.direction}, from ${current.from}) is removed. `
          + 'Later rules move up one number. Traffic that only this rule allowed will fall back to the default policy.'
        : `Rule ${number} is removed. Later rules move up one number.`;
      risk = 'medium';
      if (current && sshExposure([current], context.profilePorts)) {
        risk = 'high';
        warnings.push('This rule allows SSH. Deleting it can lock out remote SSH access if no other rule allows port 22.');
      }
      addStep(['--force', 'delete', String(number)]);
      break;
    }
    case 'default-policy': {
      const policy = String(request.policy || '').toLowerCase();
      const direction = String(request.direction || '').toLowerCase();
      if (!POLICIES.includes(policy)) throw new Error('Default policy must be allow, deny, or reject.');
      if (!['incoming', 'outgoing'].includes(direction)) throw new Error('Direction must be incoming or outgoing.');
      title = `Set default ${direction} policy to ${policy}`;
      effect = `Traffic ${direction === 'incoming' ? 'arriving at' : 'leaving'} this computer that matches no rule will be `
        + `${policy === 'allow' ? 'allowed' : policy === 'deny' ? 'silently blocked' : 'blocked with a refusal reply'}. `
        + 'Existing rules are not changed.';
      if (direction === 'incoming' && policy === 'allow') {
        risk = 'high';
        warnings.push('Allowing all incoming traffic by default removes most of the protection the firewall provides.');
      }
      if (direction === 'incoming' && policy !== 'allow' && !sshExposure(rules)) {
        risk = 'high';
        warnings.push('No rule currently allows SSH (port 22). With this default, remote SSH access will be blocked.');
      }
      if (direction === 'outgoing' && policy !== 'allow') {
        risk = 'high';
        warnings.push('Blocking outgoing traffic by default can break web browsing, updates, and most applications.');
      }
      addStep(['default', policy, direction]);
      break;
    }
    default:
      throw new Error('Unknown plan type.');
  }

  return {
    kind: request.kind, title, effect, steps, warnings, risk,
    requiresExtra: risk === 'high',
  };
}

/* ---------------- Single-use expiring plan tokens ---------------- */

class PlanStore {
  constructor({ ttlMs = PLAN_TTL_MS, now = () => Date.now(), randomHex = null } = {}) {
    this.ttlMs = ttlMs;
    this.now = now;
    this.randomHex = randomHex;
    this.plans = new Map();
  }
  create(plan) {
    this.prune();
    // Bound the store: a renderer spamming plan creation must not grow
    // memory without limit inside the TTL window. Oldest plans (whose
    // review modal is no longer reachable) are evicted first.
    while (this.plans.size >= 32) {
      const oldest = this.plans.keys().next().value;
      if (oldest === undefined) break;
      this.plans.delete(oldest);
    }
    let id = null;
    for (let attempt = 0; attempt < 8 && id === null; attempt++) {
      const candidate = this.randomHex
        ? this.randomHex()
        : require('crypto').randomBytes(24).toString('hex');
      if (!this.plans.has(candidate)) id = candidate;
    }
    if (id === null) throw new Error('Could not create a plan token. Try again.');
    const expiresAt = this.now() + this.ttlMs;
    this.plans.set(id, { plan, expiresAt });
    return { planId: id, expiresAt };
  }
  // Consuming is destructive: a token works once, and only before expiry.
  consume(planId) {
    const entry = this.plans.get(String(planId || ''));
    this.plans.delete(String(planId || ''));
    if (!entry) throw new Error('This plan is no longer valid. Review the change again.');
    if (entry.expiresAt < this.now()) throw new Error('This plan expired. Review the change again.');
    return entry.plan;
  }
  cancel(planId) {
    return this.plans.delete(String(planId || ''));
  }
  prune() {
    const now = this.now();
    for (const [id, entry] of this.plans) if (entry.expiresAt < now) this.plans.delete(id);
  }
  get size() { return this.plans.size; }
}

/* ---------------- Filtering and reporting ---------------- */

function filterRules(rules, { query = '', action = 'all', direction = 'all' } = {}) {
  const q = String(query).trim().toLowerCase().slice(0, 120);
  return (rules || []).filter(r => {
    if (action !== 'all' && r.action !== action) return false;
    if (direction !== 'all' && r.direction !== direction) return false;
    if (!q) return true;
    return [r.number, r.to, r.action, r.direction, r.from, r.comment || '']
      .join(' ').toLowerCase().includes(q);
  });
}

function buildReport({ generatedAt, hostname, status, listening, profiles }) {
  const date = generatedAt instanceof Date ? generatedAt : new Date(generatedAt || Date.now());
  const lines = [];
  lines.push('FirewallForge rules report');
  lines.push(`Generated: ${date.toLocaleString('en-US', { timeZone: 'UTC' })} UTC`);
  lines.push(`Computer: ${cleanText(hostname || 'unknown', 120)}`);
  lines.push('Owner: A.R.J');
  lines.push('Project: https://github.com/ARJ-CODEX/firewallforge');
  lines.push('');
  if (!status || status.available === false) {
    lines.push('Firewall: UFW was not found on this system.');
  } else if (status.status === 'needs-admin' || status.status === 'unknown') {
    lines.push('Firewall status: could not be read (administrator approval may be required).');
    lines.push('This report is INCOMPLETE: rules and default policies are not included,');
    lines.push('which does not mean the firewall has no rules.');
  } else {
    lines.push(`Firewall status: ${status.status}`);
    if (status.logging) lines.push(`Logging: ${status.logging}`);
    const d = status.defaults || {};
    lines.push(`Default incoming: ${d.incoming || 'unknown'}`);
    lines.push(`Default outgoing: ${d.outgoing || 'unknown'}`);
    lines.push(`Default routed: ${d.routed || 'unknown'}`);
    lines.push('');
    lines.push(`Rules (${(status.rules || []).length}):`);
    if (!(status.rules || []).length) lines.push('  (no rules)');
    for (const r of status.rules || []) {
      lines.push(`  [${r.number}] ${r.to}  ${r.action.toUpperCase()} ${r.direction.toUpperCase()}  from ${r.from}`
        + (r.comment ? `  # ${r.comment}` : ''));
    }
  }
  lines.push('');
  lines.push(`Listening ports (${(listening || []).length}):`);
  if (!(listening || []).length) lines.push('  (none detected)');
  for (const row of listening || []) {
    lines.push(`  ${row.protocol.toUpperCase()} ${row.address}:${row.port}`
      + (row.service ? `  ${row.service}` : '')
      + (row.process ? `  (${row.process})` : '')
      + `  - ${row.exposure}`);
  }
  if (profiles && profiles.length) {
    lines.push('');
    lines.push(`Application profiles (${profiles.length}):`);
    for (const p of profiles) lines.push(`  ${p.name}${p.ports ? `  ports ${p.ports}` : ''}`);
  }
  lines.push('');
  lines.push('This report was generated locally. No data was sent anywhere.');
  return lines.join('\n') + '\n';
}

/* ---------------- Atomic file write (report export) ----------------
   Writing directly to the chosen path truncates an existing report
   before the new one is safely on disk: a crash or a full disk then
   destroys both. Write a private temp file in the same directory,
   fsync it, then rename over the target (rename replaces a symlink
   itself instead of following it). On any failure the previous file
   is untouched and the temp file is removed. */
async function atomicWriteFile(target, text) {
  const dir = path.dirname(target);
  const tmp = path.join(dir,
    `.firewallforge-${process.pid}-${require('crypto').randomBytes(8).toString('hex')}.tmp`);
  let handle = null;
  try {
    handle = await fsp.open(tmp, 'wx', 0o600);
    await handle.writeFile(text, 'utf8');
    await handle.sync();
    await handle.close();
    handle = null;
    await fsp.rename(tmp, target);
  } catch (e) {
    if (handle) { try { await handle.close(); } catch {} }
    try { await fsp.unlink(tmp); } catch {}
    throw e;
  }
  // Best-effort directory fsync so the rename itself survives a crash.
  try {
    const dirHandle = await fsp.open(dir, 'r');
    try { await dirHandle.sync(); } finally { await dirHandle.close(); }
  } catch {}
  return target;
}

module.exports = {
  ACTIONS, DIRECTIONS, PROTOCOLS, POLICIES, PLAN_TTL_MS, MAX_RULES, PRESETS,
  cleanText, validatePort, validatePortSpec, validateProtocol, validateIpOrCidr,
  validateProfileName, validateComment, validateRuleNumber,
  parseUfwStatus, parseUfwRules, parseAppProfiles, parseAppList, parseListening,
  buildPlan, normalizeRule, describeRule, shellPreview, sshExposure, touchesSsh,
  PlanStore, filterRules, buildReport, atomicWriteFile, specIncludesSsh,
};
