'use strict';
/* FirewallForge core logic. Owner: A.R.J.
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
const MAX_PLAN_STEPS = 64;
// Fresh6 M1/M2: a backup/profile can hold as many specs as the rule
// reading limit; restore/profile plans apply them in reviewed
// batches of MAX_PLAN_STEPS instead of refusing above 64 steps or
// making a >1000-rule backup unrestorable.
const MAX_IMPORT_RULES = MAX_RULES;
const MAX_SAVED_PROFILES = 20;
// Caps must agree with the 1 MB saved-profiles file limit in main.js:
// 20 profiles x 1000 maximum-size specs would serialize to ~5 MB and
// the file the app just wrote could never be loaded again. The total
// cap keeps even maximum-size specs inside the file limit.
const MAX_SAVED_PROFILE_SPECS_TOTAL = 3000;
const MAX_SAVED_PROFILES_BYTES = 1024 * 1024;
const MAX_LOG_ENTRIES = 5000;
// Fresh5 1.1 + Fresh6 M1: buildBackup records at most two skipped
// entries per listed rule (unsupported/duplicate summary plus a
// dropped comment; multiport duplicates are aggregated into one
// record, not one per expanded port) plus the truncation flags, so
// the restore validator must accept that many.
// Capping skipped at 500 made FirewallForge's own backup unrestorable
// on any system with more than 500 IPv6 companions/unsupported rules,
// and the export read-back then reported failure after writing it.
const MAX_BACKUP_SKIPPED = 2 * MAX_RULES + 2;
// Import size cap must also cover the largest backup buildBackup can
// write (MAX_IMPORT_RULES restorable specs plus MAX_BACKUP_SKIPPED records).
const MAX_BACKUP_BYTES = 8 * 1024 * 1024;
const TEMP_DURATIONS = [15, 60, 240, 1440, 10080]; // minutes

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
  for (const rawLine of String(text || '').split('\n').slice(0, 20000)) {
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
  return profiles.slice(0, 1000);
}

function parseAppList(text) {
  const names = [];
  for (const line of String(text || '').split('\n')) {
    const name = validateProfileName(line);
    if (name && !/^available applications:?$/i.test(name)) names.push(name);
  }
  return [...new Set(names)].slice(0, 1000);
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
  for (const line of String(text || '').split('\n').slice(0, 20000)) {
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
    if (!profile || /^anywhere\b/i.test(profile)) {
      throw new Error('That application profile name is not valid.');
    }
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
  if (action === 'limit' && protocol === 'udp') {
    throw new Error('Rate limiting (limit) works only for TCP connections, not UDP. '
      + 'Use allow or deny for UDP, or limit a single TCP port.');
  }
  if (action === 'limit' && portSpec.start !== portSpec.end) {
    throw new Error('Rate limiting (limit) works only for a single TCP port, not a port range.');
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
  let verify = null;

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
      verify = { type: 'specs', active: true };
      addStep(['--force', 'enable']);
      break;
    }
    case 'disable': {
      title = 'Turn the firewall off';
      effect = 'The firewall stops filtering traffic immediately. Rules are kept, but they are not enforced '
        + 'until the firewall is turned on again.';
      risk = 'high';
      warnings.push('While the firewall is off, every listening service on this computer is reachable from the network.');
      verify = { type: 'specs', active: false };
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
      let tempInfo = null;
      if (request.tempMinutes != null) {
        if (normalized.length !== 1) throw new Error('A temporary expiry can be set on one rule at a time.');
        tempInfo = applyTempComment(normalized[0].comment, request.tempMinutes, context.nowMs);
        normalized[0].comment = tempInfo.comment;
      }
      title = tempInfo ? 'Add one temporary firewall rule' : normalized.length === 1 ? 'Add one firewall rule' : `Add ${normalized.length} firewall rules`;
      effect = normalized.map(describeRule).join(' ')
        + (context.active === false
          ? ' The firewall is currently off, so the rule is stored and takes effect when the firewall is turned on.'
          : ' The rule takes effect immediately.');
      if (tempInfo) {
        effect += ` It is marked temporary until ${new Date(tempInfo.expiresAt).toISOString()} (UTC). `
          + 'When it expires, FirewallForge shows it for a deletion plan; deletion still needs your '
          + 'review and administrator approval and never happens silently. If the app is closed, the '
          + 'rule stays until you next open FirewallForge and approve its removal.';
        warnings.push('Temporary rules do not delete themselves without approval. Review the expired-rule prompt when it appears.');
      }
      // D1: UFW skips adding a rule that already exists (exit 0), so a
      // duplicate add verified by mere presence reported success while
      // changing nothing. Refuse duplicates within the plan and, when
      // the current list is known, against existing rules.
      const seenKeys = new Set();
      for (const n of normalized) {
        const key = specKey(n);
        if (seenKeys.has(key)) {
          throw new Error('This plan contains the same rule twice. UFW keeps only one copy, so remove the duplicate.');
        }
        seenKeys.add(key);
      }
      if (context.rulesKnown) {
        const existing = countKeys(rules);
        for (const n of normalized) {
          if (existing.get(specKey(n))) {
            throw new Error('That rule already exists, so UFW would skip adding it and nothing would change. Edit the existing rule instead.');
          }
        }
      }
      verify = { type: 'specs', present: normalized.map(n => specKey(n)),
        ...(context.rulesKnown ? { counts: Object.fromEntries(
          normalized.map(n => [specKey(n), 1])) } : {}),
        ...(tempInfo ? { commentsPresent: [tempInfo.comment] } : {}) };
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
      // B2: an unrestricted rule usually has an IPv6 companion entry.
      // Deleting only the numbered main rule leaves the companion
      // allowing the same traffic over IPv6 while verification (which
      // ignores v6 entries) reported success: fail-open. Include the
      // companion in the same reviewed plan, deleted first (highest
      // number first, so the lower number stays valid).
      const companions = current ? findV6Companions(rules, current) : [];
      const companion = companions[0] || null;
      title = `Delete rule ${number}`;
      effect = current
        ? `Rule ${number} (${current.to}, ${current.action} ${current.direction === 'fwd' ? 'forwarded' : current.direction}, from ${current.from}) is removed. `
          + (companions.length
            ? `Its IPv6 companion rule${companions.length > 1 ? 's' : ''} `
              + `${companions.map(c => c.number).join(', ')} (${companion.to}, from ${companion.from}) `
              + 'is removed in the same plan, first, so the same traffic is not left allowed over IPv6. '
            : '')
          + 'Later rules move up. Traffic that only this rule allowed will fall back to the default policy.'
        : `Rule ${number} is removed. Later rules move up one number.`;
      risk = 'medium';
      if (companion) {
        warnings.push('This rule has an IPv6 companion entry; both are deleted in this plan. '
          + 'Deleting only the main rule would leave the traffic allowed over IPv6.');
      }
      if (current && isV6Rule(current)) {
        warnings.push('This is the IPv6 companion entry only. Deleting it leaves the main '
          + 'rule in place, so the traffic stays allowed over IPv4.');
      }
      if (current && sshExposure([current], context.profilePorts)) {
        risk = 'high';
        warnings.push('This rule allows SSH. Deleting it can lock out remote SSH access if no other rule allows port 22.');
      }
      if (current) {
        // Identity verification works for every numbered delete, including
        // Anywhere-target and unsupported rules whose spec list is empty:
        // the exact listed rule (and each companion) must be gone.
        const identityCounts = {};
        const identityBefore = countRuleIdentities(rules);
        for (const gone of [current, ...companions]) {
          const key = ruleIdentityKey(gone);
          identityCounts[key] = Math.max(0,
            (identityCounts[key] != null ? identityCounts[key]
              : (identityBefore.get(key) || 0)) - 1);
        }
        verify = { type: 'specs', identityCounts };
        const cur = ruleToSpecs(current);
        if (cur.specs.length) {
          // Verify every expanded spec (multiport rules included, B8),
          // not only single-spec rules.
          const before = countKeys(rules);
          const counts = {};
          for (const spec of cur.specs) {
            const key = specKey(normalizeRule(spec, null));
            counts[key] = Math.max(0, (counts[key] != null ? counts[key] : (before.get(key) || 0)) - 1);
          }
          verify.counts = counts;
          if (companions.length) {
            const v6Before = countV6Keys(rules);
            const v6Counts = {};
            for (const spec of cur.specs) {
              const key = specKey(normalizeRule(spec, null));
              if (v6Before.get(key)) {
                v6Counts[key] = Math.max(0, v6Before.get(key) - companions.length);
              }
            }
            if (Object.keys(v6Counts).length) verify.v6Counts = v6Counts;
          }
        }
      }
      const deleteNumbers = [number, ...companions.map(c => c.number)]
        .sort((a, b) => b - a);
      for (const num of deleteNumbers) addStep(['--force', 'delete', String(num)]);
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
      verify = { type: 'specs', defaults: { [direction]: policy } };
      addStep(['default', policy, direction]);
      break;
    }

    case 'edit-rule':
    case 'reorder-rule':
    case 'restore-backup':
    case 'profile-switch': {
      const built = buildAdvancedPlan(request, context, addStep);
      title = built.title; effect = built.effect; warnings.push(...built.warnings);
      risk = built.risk; verify = built.verify;
      break;
    }
    default:
      throw new Error('Unknown plan type.');
  }

  if (!steps.length) throw new Error('This plan contains no steps.');
  if (steps.length > MAX_PLAN_STEPS) {
    const base = `This plan needs ${steps.length} steps, above the safety limit of ${MAX_PLAN_STEPS}. `;
    throw new Error(base + 'Split it into smaller changes and review each one.');
  }
  if (steps.length > 1) {
    warnings.push('All steps run in order after one administrator approval. '
      + 'If a step fails, later steps do not run and earlier steps remain in effect; '
      + 'FirewallForge reports exactly how many were applied.');
  }
  return {
    kind: request.kind, title, effect, steps, warnings, risk, verify,
    requiresExtra: risk === 'high',
    // Snapshot of the state this plan was reviewed against. Execution
    // re-reads the status and refuses if it no longer matches, so a
    // numbered step can never act on a rule list that changed after
    // review (stale-plan execution).
    guard: planGuard({ active: context.active, defaults: context.defaults, rules }),
  };
}

/* ---------------- Plan freshness guard ---------------- */

function planGuard(state) {
  const defaults = sanitizeDefaults(state && state.defaults);
  return {
    active: state && typeof state.active === 'boolean' ? state.active : null,
    defaults,
    rules: ((state && state.rules) || []).map(r =>
      [r.number, r.to, r.action, r.direction, r.from, r.comment || ''].join('|')),
  };
}
function checkPlanGuard(plan, status) {
  if (!plan || !plan.guard) return { checked: false, ok: true, problems: [] };
  if (!status || status.status === 'needs-admin' || status.status === 'unknown'
      || status.status === 'missing') {
    return { checked: false, ok: false,
      problems: ['the current firewall status could not be read'] };
  }
  const now = planGuard({ active: status.active, defaults: status.defaults,
    rules: status.rules || [] });
  const problems = [];
  if (plan.guard.active !== null && now.active !== plan.guard.active) {
    problems.push('the firewall was turned on or off');
  }
  if (JSON.stringify(now.defaults) !== JSON.stringify(plan.guard.defaults)) {
    problems.push('the default policies changed');
  }
  if (JSON.stringify(now.rules) !== JSON.stringify(plan.guard.rules)) {
    problems.push('the rule list changed');
  }
  return { checked: true, ok: problems.length === 0, problems };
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
  // Non-destructive look-up for the pre-execution freshness check.
  peek(planId) {
    const entry = this.plans.get(String(planId || ''));
    if (!entry) throw new Error('This plan is no longer valid. Review the change again.');
    if (entry.expiresAt < this.now()) {
      this.plans.delete(String(planId || ''));
      throw new Error('This plan expired. Review the change again.');
    }
    return entry.plan;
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

/* Honest protection label: an active firewall whose default incoming
   policy allows everything, or with an allow-all incoming rule, is not
   protecting anything, whatever Status: active says. */
function protectionState(status) {
  if (!status || status.status === 'missing') return { label: 'UNKNOWN', level: 'unknown', reason: 'UFW was not found.' };
  if (status.status === 'inactive') return { label: 'NOT PROTECTED', level: 'off', reason: 'The firewall is off.' };
  if (!status.active) return { label: 'UNKNOWN', level: 'unknown', reason: 'The firewall status could not be read.' };
  if (status.stale) return { label: 'CHECK STATUS', level: 'unknown', reason: 'Showing the last approved status; it may have changed.' };
  const defaults = status.defaults || {};
  if (defaults.incoming === 'allow') {
    return { label: 'NOT PROTECTED', level: 'off',
      reason: 'The default incoming policy allows all traffic that matches no rule.' };
  }
  const allowAll = (status.rules || []).some(r => r.action === 'allow'
    && r.direction === 'in' && /^anywhere(\s+\(v6\))?(\s+on\s+\S+)?$/i.test(String(r.from || ''))
    && (/^anywhere\b/i.test(String(r.to || ''))
      || /^1:65535(\/(tcp|udp))?(\s+\(v6\))?$/i.test(String(r.to || ''))));
  if (allowAll) {
    return { label: 'NOT PROTECTED', level: 'off',
      reason: 'An incoming rule allows all ports from anywhere.' };
  }
  if (!defaults.incoming) return { label: 'UNKNOWN', level: 'unknown', reason: 'The default incoming policy could not be read.' };
  return { label: 'PROTECTED', level: 'on', reason: 'The firewall is on and incoming traffic is blocked by default.' };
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
    const protection = protectionState(status);
    lines.push(`Protection: ${protection.label} - ${protection.reason}`);
    if (status.stale) lines.push('WARNING: this is the last approved status and may be out of date.');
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


/* ---------------- Rule specs: backup, profiles, edit, reorder ----------------
   A "spec" is the validated input shape normalizeRule accepts. Converting
   a listed UFW rule back to specs is deliberately conservative: anything
   that cannot be recreated exactly (forwarded rules, destination-specific
   rules, IPv6 companion entries) is reported as skipped with a reason,
   never guessed. */

function stripV6(rule) {
  return { ...rule,
    to: String(rule.to || '').replace(/\s*\(v6\)/i, ''),
    from: String(rule.from || '').replace(/\s*\(v6\)/i, '') };
}
function isV6Rule(rule) {
  return /\(v6\)/i.test(rule.to || '') || /\(v6\)/i.test(rule.from || '');
}
/* The IPv6 companion(s) of an unrestricted main rule: same action and
   direction, and the same target/source once "(v6)" is stripped. The
   source may be interface-bound ("Anywhere on eth0", whose companion
   reads "Anywhere (v6) on eth0"). Deleting one main rule must remove
   its companion; orphan extra companions (more companions than main
   copies) must all go, or traffic stays allowed over IPv6 while
   verification passes. With duplicate main copies, exactly the excess
   plus one companion is removed, leaving one companion per main. */
function ruleIdentityKey(rule) {
  return [rule.action, rule.direction, rule.to, rule.from]
    .map(v => String(v || '').toLowerCase()).join('|');
}
function countRuleIdentities(rules) {
  const counts = new Map();
  for (const rule of rules || []) {
    const key = ruleIdentityKey(rule);
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return counts;
}
function findV6Companions(rules, current) {
  if (!current || isV6Rule(current)) return [];
  if (!/^anywhere(\s+on\s+\S+)?$/i.test(String(current.from || ''))) return [];
  const same = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();
  const all = (rules || []).filter(r => r.number !== current.number && isV6Rule(r)
    && r.action === current.action && r.direction === current.direction
    && same(stripV6(r).to, current.to) && same(stripV6(r).from, current.from));
  if (!all.length) return [];
  const mains = (rules || []).filter(r => !isV6Rule(r)
    && ruleIdentityKey(r) === ruleIdentityKey(current)).length;
  const removeCount = Math.min(all.length,
    Math.max(1, all.length - Math.max(0, mains - 1)));
  return [...all].sort((a, b) => b.number - a.number).slice(0, removeCount);
}
function findV6Companion(rules, current) {
  return findV6Companions(rules, current)[0] || null;
}
function countV6Keys(rules) {
  const counts = new Map();
  for (const rule of rules || []) {
    if (!isV6Rule(rule)) continue;
    const converted = ruleToSpecs(stripV6(rule));
    for (const spec of converted.specs) {
      try {
        const key = inputKey(spec);
        counts.set(key, (counts.get(key) || 0) + 1);
      } catch {}
    }
  }
  return counts;
}

function ruleToSpecs(rule) {
  const base = { action: rule.action, direction: rule.direction };
  if (!ACTIONS.includes(rule.action) || !['in', 'out', 'fwd'].includes(rule.direction)) {
    return { specs: [], reason: 'Unrecognised action or direction.' };
  }
  if (rule.direction === 'fwd') {
    return { specs: [], reason: 'Forwarded rules cannot be recreated by FirewallForge.' };
  }
  const to = String(rule.to || '');
  const from = String(rule.from || '');
  if (/\(v6\)/i.test(to) || /\(v6\)/i.test(from)) {
    return { specs: [], v6: true, reason: 'IPv6 companion entry; UFW recreates it with the main rule.' };
  }
  const commentCheck = validateComment(rule.comment || '');
  const comment = commentCheck ? commentCheck.text : null;
  const portMatch = to.match(/^(\d{1,5}(?::\d{1,5})?(?:,\d{1,5}(?::\d{1,5})?)*)(?:\/(tcp|udp))?$/i);
  if (portMatch) {
    const protocol = portMatch[2] ? portMatch[2].toLowerCase() : 'any';
    let fromAddr = null;
    if (!/^anywhere$/i.test(from)) {
      const parsed = validateIpOrCidr(from);
      if (!parsed || !parsed.text) {
        return { specs: [], reason: 'The address on this rule cannot be recreated safely.' };
      }
      fromAddr = parsed.text;
    }
    if (rule.action === 'limit' && protocol === 'udp') {
      return { specs: [], reason: 'A rate-limit rule for UDP cannot be recreated safely.' };
    }
    const specs = [];
    for (const piece of portMatch[1].split(',')) {
      const spec = validatePortSpec(piece);
      if (!spec) return { specs: [], reason: 'The port on this rule cannot be recreated safely.' };
      if (spec.start !== spec.end && protocol === 'any') {
        return { specs: [], reason: 'A port range without a protocol cannot be recreated safely.' };
      }
      if (rule.action === 'limit' && spec.start !== spec.end) {
        return { specs: [], reason: 'A rate-limit rule for a port range cannot be recreated safely.' };
      }
      specs.push({ ...base, port: spec.text, protocol, from: fromAddr, comment });
    }
    return { specs, commentDropped: Boolean(rule.comment) && !comment };
  }
  // B3: "Anywhere" / "Anywhere on eth0" as a target is an unrestricted
  // or interface-bound rule, never an application profile. Turning it
  // into a fake profile named "Anywhere" corrupted backup/profile
  // round-trips (restore then failed or recreated the wrong thing).
  if (/^anywhere\b/i.test(to)) {
    return { specs: [],
      reason: 'An unrestricted or interface-bound target (Anywhere) cannot be recreated safely.' };
  }
  const profile = validateProfileName(to);
  if (profile && /^anywhere$/i.test(from)) {
    return { specs: [{ ...base, profile, comment }],
      commentDropped: Boolean(rule.comment) && !comment };
  }
  return { specs: [], reason: 'This rule target cannot be recreated safely.' };
}

function normalizedToInput(n) {
  if (n.profile) {
    return { action: n.action, direction: n.direction, profile: n.profile, comment: n.comment };
  }
  return { action: n.action, direction: n.direction, port: n.portSpec.text,
    protocol: n.protocol, from: n.from, comment: n.comment };
}

function specKey(normalized) {
  if (normalized.profile) {
    return [normalized.action, normalized.direction, 'profile', normalized.profile].join('|');
  }
  return [normalized.action, normalized.direction, normalized.portSpec.text,
    normalized.protocol, normalized.from || 'any'].join('|');
}

function inputKey(input) {
  return specKey(normalizeRule(input, null));
}

function currentEntries(rules) {
  return (rules || []).map(rule => {
    const converted = ruleToSpecs(rule);
    let keys = [];
    try { keys = converted.specs.map(inputKey); } catch { keys = []; }
    return { rule, specs: converted.specs, keys,
      reason: converted.reason || null, v6: Boolean(converted.v6),
      commentDropped: Boolean(converted.commentDropped) };
  });
}

function countKeys(rules) {
  const counts = new Map();
  for (const entry of currentEntries(rules)) {
    for (const key of entry.keys) counts.set(key, (counts.get(key) || 0) + 1);
  }
  return counts;
}

function sanitizeDefaults(defaults) {
  const out = { incoming: null, outgoing: null };
  for (const dir of ['incoming', 'outgoing']) {
    const value = defaults && String(defaults[dir] || '').toLowerCase();
    out[dir] = POLICIES.includes(value) ? value : null;
  }
  return out;
}

function buildBackup(status, hostname, generatedAt) {
  // Fresh4 B1/M1: a backup/profile is stamped as current, so it may
  // only be built from a current, readable status. A stale
  // last-approved status would silently record rules that may no
  // longer exist, and an unreadable status (needs-admin/unknown/
  // missing, rules: []) would fabricate an empty 0-rule backup.
  // Refuse here as well as in the main process, so no caller can
  // bypass the check.
  if (!status || status.stale
      || (status.status !== 'active' && status.status !== 'inactive')) {
    throw new Error(status && status.stale
      ? 'The current rules could not be read without administrator approval, '
        + 'so this would save the last approved (possibly out-of-date) rules. '
        + 'Load the status with administrator approval first, then try again. Nothing was saved.'
      : 'The current firewall status could not be read, so no backup or profile '
        + 'can be saved from it. Load the status with administrator approval first, '
        + 'then try again. Nothing was saved.');
  }
  const date = generatedAt instanceof Date ? generatedAt : new Date(generatedAt || Date.now());
  const specs = [];
  const seen = new Set();
  const skipped = [];
  for (const entry of currentEntries(status && status.rules)) {
    if (!entry.specs.length) {
      skipped.push({ rule: cleanText(entry.rule.raw || '', 300), reason: entry.reason });
      continue;
    }
    let duplicateSpecs = 0;
    for (const spec of entry.specs) {
      const key = inputKey(spec);
      if (seen.has(key)) { duplicateSpecs++; continue; }
      seen.add(key);
      specs.push(spec);
    }
    if (duplicateSpecs) {
      // Fresh6 M1: one aggregated record per listed rule. A multiport
      // duplicate expands to dozens of specs; one skipped record per
      // expanded port blew past MAX_BACKUP_SKIPPED and made the app's
      // own backup fail its restore validator.
      skipped.push({ rule: cleanText(entry.rule.raw || '', 300),
        reason: duplicateSpecs === 1
          ? 'Exact duplicate rule; a backup stores it once.'
          : `${duplicateSpecs} exact duplicate expanded rules; a backup stores each once.` });
    }
    if (entry.commentDropped) {
      skipped.push({ rule: cleanText(entry.rule.raw || '', 300),
        reason: 'The rule comment used characters FirewallForge does not allow, so the comment was not saved.' });
    }
  }
  // B6: never silently truncate. If the rule list hit the reading
  // limit, or holds more rules than a restore import accepts, say so
  // in the file itself (skipped record + flag) instead of presenting
  // a partial backup as complete.
  const rulesTruncated = Boolean(status && status.rulesTruncated);
  if (rulesTruncated) {
    skipped.push({ rule: '(rule list truncated)',
      reason: `The rule list reached the ${MAX_RULES}-rule reading limit, so rules beyond it, `
        + 'if any, are not in this backup. This backup may be incomplete.' });
  }
  // Multiport expansion can produce more specs than the restore cap
  // even from <=MAX_RULES listed rules. Keep a restorable backup and
  // say plainly how many expanded rules were omitted, instead of
  // writing a file the importer must refuse whole.
  let specsTruncated = false;
  if (specs.length > MAX_IMPORT_RULES) {
    const omitted = specs.length - MAX_IMPORT_RULES;
    specs.length = MAX_IMPORT_RULES;
    specsTruncated = true;
    skipped.push({ rule: '(expanded rule limit)',
      reason: `${omitted} expanded rule(s) above the ${MAX_IMPORT_RULES}-rule `
        + 'restore limit were omitted from this backup, so it is incomplete. '
        + 'The omitted rules are not restored from this file.' });
  }
  return {
    app: 'FirewallForge', version: 1, owner: 'A.R.J',
    exportedAt: date.toISOString(),
    hostname: cleanText(hostname || 'unknown', 120),
    defaults: sanitizeDefaults(status && status.defaults),
    rules: specs, skipped, rulesTruncated, specsTruncated,
  };
}

const SPEC_KEYS = ['action', 'direction', 'port', 'protocol', 'from', 'profile', 'comment'];
function validateSpecList(list, knownProfiles) {
  if (!Array.isArray(list)) throw new Error('The rule list is missing or invalid.');
  if (list.length > MAX_IMPORT_RULES) {
    throw new Error(`This file contains ${list.length} rules, above the safety limit of ${MAX_IMPORT_RULES}.`);
  }
  const specs = [];
  const seen = new Map();
  for (const item of list) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error('A rule in this file is invalid.');
    }
    for (const key of Object.keys(item)) {
      if (!SPEC_KEYS.includes(key)) throw new Error(`A rule in this file has an unknown field: ${cleanText(key, 40)}`);
    }
    const normalized = normalizeRule(item, knownProfiles); // strict, fail closed
    const input = normalizedToInput(normalized);
    const key = specKey(normalized);
    if (seen.has(key)) {
      throw new Error('This file contains the same rule twice. UFW keeps only one copy, so the duplicate must be removed first.');
    }
    seen.set(key, 1);
    specs.push(input);
  }
  return specs;
}

function validateBackupData(data, knownProfiles) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('This backup file is invalid.');
  }
  if (data.app !== 'FirewallForge' || data.version !== 1) {
    throw new Error('This is not a FirewallForge rules backup (version 1).');
  }
  if (data.skipped != null && (!Array.isArray(data.skipped)
      || data.skipped.length > MAX_BACKUP_SKIPPED
      || data.skipped.some(item => !item || typeof item !== 'object'
        || Array.isArray(item)
        || typeof item.rule !== 'string' || item.rule.length > 300
        || typeof item.reason !== 'string' || item.reason.length > 500))) {
    throw new Error('This backup file is invalid.');
  }
  const specs = validateSpecList(data.rules, knownProfiles);
  return { defaults: sanitizeDefaults(data.defaults), specs,
    rulesTruncated: data.rulesTruncated === true,
    specsTruncated: data.specsTruncated === true,
    exportedAt: cleanText(data.exportedAt || '', 64),
    hostname: cleanText(data.hostname || '', 120),
    skippedCount: Array.isArray(data.skipped) ? data.skipped.length : 0 };
}

function validateSavedProfiles(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data) || data.version !== 1
      || !Array.isArray(data.profiles)) {
    throw new Error('The saved network profiles file is invalid.');
  }
  if (data.profiles.length > MAX_SAVED_PROFILES) {
    throw new Error(`Too many saved network profiles (limit ${MAX_SAVED_PROFILES}).`);
  }
  const names = new Set();
  let totalSpecs = 0;
  const profiles = data.profiles.map(p => {
    if (!p || typeof p !== 'object') throw new Error('A saved network profile is invalid.');
    const name = validateProfileName(String(p.name || ''));
    if (!name) throw new Error('A saved network profile has an invalid name.');
    if (names.has(name.toLowerCase())) throw new Error(`Duplicate network profile name: ${name}`);
    names.add(name.toLowerCase());
    const specs = validateSpecList(p.specs, null);
    totalSpecs += specs.length;
    return { name, createdAt: cleanText(p.createdAt || '', 64),
      defaults: sanitizeDefaults(p.defaults), specs };
  });
  if (totalSpecs > MAX_SAVED_PROFILE_SPECS_TOTAL) {
    throw new Error(`Saved network profiles hold ${totalSpecs} rules in total, above the `
      + `safety limit of ${MAX_SAVED_PROFILE_SPECS_TOTAL}. Delete a profile or reduce its rules.`);
  }
  return profiles;
}

/* Validate + serialize saved profiles BEFORE anything is written.
   Checking only the byte size let a file over the total-spec cap be
   written and then rejected by the read-back, destroying every saved
   profile. This throws first, so the existing file stays untouched. */
function serializeSavedProfiles(list) {
  const profiles = validateSavedProfiles({ version: 1, profiles: list });
  const text = JSON.stringify({ version: 1, profiles }, null, 2) + '\n';
  if (Buffer.byteLength(text, 'utf8') > MAX_SAVED_PROFILES_BYTES) {
    throw new Error('These network profiles are too large to save safely '
      + '(1 MB file limit). Delete a profile or reduce its rules; nothing was saved.');
  }
  return { profiles, text };
}

function makeSavedProfile(name, status, nowMs) {
  const cleanName = validateProfileName(String(name || ''));
  if (!cleanName) {
    throw new Error('Profile names may use letters, numbers, spaces, and . _ + - (64 characters maximum).');
  }
  const backup = buildBackup(status, '', nowMs || Date.now());
  if (backup.rules.length > MAX_SAVED_PROFILE_SPECS_TOTAL) {
    throw new Error(`The current rules expand to ${backup.rules.length} saved rules, above the `
      + `${MAX_SAVED_PROFILE_SPECS_TOTAL}-rule profile limit, so this profile cannot be saved safely. `
      + 'Reduce the rule count first; nothing was saved.');
  }
  return { profile: { name: cleanName, createdAt: new Date(nowMs || Date.now()).toISOString(),
      defaults: backup.defaults, specs: backup.rules },
    skipped: backup.skipped.filter(s => !/IPv6 companion/.test(s.reason)) };
}

/* ---------------- Temporary rules ---------------- */

function applyTempComment(comment, minutes, nowMs) {
  const mins = Number(minutes);
  if (!TEMP_DURATIONS.includes(mins)) {
    throw new Error('Choose a temporary duration of 15 minutes, 1 hour, 4 hours, 24 hours, or 7 days.');
  }
  const expiresAt = Math.floor((nowMs || Date.now()) / 1000) * 1000 + mins * 60 * 1000;
  const marker = `FFtemp-${Math.floor(expiresAt / 1000)}`;
  const base = String(comment || '').replace(/\bFFtemp-\d{9,11}\b/g, '').replace(/\s+/g, ' ').trim();
  const combined = base ? `${base} ${marker}` : marker;
  if (combined.length > 64) {
    throw new Error('Shorten the comment so the temporary expiry marker fits (64 characters maximum).');
  }
  return { comment: combined, expiresAt };
}

function parseTempExpiry(comment) {
  const m = String(comment || '').match(/\bFFtemp-(\d{9,11})\b/);
  if (!m) return null;
  const ms = Number(m[1]) * 1000;
  if (ms < Date.UTC(2020, 0, 1) || ms > Date.UTC(2100, 0, 1)) return null;
  return ms;
}

function findTempRules(rules, nowMs) {
  const now = nowMs || Date.now();
  const found = [];
  for (const rule of rules || []) {
    const expiresAt = parseTempExpiry(rule.comment);
    if (expiresAt) {
      found.push({ number: rule.number, snapshot: rule.raw, expiresAt,
        expired: expiresAt <= now, to: rule.to, action: rule.action,
        direction: rule.direction, from: rule.from });
    }
  }
  return found;
}

/* ---------------- Blocked-attempt log ---------------- */

function parseUfwLog(text) {
  const entries = [];
  const lines = String(text || '').split('\n');
  for (const line of lines.slice(-20000)) {
    const m = line.match(/\[UFW (BLOCK|ALLOW|AUDIT|LIMIT)\]\s*(.*)$/i);
    if (!m) continue;
    const rest = m[2];
    const field = name => {
      const f = rest.match(new RegExp(`\\b${name}=(\\S*)`));
      return f ? f[1] : '';
    };
    const srcCheck = validateIpOrCidr(field('SRC'));
    const dstCheck = validateIpOrCidr(field('DST'));
    const protocol = field('PROTO').toLowerCase();
    entries.push({
      time: cleanText(line.slice(0, line.indexOf('[UFW')), 60),
      action: m[1].toLowerCase(),
      ifaceIn: cleanText(field('IN'), 32), ifaceOut: cleanText(field('OUT'), 32),
      src: srcCheck && srcCheck.text ? srcCheck.text : cleanText(field('SRC'), 64),
      dst: dstCheck && dstCheck.text ? dstCheck.text : cleanText(field('DST'), 64),
      protocol: ['tcp', 'udp', 'icmp'].includes(protocol) ? protocol : cleanText(protocol, 16),
      srcPort: validatePort(field('SPT')),
      dstPort: validatePort(field('DPT')),
      raw: cleanText(line, 300),
    });
  }
  // Fresh6 M1: keep the newest entries. Breaking at the cap while
  // scanning oldest-first kept the oldest 5000 of the window and
  // silently dropped the most recent blocked attempts.
  return entries.slice(-MAX_LOG_ENTRIES).reverse();
}

function filterLog(entries, { query = '', action = 'all' } = {}) {
  const q = String(query).trim().toLowerCase().slice(0, 120);
  return (entries || []).filter(e => {
    if (action !== 'all' && e.action !== action) return false;
    if (!q) return true;
    return [e.time, e.action, e.src, e.dst, e.protocol, e.srcPort, e.dstPort, e.ifaceIn]
      .join(' ').toLowerCase().includes(q);
  });
}

function allowSpecForLog(entry) {
  if (!entry || entry.action !== 'block') return null;
  // Only an inbound block can become an inbound allow rule. An
  // outbound block (OUT set, IN empty) built into an inbound rule
  // would open the wrong direction entirely.
  if (!entry.ifaceIn || entry.ifaceOut) return null;
  if (!['tcp', 'udp'].includes(entry.protocol)) return null;
  const port = validatePort(entry.dstPort);
  const src = validateIpOrCidr(entry.src);
  if (!port || !src || !src.text) return null;
  return { action: 'allow', direction: 'in', port: String(port),
    protocol: entry.protocol, from: src.text, comment: 'FirewallForge log allow' };
}

/* ---------------- Read-back verification ---------------- */

function evaluateVerify(verify, status) {
  if (!verify) return { checked: false, ok: true, problems: [] };
  if (!status || status.status === 'needs-admin' || status.status === 'unknown'
      || status.status === 'missing') {
    return { checked: false, ok: true, problems: [] };
  }
  const problems = [];
  const counts = countKeys(status.rules);
  for (const key of verify.present || []) {
    if (!counts.get(key)) problems.push(`an expected rule is missing (${key})`);
  }
  for (const key of verify.absent || []) {
    if (counts.get(key)) problems.push(`a rule that should be gone is still present (${key})`);
  }
  for (const [key, expected] of Object.entries(verify.counts || {})) {
    if ((counts.get(key) || 0) !== expected) {
      problems.push(`rule count for ${key} is ${counts.get(key) || 0}, expected ${expected}`);
    }
  }
  if (verify.sequence) {
    const actual = currentEntries(status.rules).flatMap(e => e.keys);
    if (JSON.stringify(actual) !== JSON.stringify(verify.sequence)) {
      problems.push('the rule order does not match the reviewed plan');
    }
  }
  for (const comment of verify.commentsPresent || []) {
    if (!(status.rules || []).some(r => r.comment === comment)) {
      problems.push('the expected rule comment was not found, so the rule may not have been added');
    }
  }
  if (verify.defaults) {
    for (const [dir, policy] of Object.entries(verify.defaults)) {
      if (!status.defaults || status.defaults[dir] !== policy) {
        problems.push(`the default ${dir} policy is not ${policy}`);
      }
    }
  }
  if (verify.active != null && status.active !== verify.active) {
    problems.push(`the firewall is not ${verify.active ? 'on' : 'off'}`);
  }
  if (verify.v6Counts) {
    const v6Counts = countV6Keys(status.rules);
    for (const [key, expected] of Object.entries(verify.v6Counts)) {
      if ((v6Counts.get(key) || 0) !== expected) {
        problems.push(`IPv6 companion count for ${key} is ${v6Counts.get(key) || 0}, `
          + `expected ${expected}; the traffic may still be allowed over IPv6`);
      }
    }
  }
  if (verify.identityCounts) {
    const identities = countRuleIdentities(status.rules);
    for (const [key, expected] of Object.entries(verify.identityCounts)) {
      if ((identities.get(key) || 0) !== expected) {
        problems.push(`listed rule count for ${key} is ${identities.get(key) || 0}, `
          + `expected ${expected}; the reviewed rule may not have been removed`);
      }
    }
  }
  if (verify.noUnsupported) {
    const left = currentEntries(status.rules)
      .filter(e => !e.v6 && !e.specs.length);
    if (left.length) problems.push(`${left.length} unsupported rule(s) remain`);
  }
  return { checked: true, ok: problems.length === 0, problems };
}

/* ---------------- Status cache merge (B1) ----------------
   On systems where reading UFW needs administrator approval, an
   unprivileged refresh returns needs-admin with rules: []. Caching
   that over a recent good admin-read status wiped the rule list and
   forced a re-authentication loop on every refresh. A recent good
   status is kept instead, marked stale; only when it ages out does
   the unreadable result replace it. */
function mergeStatusCache(prev, prevAtMs, next, nowMs, maxAgeMs) {
  const unreadable = next && (next.status === 'needs-admin' || next.status === 'unknown');
  const prevGood = prev && (prev.status === 'active' || prev.status === 'inactive');
  if (unreadable && prevGood && nowMs - prevAtMs <= maxAgeMs) {
    return { cache: false,
      status: { ...prev, stale: true,
        staleReason: next.error
          || 'The latest refresh could not read the firewall status without administrator approval.' } };
  }
  return { cache: true, status: { ...next, stale: false } };
}

/* Fresh4 B1: choose the status a plan/export is checked against.
   The fresh read wins even when it is the stale last-approved status:
   falling back to the cached object dropped its stale flag (the
   cache kept the original unmarked object), which made the
   require-current refusal for backups/profiles dead code and let a
   stale backup be saved stamped as current. If the fresh read
   failed entirely, the cached status is used but marked stale. */
function pickFreshStatus(fresh, cached) {
  if (fresh) return fresh;
  if (cached) return { ...cached, stale: true,
    staleReason: cached.staleReason
      || 'The latest refresh could not read the firewall status.' };
  return null;
}

/* Fresh6 B1: does a current-read export (backup/profile) need an
   administrator read? On approval-to-read systems every unprivileged
   refresh returns needs-admin and marks the last approved status
   stale, so requiring a non-stale status without ever offering the
   approved read made backup/profile saving dead even immediately
   after "Load status with administrator approval". The main process
   uses this to fall back to the disclosed read-only approved read. */
function needsAdminReadForCurrent(status, ageMs, maxAgeMs) {
  if (!status) return true;
  if (status.status === 'missing') return false;
  if (status.stale || status.status === 'needs-admin'
      || status.status === 'unknown') return true;
  return Number.isFinite(ageMs) && Number.isFinite(maxAgeMs)
    && ageMs > maxAgeMs;
}

/* ---------------- Advanced plans ---------------- */

function checkNumberedSnapshot(request, context, rules) {
  const number = validateRuleNumber(request.number);
  if (!number) throw new Error('That rule number is not valid.');
  if (context.rulesKnown && context.rulesNumbered === false) {
    throw new Error('The numbered rule list could not be read, so this change is unsafe. Refresh the status first.');
  }
  const current = rules.find(r => r.number === number);
  if (context.rulesKnown && !current) {
    throw new Error('That rule no longer exists. Refresh the rule list and try again.');
  }
  const snapshot = cleanText(request.snapshot || '', 300);
  if (context.rulesKnown && !snapshot) {
    throw new Error('Refresh the rule list and select the rule again, so the exact rule can be checked.');
  }
  if (current && snapshot && current.raw !== snapshot) {
    throw new Error('The rule list changed since you selected this rule. Refresh and review again.');
  }
  return { number, current };
}

function insertIsSafe(rules, normalized) {
  const hasV6 = (rules || []).some(r => /\(v6\)/i.test(r.to) || /\(v6\)/i.test(r.from));
  if (!hasV6) return true;
  // An IPv4-restricted rule has no IPv6 companion, so inserting it shifts
  // later numbers by exactly one. Unrestricted rules may add a companion
  // entry and shift numbers unpredictably, so numbered insert is refused.
  return Boolean(normalized.from
    && net.isIP(String(normalized.from).split('/')[0]) === 4);
}

function sshWarningsForFinal(normalizedList, defaults, warnings) {
  const sshOk = normalizedList.some(n => n.direction === 'in'
    && (n.action === 'allow' || n.action === 'limit') && touchesSsh(n, null));
  if (!sshOk && defaults && defaults.incoming && defaults.incoming !== 'allow') {
    warnings.push('The final setup does not allow SSH (port 22) and the default incoming policy blocks it. '
      + 'If you manage this computer remotely over SSH, you can lock yourself out.');
    return 'high';
  }
  return null;
}

function buildAdvancedPlan(request, context, addStep) {
  const rules = Array.isArray(context.rules) ? context.rules : [];
  const warnings = [];
  const entries = currentEntries(rules);

  if (request.kind === 'edit-rule') {
    const { number, current } = checkNumberedSnapshot(request, context, rules);
    const entry = entries.find(e => e.rule.number === number);
    if (!entry || entry.specs.length !== 1) {
      throw new Error('This rule cannot be edited safely here'
        + (entry && entry.reason ? `: ${entry.reason}` : '.')
        + ' Delete it and add a new rule instead.');
    }
    const oldNormalized = normalizeRule(entry.specs[0], null);
    const newNormalized = normalizeRule(request.rule, context.knownProfiles);
    const oldKey = specKey(oldNormalized);
    const newKey = specKey(newNormalized);
    if (oldKey === newKey && oldNormalized.comment === newNormalized.comment) {
      throw new Error('The edited rule is identical to the current rule. Change something first.');
    }
    let risk = 'medium';
    if (sshExposure([current], context.profilePorts)
        && !(newNormalized.direction === 'in'
          && (newNormalized.action === 'allow' || newNormalized.action === 'limit')
          && touchesSsh(newNormalized, context.profilePorts))) {
      risk = 'high';
      warnings.push('This edit removes SSH access. If you manage this computer remotely over SSH, '
        + 'you can lock yourself out. Make sure you have physical access or another way in.');
    }
    if (newNormalized.action === 'allow' && newNormalized.direction === 'in' && !newNormalized.from) {
      warnings.push('The edited rule opens a port to every device that can reach this computer.');
    }
    const counts = countKeys(rules);
    // UFW skips inserting/adding a rule that already exists (exit 0,
    // "Skipping inserting existing rule"). Editing into a spec that is
    // already present elsewhere would skip the replacement and then
    // delete the old rule: a silent deletion, not an edit. Refuse.
    if ((counts.get(newKey) || 0) > (oldKey === newKey ? 1 : 0)) {
      throw new Error('A rule with the edited specification already exists, so '
        + 'UFW would skip the replacement and the edit would only delete this '
        + 'rule. Delete the duplicate first, or edit that rule instead.');
    }
    const verify = { type: 'specs', present: [newKey],
      counts: oldKey === newKey ? {} : { [oldKey]: Math.max(0, (counts.get(oldKey) || 1) - 1) },
      ...(newNormalized.comment ? { commentsPresent: [newNormalized.comment] } : {}) };
    let effect;
    const companionFree = n => Boolean(n.from
      && net.isIP(String(n.from).split('/')[0]) === 4);
    // D3: numbered insert-first is safe only when the replacement cannot
    // gain an IPv6 companion (IPv4-restricted) AND the old rule has no
    // companion that deleting number+1 would orphan. Absence of v6
    // entries today proves nothing: inserting an unrestricted rule on
    // an IPv6-enabled system creates a companion, shifts the old rule
    // by two, and delete number+1 then removes the companion instead.
    const oldCompanions = findV6Companions(rules, current);
    if (!oldCompanions.length
        && (companionFree(newNormalized) || oldKey === newKey)) {
      if (oldKey === newKey) {
        // Comment-only edit: inserting the same spec is skipped by UFW
        // as an existing rule, and deleting number+1 would then delete
        // the original (or its neighbour). Delete first, then insert
        // the replacement at the same number; the rule is briefly
        // absent between the two reviewed steps.
        addStep(['--force', 'delete', String(number)]);
        // Fresh6 M3: editing the last rule, deleting it leaves
        // number-1 rules, so `insert <number>` is past the end and
        // UFW can refuse it after the original is already gone.
        // Appending puts it back at the same final position.
        if (number >= rules.length) addStep(ruleArgv(newNormalized));
        else addStep(['insert', String(number), ...ruleArgv(newNormalized)]);
        warnings.push('Only the comment changes. The rule is deleted and '
          + 're-inserted at the same position, so it is briefly absent '
          + 'between the two steps.');
        effect = `Rule ${number} keeps its specification and position; only its `
          + `comment changes to "${newNormalized.comment || ''}".`;
      } else {
        // Insert the replacement first, then delete the old rule (now one
        // number later): there is never a moment with neither rule.
        addStep(['insert', String(number), ...ruleArgv(newNormalized)]);
        addStep(['--force', 'delete', String(number + 1)]);
        effect = `Rule ${number} is replaced in place. New rule: ${describeRule(newNormalized)} `
          + 'The replacement is inserted first and the old rule deleted second, so protection '
          + 'never lapses between the two steps.';
      }
    } else if (oldKey === newKey) {
      // B7/D3: comment-only edit where numbered insert is unsafe. The
      // add + delete-by-spec fallback would run `ufw allow <same spec>
      // comment <new>`, which UFW skips as an existing rule, and then
      // delete the original by spec: the rule (and its companion)
      // would be gone, not edited. Refuse instead of losing the rule.
      throw new Error('Only the comment changed, and on this system (IPv6 companion entries) '
        + 'a comment-only edit cannot be applied safely: the replacement would be skipped '
        + 'as an existing rule and the original then deleted. Delete the rule and add it '
        + 'again with the new comment in two reviewed plans, or change the rule itself.');
    } else {
      if ((counts.get(oldKey) || 0) > 1) {
        // Delete-by-spec removes the first matching copy, which may not
        // be this numbered rule when an identical copy exists.
        throw new Error('Another identical rule exists, so deleting the old '
          + 'rule by specification could remove the wrong copy. Delete the '
          + 'duplicate first, then edit.');
      }
      const oldArgv = ruleArgv(oldNormalized).filter((a, i, arr) =>
        a !== 'comment' && arr[i - 1] !== 'comment');
      addStep(ruleArgv(newNormalized));
      addStep(['--force', 'delete', ...oldArgv]);
      warnings.push('IPv6 companion entries make numbered insert unsafe on this system, so the '
        + 'replacement is added first and the old rule then deleted by its exact specification. '
        + 'The edited rule moves to the end of the list, which can matter if a later rule would '
        + 'have matched the same traffic first.');
      effect = `Rule ${number} is replaced. New rule: ${describeRule(newNormalized)} `
        + 'The replacement is added before the old rule is deleted.';
    }
    return { title: `Edit rule ${number}`, effect, warnings, risk, verify };
  }

  if (request.kind === 'reorder-rule') {
    const { number, current } = checkNumberedSnapshot(request, context, rules);
    const delta = request.delta === -1 ? -1 : request.delta === 1 ? 1 : 0;
    if (!delta) throw new Error('Choose move up or move down.');
    const targetNumber = number + delta;
    const target = rules.find(r => r.number === targetNumber);
    if (!target) throw new Error(delta < 0 ? 'This rule is already first.' : 'This rule is already last.');
    const entry = entries.find(e => e.rule.number === number);
    const targetEntry = entries.find(e => e.rule.number === targetNumber);
    if (!entry || entry.specs.length !== 1 || !targetEntry || targetEntry.specs.length !== 1) {
      throw new Error('Only simple single rules can be reordered safely here. '
        + 'Multi-port, forwarded, or unsupported rules must be deleted and re-added in order.');
    }
    const normalized = normalizeRule(entry.specs[0], null);
    if (entry.keys[0] === targetEntry.keys[0]) {
      throw new Error('These two rules are identical, so swapping them changes nothing.');
    }
    if ((countKeys(rules).get(entry.keys[0]) || 0) > 1) {
      throw new Error('Another identical rule exists, so reordering this copy is ambiguous. '
        + 'Delete the duplicate first, then reorder.');
    }
    if (!insertIsSafe(rules, normalized)) {
      throw new Error('IPv6 companion entries make numbered reordering unsafe on this system: '
        + 'inserting this rule could shift rule numbers unpredictably. '
        + 'Delete and re-add the rules in the order you want instead.');
    }
    const sequence = entries.flatMap(e => e.keys);
    const idx = entries.slice(0, entries.indexOf(entry))
      .reduce((sum, e) => sum + e.keys.length, 0);
    const targetIdx = entries.slice(0, entries.indexOf(targetEntry))
      .reduce((sum, e) => sum + e.keys.length, 0);
    const expected = [...sequence];
    [expected[idx], expected[targetIdx]] = [expected[targetIdx], expected[idx]];
    // Delete first, then insert: UFW skips inserting a rule that
    // already exists, so insert-copy-then-delete-original silently
    // skipped the copy and deleted a different rule. After the delete
    // the spec no longer exists and the insert really happens.
    warnings.push('The rule is deleted and re-inserted at its new position, '
      + 'so it is briefly absent between the two steps. If the second step '
      + 'fails, FirewallForge reports it and the rule must be re-added.');
    addStep(['--force', 'delete', String(number)]);
    if (delta < 0) {
      addStep(['insert', String(targetNumber), ...ruleArgv(normalized)]);
    } else if (targetNumber >= rules.length) {
      // Swapping with the last rule: append after deleting. Inserting
      // past the end is not a valid UFW position.
      addStep(ruleArgv(normalized));
    } else {
      // The neighbour has moved up into this rule's old number, so
      // inserting one past it places the rule below the neighbour.
      addStep(['insert', String(number + 1), ...ruleArgv(normalized)]);
    }
    return { title: `Move rule ${number} ${delta < 0 ? 'up' : 'down'}`,
      effect: `Rule ${number} (${current.to}, ${current.action} ${current.direction}) swaps places `
        + `with rule ${targetNumber} (${target.to}). Rules are evaluated in number order, so the `
        + 'first matching rule wins after the swap. The rule is deleted first and '
        + 're-inserted at its new position second.',
      warnings, risk: 'medium',
      verify: { type: 'specs', sequence: expected } };
  }

  if (request.kind === 'restore-backup' || request.kind === 'profile-switch') {
    const isProfile = request.kind === 'profile-switch';
    const mode = isProfile && request.mode === 'replace' ? 'replace' : 'add';
    const desiredInputs = validateSpecList(request.desiredSpecs, context.knownProfiles);
    const desired = desiredInputs.map(i => normalizeRule(i, context.knownProfiles));
    const desiredCounts = new Map();
    for (const n of desired) desiredCounts.set(specKey(n), (desiredCounts.get(specKey(n)) || 0) + 1);
    const desiredDefaults = sanitizeDefaults(request.defaults);
    const currentDefaults = sanitizeDefaults(context.defaults);
    const currentCounts = countKeys(rules);

    let deleteNumbers = [];
    let remainingCounts = new Map(currentCounts);
    if (mode === 'replace') {
      remainingCounts = new Map();
      // D6: count-aware keeping. Keeping every entry whose key is merely
      // desired kept duplicate copies forever (desired 1, current 2
      // reported "already matches"), and excess companions survived.
      const keptMainKeys = [];
      const decisions = new Map();
      for (const entry of entries) {
        if (entry.v6 || !entry.specs.length) continue;
        const need = new Map();
        for (const k of entry.keys) need.set(k, (need.get(k) || 0) + 1);
        const keep = [...need].every(([k, n]) =>
          (remainingCounts.get(k) || 0) + n <= (desiredCounts.get(k) || 0));
        decisions.set(entry.rule.number, keep);
        if (keep) {
          keptMainKeys.push(entry.keys.join('\n'));
          for (const k of entry.keys) {
            remainingCounts.set(k, (remainingCounts.get(k) || 0) + 1);
          }
        }
      }
      const companionAllowance = new Map();
      for (const keySet of keptMainKeys) {
        companionAllowance.set(keySet, (companionAllowance.get(keySet) || 0) + 1);
      }
      for (const entry of entries) {
        let keep = false;
        if (entry.v6) {
          const stripped = { ...entry.rule,
            to: entry.rule.to.replace(/\s*\(v6\)/i, ''),
            from: entry.rule.from.replace(/\s*\(v6\)/i, '') };
          const conv = ruleToSpecs(stripped);
          let keys = [];
          try { keys = conv.specs.map(inputKey); } catch { keys = []; }
          const keySet = keys.join('\n');
          if (keys.length && (companionAllowance.get(keySet) || 0) > 0) {
            companionAllowance.set(keySet, companionAllowance.get(keySet) - 1);
            keep = true;
          }
        } else if (entry.specs.length) {
          keep = decisions.get(entry.rule.number) === true;
        }
        if (!keep) deleteNumbers.push(entry.rule.number);
      }
      deleteNumbers.sort((a, b) => b - a); // highest first: lower numbers stay valid
    }

    const toAdd = [];
    const addedCounts = new Map();
    for (const n of desired) {
      const key = specKey(n);
      const have = (remainingCounts.get(key) || 0) + (addedCounts.get(key) || 0);
      if (have < desiredCounts.get(key)) {
        toAdd.push(n);
        addedCounts.set(key, (addedCounts.get(key) || 0) + 1);
      }
    }
    const defaultChanges = ['incoming', 'outgoing'].filter(dir =>
      desiredDefaults[dir] && desiredDefaults[dir] !== currentDefaults[dir]);

    if (!toAdd.length && !deleteNumbers.length && !defaultChanges.length) {
      throw new Error(isProfile
        ? 'The current rules already match this network profile. Nothing to change.'
        : 'The current rules already match this backup. Nothing to restore.');
    }

    // Fresh6 M2: a difference larger than one plan is applied as a
    // reviewed batch, not refused with advice to "restore in smaller
    // batches" that the importer could never actually select. Adds
    // run first, then deletes (highest number first), and default
    // policies only in the final batch. Repeating the same restore /
    // profile switch recomputes the remaining difference, so each
    // batch makes progress and is reviewed separately.
    const totalSteps = toAdd.length + deleteNumbers.length
      + defaultChanges.length;
    const batchAdd = toAdd.slice(0, MAX_PLAN_STEPS);
    const batchDelete = deleteNumbers.slice(0,
      MAX_PLAN_STEPS - batchAdd.length);
    const batchDefaults = (batchAdd.length === toAdd.length
      && batchDelete.length === deleteNumbers.length)
      ? defaultChanges.slice(0,
        MAX_PLAN_STEPS - batchAdd.length - batchDelete.length) : [];
    const batchSteps = batchAdd.length + batchDelete.length
      + batchDefaults.length;
    const isBatch = totalSteps > MAX_PLAN_STEPS;
    for (const n of batchAdd) addStep(ruleArgv(n));
    for (const num of batchDelete) addStep(['--force', 'delete', String(num)]);
    for (const dir of batchDefaults) addStep(['default', desiredDefaults[dir], dir]);

    let risk = mode === 'replace' ? 'high' : 'medium';
    const finalDefaults = { ...currentDefaults };
    for (const dir of defaultChanges) finalDefaults[dir] = desiredDefaults[dir];
    const finalRules = mode === 'replace' ? desired
      : [...entries.flatMap(e => e.specs.map(s => normalizeRule(s, null))), ...toAdd];
    const sshRisk = sshWarningsForFinal(finalRules, finalDefaults, warnings);
    if (sshRisk) risk = 'high';
    if (toAdd.some(n => n.action === 'allow' && n.direction === 'in' && !n.from)) {
      warnings.push('Some added rules open ports to every device that can reach this computer. '
        + 'Review each exact command below.');
    }
    if (request.skippedCount) {
      warnings.push(`${request.skippedCount} rule(s) in the source could not be recreated safely `
        + 'and are not part of this plan. They are listed in the backup file.');
    }
    if (request.rulesTruncated || request.specsTruncated) {
      warnings.push('This backup was incomplete when it was saved (the rule list or the '
        + 'expanded-rule limit was reached), so restoring it does not recreate every '
        + 'original rule. The backup file lists what was omitted.');
    }
    if (isBatch) {
      warnings.push(`This is one reviewed batch: ${batchSteps} of ${totalSteps} remaining `
        + `steps (safety limit ${MAX_PLAN_STEPS} per plan). After it completes, `
        + (isProfile
          ? 'switch to / apply this profile again to review and apply the next batch, '
          : 'restore the same backup file again to review and apply the next batch, ')
        + 'until FirewallForge reports that the current rules already match. '
        + 'Nothing beyond this batch runs silently.');
    }
    const label = isProfile
      ? `network profile "${cleanText(request.name || '', 64)}"` : 'the backup';
    const parts = [];
    if (batchAdd.length) parts.push(`add ${batchAdd.length} rule(s)`);
    if (batchDelete.length) parts.push(`delete ${batchDelete.length} current rule(s) that are not in ${label}`);
    if (batchDefaults.length) {
      parts.push(`set default ${batchDefaults.map(d => `${d} to ${desiredDefaults[d]}`).join(' and ')}`);
    }
    const effect = `${mode === 'replace' ? 'Switch' : isProfile ? 'Apply' : 'Restore'} ${label}: `
      + `${parts.join(', ')}. `
      + (isBatch
        ? `This batch applies ${batchSteps} of ${totalSteps} remaining steps; `
          + 'repeat the same restore/profile switch afterwards for the next reviewed batch. '
        : '')
      + (mode === 'replace'
        ? 'Rules not in the profile are deleted after the new rules are added. '
        : 'Existing rules are kept; only missing rules are added. ')
      + 'Every exact command is listed below and nothing runs until you confirm.';
    let verify;
    if (isBatch) {
      // Verify only what this batch claims: added rules present,
      // deleted listed rules gone, defaults set if included. The
      // final batch (<= cap) uses the full verification below.
      const identityCounts = {};
      const identityBefore = countRuleIdentities(rules);
      for (const num of batchDelete) {
        const gone = rules.find(r => r.number === num);
        if (!gone) continue;
        const key = ruleIdentityKey(gone);
        identityCounts[key] = Math.max(0,
          (identityCounts[key] != null ? identityCounts[key]
            : (identityBefore.get(key) || 0)) - 1);
      }
      verify = { type: 'specs',
        present: batchAdd.map(n => specKey(n)),
        identityCounts,
        defaults: Object.fromEntries(batchDefaults.map(d => [d, desiredDefaults[d]])) };
    } else if (mode === 'replace') {
      verify = { type: 'specs', counts: Object.fromEntries(desiredCounts),
        defaults: Object.fromEntries(defaultChanges.map(d => [d, desiredDefaults[d]])),
        noUnsupported: true,
        // Replace verification must also catch extra convertible rules.
        absent: [...currentCounts.keys()].filter(k => !desiredCounts.has(k)) };
    } else {
      verify = { type: 'specs', present: [...desiredCounts.keys()],
        defaults: Object.fromEntries(defaultChanges.map(d => [d, desiredDefaults[d]])) };
    }
    return { title: (isProfile
        ? `${mode === 'replace' ? 'Switch to' : 'Apply'} network profile "${cleanText(request.name || '', 64)}"`
        : 'Restore rules from backup') + (isBatch ? ' (batch)' : ''),
      effect, warnings, risk, verify };
  }

  throw new Error('Unknown plan type.');
}

/* ---------------- Single-approval batch execution (D5) ----------------
   Multi-step plans used to invoke pkexec once per step: repeated
   password prompts, and cancelling mid-plan left a partial change.
   Instead one pkexec runs a fixed, in-code Python runner (argv array,
   no shell) that executes the reviewed UFW argv lists in order, stops
   at the first failure, and reports each step as a JSON line. The step
   data is JSON passed as one argv element; it is never evaluated. */
const BATCH_RUNNER = [
  'import json,subprocess,sys',
  'ufw=sys.argv[1]; steps=json.loads(sys.argv[2])',
  'for i,argv in enumerate(steps):',
  '    if not isinstance(argv,list) or not all(isinstance(a,str) and "\\x00" not in a for a in argv):',
  '        print(json.dumps({"step":i,"ok":False,"output":"Invalid step data."}),flush=True); sys.exit(3)',
  '    r=subprocess.run([ufw]+argv,capture_output=True,text=True,timeout=170)',
  '    out=(r.stdout or r.stderr or "")[:500]',
  '    print(json.dumps({"step":i,"ok":r.returncode==0,"output":out}),flush=True)',
  '    if r.returncode!=0: sys.exit(3)',
].join('\n');

function buildBatchArgv(pythonPath, ufwPath, steps) {
  if (!/^\/[^\0]+$/.test(String(pythonPath || '')) || !/^\/[^\0]+$/.test(String(ufwPath || ''))) {
    throw new Error('The batch runner needs absolute tool paths.');
  }
  if (!Array.isArray(steps) || !steps.length || steps.length > MAX_PLAN_STEPS) {
    throw new Error('Invalid batch step count.');
  }
  const argvLists = steps.map(step => {
    const argv = step && step.argv;
    if (!Array.isArray(argv) || !argv.length
        || argv.some(a => typeof a !== 'string' || a.includes('\0') || a.length > 200)) {
      throw new Error('Invalid batch step data.');
    }
    return argv;
  });
  return [pythonPath, '-c', BATCH_RUNNER, ufwPath, JSON.stringify(argvLists)];
}

function parseBatchOutput(text, steps) {
  const results = [];
  for (const line of String(text || '').split('\n')) {
    if (!line.trim()) continue;
    try {
      const row = JSON.parse(line);
      if (Number.isInteger(row.step) && steps[row.step]) {
        results[row.step] = { preview: steps[row.step].preview,
          ok: row.ok === true, output: cleanText(row.output || '', 500) };
      }
    } catch { /* non-JSON noise is ignored, never trusted as success */ }
  }
  return results;
}

module.exports = {
  ACTIONS, DIRECTIONS, PROTOCOLS, POLICIES, PLAN_TTL_MS, MAX_RULES, PRESETS,
  cleanText, validatePort, validatePortSpec, validateProtocol, validateIpOrCidr,
  validateProfileName, validateComment, validateRuleNumber,
  parseUfwStatus, parseUfwRules, parseAppProfiles, parseAppList, parseListening,
  buildPlan, normalizeRule, describeRule, shellPreview, sshExposure, touchesSsh,
  PlanStore, filterRules, buildReport, atomicWriteFile, specIncludesSsh,
  MAX_PLAN_STEPS, MAX_IMPORT_RULES, MAX_SAVED_PROFILES, MAX_LOG_ENTRIES, TEMP_DURATIONS,
  MAX_SAVED_PROFILE_SPECS_TOTAL, MAX_SAVED_PROFILES_BYTES,
  MAX_BACKUP_SKIPPED, MAX_BACKUP_BYTES,
  ruleToSpecs, normalizedToInput, specKey, inputKey, currentEntries, countKeys,
  sanitizeDefaults, buildBackup, validateSpecList, validateBackupData,
  validateSavedProfiles, makeSavedProfile, applyTempComment, parseTempExpiry,
  findTempRules, parseUfwLog, filterLog, allowSpecForLog, evaluateVerify,
  mergeStatusCache, pickFreshStatus, findV6Companion, findV6Companions, countV6Keys,
  ruleIdentityKey, countRuleIdentities, planGuard, checkPlanGuard,
  serializeSavedProfiles, protectionState, buildBatchArgv, parseBatchOutput,
  needsAdminReadForCurrent,
};
