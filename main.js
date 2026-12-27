'use strict';
/* FirewallForge main process. Owner: A.R.J.
   Safety model: the renderer can only ask for a reviewable plan. Every
   change is validated here, shown with its exact command, confirmed in
   the interface, and executed once through pkexec with an argv array.
   No shell is ever involved, and nothing runs silently with privileges. */
const { app, BrowserWindow, ipcMain, shell, dialog } = require('electron');
const { installBackLaw, killChildrenAndWait, waitUntil } = require('./back-law');
const fs = require('fs');
const fsp = require('fs/promises');
const os = require('os');
const path = require('path');
const { runProcess, killTree } = require('./proc');
const core = require('./core');

const children = new Set();
const planStore = new core.PlanStore();
let win = null;
let lastStatus = null; // last status read, used to check delete snapshots
let lastStatusAt = 0;
let statusReadSeq = 0; // only the newest status read may replace the cache
const STATUS_MAX_AGE_MS = 5 * 60 * 1000;
function enrichRules(status) {
  if (!status || !Array.isArray(status.rules)) return status;
  const now = Date.now();
  for (const rule of status.rules) {
    const converted = core.ruleToSpecs(rule);
    rule.specs = converted.specs;
    rule.unsupportedReason = converted.reason || null;
    rule.tempExpiresAt = core.parseTempExpiry(rule.comment);
    rule.tempExpired = Boolean(rule.tempExpiresAt && rule.tempExpiresAt <= now);
  }
  status.tempRules = core.findTempRules(status.rules, now);
  return status;
}
function cacheStatus(status, seq) {
  enrichRules(status);
  if (seq !== undefined && seq !== statusReadSeq) return status;
  // B1: an unprivileged needs-admin/unknown refresh must not overwrite
  // a recent good admin-read cache with rules: [] (re-auth loop). Keep
  // the good status, marked stale, with its original timestamp so it
  // still ages out and forces a fresh approved read eventually.
  const merged = core.mergeStatusCache(lastStatus, lastStatusAt, status,
    Date.now(), STATUS_MAX_AGE_MS);
  // Fresh4 B1: always store the merged status so its stale flag is
  // preserved in the cache; only a real fresh read refreshes the
  // timestamp, so a stale status still ages out on schedule.
  lastStatus = merged.status;
  if (merged.cache) lastStatusAt = Date.now();
  return merged.status;
}

/* Simulation is opt-in through the environment only (never from the
   renderer) and never executes a privileged command. It exists so the
   interface can be tested on machines without UFW. */
const MOCK = process.env.FF_MOCK || ''; // "active" | "inactive" | "many" | "missing"
const DRY_RUN = process.env.FF_DRY_RUN === '1' || MOCK !== '';

function run(cmd, args, timeoutMs = 20000) {
  return runProcess(cmd, args, { timeoutMs, children });
}

/* Resolve a system tool to an absolute path in a fixed system
   directory, and always execute that path. Executing the bare name
   would search PATH, so a writable PATH entry placed first could
   substitute a fake pkexec/ufw/ss even though this check passed. */
async function which(cmd) {
  for (const dir of ['/usr/sbin', '/usr/bin', '/sbin', '/bin']) {
    const candidate = path.join(dir, cmd);
    try {
      const st = await fsp.stat(candidate); // follows a system symlink
      if (!st.isFile()) continue;
      await fsp.access(candidate, fs.constants.X_OK);
      return candidate;
    } catch {}
  }
  return null;
}

/* ---------------- Mock fixtures (simulation only) ---------------- */

function mockStatusText() {
  if (MOCK === 'inactive') return 'Status: inactive\n';
  const base = [
    'Status: active',
    'Logging: on (low)',
    'Default: deny (incoming), allow (outgoing), disabled (routed)',
    'New profiles: skip',
    '',
    '     To                         Action      From',
    '     --                         ------      ----',
    '[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH access',
    '[ 2] 80/tcp                     ALLOW IN    Anywhere',
    '[ 3] 443/tcp                    ALLOW IN    Anywhere',
    '[ 4] 137,138/udp                ALLOW IN    192.168.1.0/24',
    '[ 5] 139,445/tcp                ALLOW IN    192.168.1.0/24',
    '[ 6] OpenSSH                    LIMIT IN    Anywhere',
    '[ 7] 631/tcp                    DENY IN     Anywhere',
    '[ 8] 22/tcp (v6)                ALLOW IN    Anywhere (v6)',
    '[ 9] 9000/tcp                   ALLOW IN    192.168.1.0/24             # test FFtemp-1700000000',
  ];
  if (MOCK === 'many') {
    for (let i = 10; i <= 209; i++) {
      base.push(`[${String(i).padStart(2)}] ${8000 + i}/tcp                    ALLOW IN    10.0.0.0/8`);
    }
  }
  return base.join('\n') + '\n';
}
const MOCK_PROFILES = [
  { name: 'OpenSSH', title: 'Secure shell server', description: 'SSH remote access', ports: '22/tcp' },
  { name: 'Apache Full', title: 'Web server', description: 'HTTP and HTTPS', ports: '80,443/tcp' },
  { name: 'Samba', title: 'File sharing', description: 'SMB file sharing', ports: '137,138/udp|139,445/tcp' },
  { name: 'CUPS', title: 'Printing', description: 'IPP printing', ports: '631/tcp' },
];
const MOCK_LISTENING = [
  'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))',
  'tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=901,fd=6))',
  'tcp LISTEN 0 511 [::]:443 [::]:* users:(("nginx",pid=901,fd=7))',
  'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*',
  'tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=640,fd=9))',
].join('\n');

/* ---------------- Reading system state (unprivileged) ---------------- */

async function readProfiles() {
  if (MOCK && MOCK !== 'missing') return { profiles: MOCK_PROFILES, truncated: false };
  const profiles = [];
  let truncated = false;
  try {
    const names = await fsp.readdir('/etc/ufw/applications.d');
    truncated = names.length > 100;
    for (const name of names.slice(0, 100)) {
      if (!/^[A-Za-z0-9._-]+$/.test(name) || name === '.' || name === '..') continue;
      if (profiles.length >= 1000) { truncated = true; break; }
      let handle = null;
      try {
        const file = path.join('/etc/ufw/applications.d', name);
        const st = await fsp.lstat(file);
        if (!st.isFile() || st.isSymbolicLink()) continue;
        // O_NOFOLLOW closes the lstat/read symlink-swap race, and the
        // size check happens before reading so a huge file cannot be
        // loaded whole into memory.
        handle = await fsp.open(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
        const fst = await handle.stat();
        if (!fst.isFile() || fst.size > 200000) { truncated = truncated || fst.size > 200000; continue; }
        const text = await handle.readFile('utf8');
        const parsedProfiles = core.parseAppProfiles(text);
        if (parsedProfiles.length >= 1000) truncated = true;
        profiles.push(...parsedProfiles);
      } catch {} finally {
        if (handle) { try { await handle.close(); } catch {} }
      }
    }
  } catch {}
  if (!profiles.length) {
    const ufwPath = await which('ufw');
    if (ufwPath) {
      const list = await run(ufwPath, ['app', 'list'], 10000);
      if (list.code === 0) {
        const appNames = core.parseAppList(list.out);
        if (appNames.length >= 1000) truncated = true;
        for (const name of appNames) {
          profiles.push({ name, title: '', description: '', ports: '' });
        }
      }
    }
  }
  const seen = new Set();
  const unique = profiles.filter(p => !seen.has(p.name) && seen.add(p.name))
    .sort((a, b) => a.name.localeCompare(b.name));
  if (unique.length > 1000) truncated = true;
  return { profiles: unique.slice(0, 1000), truncated };
}

/* Fresh5 1.2: status reads are serialized. An administrator read
   waits on the system prompt for as long as the user takes; an
   unprivileged refresh starting meanwhile used to bump the sequence,
   so when the approved read finally completed its result was shown
   but never cached (seq guard), leaving the stale cache in place and
   backup/profile/plan checks refusing despite the fresh approved
   read. Queuing reads means the cache always ends with the newest
   completed read, and two pkexec prompts can never overlap. */
let statusReadChain = Promise.resolve();
function withStatusReadLock(fn) {
  const run = statusReadChain.then(fn, fn);
  statusReadChain = run.then(() => {}, () => {});
  return run;
}
function readStatus() { return withStatusReadLock(readStatusLocked); }
async function readStatusLocked() {
  const seq = ++statusReadSeq;
  const ufwPath = MOCK === 'missing' ? null : await which('ufw');
  const pkexecPath = await which('pkexec');
  const base = {
    hostname: os.hostname(),
    ufwInstalled: Boolean(ufwPath) || (MOCK !== '' && MOCK !== 'missing'),
    pkexecInstalled: Boolean(pkexecPath) || MOCK !== '',
    ufwPath: ufwPath || 'ufw',
    pkexecPath: pkexecPath || 'pkexec',
    simulation: MOCK !== '',
    dryRun: DRY_RUN,
    rulesNumbered: true,
    rulesTruncated: false,
  };
  if (MOCK === 'missing' || (!MOCK && !ufwPath)) {
    return cacheStatus({ ...base, available: false, active: false, status: 'missing', rules: [],
      defaults: { incoming: null, outgoing: null, routed: null }, logging: null,
      error: 'UFW (the firewall program) was not found on this system. '
        + 'Install it with your package manager (package name: ufw), then refresh. '
        + 'FirewallForge will not change anything while UFW is missing.' }, seq);
  }
  if (MOCK) {
    const parsed = core.parseUfwStatus(mockStatusText());
    return cacheStatus({ ...base, ...parsed,
      rulesTruncated: parsed.rules.length >= core.MAX_RULES }, seq);
  }
  // Prefer the numbered listing so rule numbers match delete operations;
  // the verbose listing carries default policies. Try both unprivileged.
  const [verbose, numbered] = await Promise.all([
    run(ufwPath, ['status', 'verbose'], 15000),
    run(ufwPath, ['status', 'numbered'], 15000),
  ]);
  const parsed = core.parseUfwStatus(verbose.out || verbose.err);
  if (parsed.status === 'needs-admin' || parsed.status === 'unknown') {
    return cacheStatus({ ...base, ...parsed, rules: [], rulesNumbered: false }, seq);
  }
  const numberedRules = numbered.code === 0 ? core.parseUfwRules(numbered.out) : [];
  // Only trust rule numbers when the numbered listing actually supplied
  // them; synthesized numbers from the verbose listing must never be
  // used to delete a rule.
  const rulesNumbered = numberedRules.length > 0
    || (numbered.code === 0 && parsed.rules.length === 0);
  if (numberedRules.length) parsed.rules = numberedRules;
  return cacheStatus({ ...base, ...parsed, rulesNumbered,
    rulesTruncated: parsed.rules.length >= core.MAX_RULES }, seq);
}

function readStatusWithAdmin() { return withStatusReadLock(readStatusWithAdminLocked); }
async function readStatusWithAdminLocked() {
  // Read-only privileged read, requested explicitly by the user. The exact
  // commands are shown in the interface before this is called.
  if (MOCK) return readStatusLocked();
  const seq = ++statusReadSeq;
  const pkexecPath = await which('pkexec');
  const ufwPath = await which('ufw');
  if (!pkexecPath) {
    throw new Error('pkexec was not found, so administrator approval is unavailable. '
      + 'FirewallForge fails closed and will not ask for your password itself.');
  }
  if (!ufwPath) throw new Error('UFW was not found on this system.');
  const verbose = await run(pkexecPath, [ufwPath, 'status', 'verbose'], 120000);
  if (verbose.code !== 0) {
    throw new Error('Administrator approval was cancelled, or reading the status failed.');
  }
  const parsed = core.parseUfwStatus(verbose.out);
  if (parsed.status === 'needs-admin' || parsed.status === 'unknown') {
    throw new Error('The firewall status could not be read. Nothing was changed.');
  }
  const numbered = await run(pkexecPath, [ufwPath, 'status', 'numbered'], 120000);
  const numberedRules = numbered.code === 0 ? core.parseUfwRules(numbered.out) : [];
  const rulesNumbered = numberedRules.length > 0
    || (numbered.code === 0 && parsed.rules.length === 0);
  if (numberedRules.length) parsed.rules = numberedRules;
  return cacheStatus({
    hostname: os.hostname(), ufwInstalled: true, pkexecInstalled: true,
    ufwPath, pkexecPath, simulation: false, dryRun: DRY_RUN,
    rulesNumbered, rulesTruncated: parsed.rules.length >= core.MAX_RULES,
    ...parsed,
  }, seq);
}

async function readListening() {
  if (MOCK) return core.parseListening(MOCK_LISTENING);
  const ssPath = await which('ss');
  if (!ssPath) throw new Error('The ss tool was not found, so listening ports cannot be listed.');
  let result = await run(ssPath, ['-tulnp'], 15000);
  if (result.code !== 0 || !result.out.trim()) result = await run(ssPath, ['-tuln'], 15000);
  if (result.missing) throw new Error('The ss tool was not found, so listening ports cannot be listed.');
  return core.parseListening(result.out);
}

async function overview() {
  const [status, listening, profileData] = await Promise.all([
    readStatus(),
    readListening().catch(() => []),
    readProfiles().catch(() => ({ profiles: [], truncated: false })),
  ]);
  return { status, listening, listeningTruncated: listening.length >= 1000,
    profiles: profileData.profiles, profilesTruncated: profileData.truncated,
    presets: core.PRESETS };
}

/* ---------------- Plans: create, cancel, execute once ---------------- */

async function ensureFreshStatus(requireCurrent = false) {
  // Always attempt a fresh read before planning: a cached status up to
  // five minutes old could hide an external rule change, and a numbered
  // plan built on it would act on the wrong rule. On approval-to-read
  // systems the fresh attempt returns the recent approved status marked
  // stale; the cached approved read itself (within its age limit) is
  // then used, and execution re-checks with an approved read.
  const fresh = await readStatus().catch(() => null);
  // Fresh4 B1: never fall back to the unmarked cached object when
  // the fresh read is stale; that dropped the stale flag and made
  // the require-current check below dead code.
  let status = core.pickFreshStatus(fresh, lastStatus)
    || await readStatus();
  // Fresh6 B1: on approval-to-read systems the unprivileged fresh
  // attempt always marks the last approved status stale, so a
  // require-current export (backup/profile) could never succeed --
  // not even right after the user loaded the status with approval,
  // because this very attempt re-staled it. Fall back to the
  // disclosed read-only approved read (exact commands are shown in
  // the Rules/Profiles views and the guide before the click). If the
  // user cancels, the refusal below stays honest and nothing saves.
  if (requireCurrent && status.ufwInstalled
      && core.needsAdminReadForCurrent(status,
        Date.now() - lastStatusAt, STATUS_MAX_AGE_MS)) {
    status = await readStatusWithAdmin().catch(() => status);
  }
  if (!status.ufwInstalled) {
    throw new Error('UFW is not installed, so no change can be planned or executed.');
  }
  if (status.status === 'needs-admin' || status.status === 'unknown') {
    throw new Error('Load the current firewall status first, so this change can be checked against it.');
  }
  if (Date.now() - lastStatusAt > STATUS_MAX_AGE_MS) {
    throw new Error('The firewall status shown is out of date. Refresh it, review the current rules, then try again.');
  }
  // D4: a backup/profile saved from the stale last-approved status
  // would silently record rules that may no longer exist, stamped as
  // current. Those exports require a current read.
  if (requireCurrent && status.stale) {
    throw new Error('The current rules could not be read without administrator approval, '
      + 'so this would save the last approved (possibly out-of-date) rules. '
      + 'Load the status with administrator approval first, then try again. Nothing was saved.');
  }
  return status;
}
async function createPlan(request, internal = false) {
  if (!request || typeof request !== 'object') throw new Error('Invalid plan request.');
  if (request.kind === 'restore-backup' && !internal) {
    throw new Error('Restore plans are created only from a backup file you choose.');
  }
  if (request.kind === 'profile-switch') {
    // The renderer names a saved profile only; the rule set itself is
    // loaded here from local storage, never supplied by the renderer.
    const saved = await loadSavedProfiles();
    const profile = saved.find(p => p.name.toLowerCase()
      === String(request.name || '').trim().toLowerCase());
    if (!profile) throw new Error('That network profile no longer exists. Refresh the profile list.');
    request = { kind: 'profile-switch', name: profile.name,
      mode: request.mode === 'replace' ? 'replace' : 'add',
      desiredSpecs: profile.specs, defaults: profile.defaults };
  }
  const status = await ensureFreshStatus();
  const { profiles, truncated: profilesTruncated } = await readProfiles()
    .catch(() => ({ profiles: [], truncated: false }));
  const profilePorts = {};
  for (const p of profiles) if (p.ports) profilePorts[p.name] = p.ports;
  const plan = core.buildPlan(request, {
    active: status.active,
    rules: status.rules || [],
    rulesKnown: true,
    rulesNumbered: status.rulesNumbered !== false,
    // A truncated profile list must not reject a profile that is
    // installed but beyond the reading cap; UFW itself then decides.
    knownProfiles: profilesTruncated ? null : profiles.map(p => p.name),
    profilePorts,
    defaults: status.defaults,
    nowMs: Date.now(),
  });
  if (!MOCK) {
    // Show the exact absolute commands that will run, not bare names.
    const pkexecPath = await which('pkexec');
    const ufwPath = await which('ufw');
    if (pkexecPath && ufwPath) {
      for (const step of plan.steps) {
        step.preview = step.preview.replace(/^pkexec ufw /, `${pkexecPath} ${ufwPath} `);
      }
    }
  }
  const { planId, expiresAt } = planStore.create(plan);
  const { guard, ...publicPlan } = plan;
  return { planId, expiresAt, ...publicPlan, dryRun: DRY_RUN, simulation: MOCK !== '' };
}

let executeBusy = false;
async function executePlan(planId) {
  // Main-process job claim: two firewall plans must never interleave ufw
  // steps. Claimed before the plan token is consumed, so a refused
  // second plan remains valid for retry.
  if (executeBusy) throw new Error('Another firewall change is already being applied. Wait for it to finish, then confirm this preview again.');
  executeBusy = true;
  try { return await executePlanClaimed(planId); }
  finally { executeBusy = false; }
}
async function executePlanClaimed(planId) {
  // Resolve tools before consuming the single-use token, so a missing
  // pkexec/ufw leaves the reviewed plan valid instead of destroying it.
  const pkexecPath = DRY_RUN ? null : await which('pkexec');
  const ufwPath = DRY_RUN ? null : await which('ufw');
  if (!DRY_RUN && !pkexecPath) {
    throw new Error('pkexec was not found. FirewallForge will not run privileged commands '
      + 'without the system administrator prompt, so nothing was changed.');
  }
  if (!DRY_RUN && !ufwPath) {
    throw new Error('UFW was not found, so nothing was changed.');
  }
  // Stale-plan guard: re-read the current status and compare it with
  // the state the plan was reviewed against. If anything changed, the
  // plan is invalidated instead of executing numbered steps against a
  // different rule list. On approval-to-read systems this read may ask
  // for administrator approval first; cancelling it leaves the plan
  // unexecuted (still valid until expiry).
  const reviewed = planStore.peek(planId);
  // Resolve the batch runner before consuming the token too.
  let pythonPath = null;
  if (!DRY_RUN && reviewed.steps.length > 1) {
    pythonPath = await which('python3');
    if (!pythonPath) {
      throw new Error('python3 was not found, so this multi-step plan cannot run '
        + 'under one administrator approval. Nothing was changed.');
    }
    core.buildBatchArgv(pythonPath, ufwPath, reviewed.steps); // validate pre-consume
  }
  if (reviewed.guard) {
    let nowStatus = await readStatus().catch(() => null);
    if (!nowStatus || nowStatus.stale || nowStatus.status === 'needs-admin'
        || nowStatus.status === 'unknown') {
      if (DRY_RUN) {
        nowStatus = lastStatus;
      } else {
        nowStatus = await readStatusWithAdmin().catch(() => null);
        if (!nowStatus) {
          throw new Error('The current firewall status could not be re-read for '
            + 'approval, so this plan was not executed. Load the status, review '
            + 'the change again, then confirm.');
        }
      }
    }
    const guardCheck = core.checkPlanGuard(reviewed, nowStatus);
    if (!guardCheck.ok) {
      planStore.cancel(planId);
      throw new Error('The firewall changed since this plan was reviewed ('
        + guardCheck.problems.join('; ') + '). Nothing was executed. '
        + 'Refresh the rule list and review the change again.');
    }
  }
  const plan = planStore.consume(planId); // single-use; throws if expired/replayed
  if (DRY_RUN) {
    return {
      ok: true, dryRun: true,
      message: 'Dry run: nothing was executed and the system firewall is unchanged.',
      steps: plan.steps.map(s => ({ preview: s.preview, ok: true, output: 'Simulated.' })),
    };
  }
  const results = [];
  // D5: one administrator approval for the whole reviewed plan.
  // Multi-step plans run through the fixed batch runner; single-step
  // plans keep the direct pkexec argv form.
  let batchFailure = null;
  if (plan.steps.length > 1) {
    const batchArgv = core.buildBatchArgv(pythonPath, ufwPath, plan.steps);
    const r = await run(pkexecPath, batchArgv,
      180000 + plan.steps.length * 60000);
    const parsed = core.parseBatchOutput(r.out, plan.steps);
    for (let i = 0; i < plan.steps.length; i++) {
      if (parsed[i]) results.push(parsed[i]);
    }
    if (r.code !== 0 || results.length !== plan.steps.length
        || results.some(x => !x.ok)) {
      batchFailure = r;
    }
  }
  const stepList = plan.steps.length > 1 ? [] : plan.steps;
  for (const step of stepList) {
    const r = await run(pkexecPath, [ufwPath, ...step.argv], 180000);
    const output = core.cleanText(r.out || r.err, 500);
    results.push({ preview: step.preview, ok: r.code === 0, output });
    if (r.code !== 0) {
      // Earlier steps may already be in effect: say so plainly, and
      // force a fresh status read before any further plan is checked.
      lastStatus = null;
      const cancelled = r.code === 126 || r.code === 127;
      const applied = results.filter(x => x.ok).length;
      return {
        ok: false, dryRun: false,
        message: (cancelled
          ? 'Administrator approval was cancelled. '
          : 'A step failed. ')
          + (applied
            ? `${applied} earlier step${applied === 1 ? ' was' : 's were'} already applied and remain in effect. `
            : 'No steps were applied. ')
          + 'Later steps were not run. Review the current rules.',
        steps: results,
      };
    }
  }
  if (batchFailure) {
    lastStatus = null;
    const cancelled = batchFailure.code === 126 || batchFailure.code === 127;
    const applied = results.filter(x => x.ok).length;
    return {
      ok: false, dryRun: false,
      message: (cancelled
        ? 'Administrator approval was cancelled. '
        : 'A step failed. ')
        + (applied
          ? `${applied} earlier step${applied === 1 ? ' was' : 's were'} already applied and remain in effect. `
          : 'No steps were applied. ')
        + 'Later steps were not run. Review the current rules.',
      steps: results,
    };
  }
  lastStatus = null; // force a fresh read after any change
  // Read-back verification: a step exiting 0 is not proof the firewall
  // now matches the reviewed plan (UFW can skip an existing rule).
  if (!plan.verify) {
    // B8: no verification could be built for this plan (for example
    // deleting an unsupported rule). Never claim a verified effect.
    return { ok: true, dryRun: false, verified: false,
      message: 'Done. The commands ran, but this change could not be verified '
        + 'automatically. Review the current rules to confirm the result.',
      steps: results };
  }
  {
    let after = await readStatus().catch(() => null);
    if (!after || after.status === 'needs-admin' || after.status === 'unknown') {
      // B1: on approval-to-read systems the unprivileged read-back is
      // always unreadable, so every plan reported unverified. Fall
      // back to the approved read (approval may be cached); if the
      // user cancels, the result honestly stays unverified.
      after = await readStatusWithAdmin().catch(() => after);
    }
    const check = core.evaluateVerify(plan.verify, after);
    if (check.checked && !check.ok) {
      return { ok: false, dryRun: false, verified: false,
        message: 'The commands ran, but read-back verification does not match the reviewed plan: '
          + check.problems.join('; ') + '. Review the current rules before making another change.',
        steps: results };
    }
    const message = check.checked
      ? 'Done. The change was read back and matches the reviewed plan.'
      : 'Done. The commands ran, but the result could not be read back for verification '
        + '(administrator approval may be needed to read the status). Review the current rules.';
    return { ok: true, dryRun: false, verified: check.checked, message, steps: results };
  }
}

let exportBusy = false;
async function exportReport() {
  if (exportBusy) throw new Error('A report export is already in progress.');
  if (executeBusy) throw new Error('Wait for the firewall change to finish before exporting a report.');
  exportBusy = true;
  try { return await exportReportClaimed(); }
  finally { exportBusy = false; }
}
async function exportReportClaimed() {
  const data = await overview();
  const text = core.buildReport({
    generatedAt: new Date(), hostname: os.hostname(),
    status: data.status, listening: data.listening, profiles: data.profiles,
  });
  const stamp = new Date().toISOString().slice(0, 10);
  const options = {
    title: 'Save FirewallForge rules report',
    defaultPath: path.join(app.getPath('documents'), `FirewallForge-report-${stamp}.txt`),
    filters: [{ name: 'Text report', extensions: ['txt'] }],
  };
  const choice = win ? await dialog.showSaveDialog(win, options) : await dialog.showSaveDialog(options);
  if (choice.canceled || !choice.filePath) return { ok: false, cancelled: true };
  await core.atomicWriteFile(choice.filePath, text);
  return { ok: true, path: choice.filePath };
}


/* ---------------- Network profiles (saved rule sets, local only) ---------------- */

function profilesFile() {
  const dir = process.env.FF_PROFILE_DIR || app.getPath('userData');
  return path.join(dir, 'network-profiles.json');
}

async function loadSavedProfiles() {
  const file = profilesFile();
  let handle = null;
  try {
    handle = await fsp.open(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const st = await handle.stat();
    if (!st.isFile()) throw new Error('The saved network profiles file is invalid.');
    if (st.size > core.MAX_SAVED_PROFILES_BYTES) {
      throw new Error('The saved network profiles file is too large and was not loaded. '
        + 'It was left untouched.');
    }
    const text = await handle.readFile('utf8');
    let data;
    try { data = JSON.parse(text); } catch {
      throw new Error('The saved network profiles file is damaged. It was left untouched; '
        + 'fix or remove it manually, then refresh.');
    }
    return core.validateSavedProfiles(data);
  } catch (e) {
    if (e && e.code === 'ENOENT') return [];
    throw e;
  } finally {
    if (handle) { try { await handle.close(); } catch {} }
  }
}

async function saveSavedProfiles(list) {
  const file = profilesFile();
  // Validate the complete file (profile count, per-profile and total
  // spec caps, byte limit) BEFORE writing: checking only the byte size
  // let an over-total-cap file be written and then rejected by the
  // read-back, destroying every saved profile. A refusal here leaves
  // the existing file untouched.
  const { profiles: normalized, text } = core.serializeSavedProfiles(list);
  await fsp.mkdir(path.dirname(file), { recursive: true });
  await core.atomicWriteFile(file, text);
  // Read back and verify the full content (names, defaults, and every
  // rule), not only counts: never report success on an unverified write.
  const back = await loadSavedProfiles();
  const same = back.length === normalized.length && back.every((p, i) =>
    p.name === normalized[i].name
    && p.createdAt === normalized[i].createdAt
    && JSON.stringify(p.defaults) === JSON.stringify(normalized[i].defaults)
    && JSON.stringify(p.specs) === JSON.stringify(normalized[i].specs));
  if (!same) {
    throw new Error('Saving network profiles could not be verified by reading the file back.');
  }
  return back;
}

let profilesBusy = false;
async function withProfilesClaim(fn) {
  if (profilesBusy) throw new Error('Another network profile change is already in progress.');
  profilesBusy = true;
  try { return await fn(); } finally { profilesBusy = false; }
}

async function listProfiles() {
  const profiles = await loadSavedProfiles();
  return { profiles: profiles.map(p => ({ name: p.name, createdAt: p.createdAt,
    defaults: p.defaults, ruleCount: p.specs.length })) };
}

async function saveProfile(name) {
  return withProfilesClaim(async () => {
    const status = await ensureFreshStatus(true);
    const { profile, skipped } = core.makeSavedProfile(name, status, Date.now());
    const existing = await loadSavedProfiles();
    const idx = existing.findIndex(p => p.name.toLowerCase() === profile.name.toLowerCase());
    if (idx === -1 && existing.length >= core.MAX_SAVED_PROFILES) {
      throw new Error(`You already have ${core.MAX_SAVED_PROFILES} network profiles. Delete one first.`);
    }
    const replaced = idx !== -1;
    if (replaced) existing[idx] = profile; else existing.push(profile);
    existing.sort((a, b) => a.name.localeCompare(b.name));
    await saveSavedProfiles(existing);
    return { ok: true, name: profile.name, replaced,
      ruleCount: profile.specs.length, skipped };
  });
}

async function deleteProfile(name) {
  return withProfilesClaim(async () => {
    const existing = await loadSavedProfiles();
    const next = existing.filter(p => p.name.toLowerCase()
      !== String(name || '').trim().toLowerCase());
    if (next.length === existing.length) {
      throw new Error('That network profile no longer exists. Refresh the profile list.');
    }
    await saveSavedProfiles(next);
    return { ok: true };
  });
}

/* ---------------- Rules backup export / restore import ---------------- */

async function exportBackup() {
  if (exportBusy) throw new Error('An export is already in progress.');
  if (executeBusy) throw new Error('Wait for the firewall change to finish before exporting a backup.');
  exportBusy = true;
  try {
    const status = await ensureFreshStatus(true);
    const backup = core.buildBackup(status, os.hostname(), new Date());
    const stamp = new Date().toISOString().slice(0, 10);
    const options = {
      title: 'Save FirewallForge rules backup',
      defaultPath: path.join(app.getPath('documents'), `FirewallForge-backup-${stamp}.json`),
      filters: [{ name: 'FirewallForge backup', extensions: ['json'] }],
    };
    const choice = win ? await dialog.showSaveDialog(win, options) : await dialog.showSaveDialog(options);
    if (choice.canceled || !choice.filePath) return { ok: false, cancelled: true };
    await core.atomicWriteFile(choice.filePath, JSON.stringify(backup, null, 2) + '\n');
    // Read back and verify the exact file just written through the
    // same validator the importer uses: buildBackup caps its output
    // at the restore limits (aggregated skipped records, capped
    // expanded specs), so its own backup always validates.
    const text = await fsp.readFile(choice.filePath, 'utf8');
    const parsedBack = JSON.parse(text);
    const checked = core.validateBackupData(parsedBack, null);
    if (checked.specs.length !== backup.rules.length
        || checked.skippedCount !== backup.skipped.length) {
      throw new Error('The backup file could not be verified by reading it back.');
    }
    return { ok: true, path: choice.filePath, ruleCount: backup.rules.length,
      skippedCount: backup.skipped.length, rulesTruncated: backup.rulesTruncated,
      specsTruncated: backup.specsTruncated };
  } finally { exportBusy = false; }
}

async function importBackup() {
  if (exportBusy) throw new Error('An export or import is already in progress.');
  if (executeBusy) throw new Error('Wait for the firewall change to finish before restoring a backup.');
  exportBusy = true;
  try {
    await ensureFreshStatus(); // fail early if rules cannot be checked
    const options = {
      title: 'Choose a FirewallForge rules backup',
      properties: ['openFile'],
      filters: [{ name: 'FirewallForge backup', extensions: ['json'] }],
    };
    const choice = win ? await dialog.showOpenDialog(win, options) : await dialog.showOpenDialog(options);
    if (choice.canceled || !choice.filePaths || !choice.filePaths.length) {
      return { ok: false, cancelled: true };
    }
    const file = choice.filePaths[0];
    const st = await fsp.stat(file);
    if (!st.isFile()) throw new Error('That backup path is not a file.');
    if (st.size > core.MAX_BACKUP_BYTES) {
      throw new Error('This backup file is too large (8 MB limit) and was not imported.');
    }
    const text = await fsp.readFile(file, 'utf8');
    let data;
    try { data = JSON.parse(text); } catch {
      throw new Error('This backup file is damaged or is not JSON. Nothing was changed.');
    }
    const { profiles, truncated: profilesTruncated } = await readProfiles()
      .catch(() => ({ profiles: [], truncated: false }));
    const backup = core.validateBackupData(data,
      profilesTruncated ? null : profiles.map(p => p.name));
    // Importing only builds a reviewable plan; nothing runs here.
    const plan = await createPlan({ kind: 'restore-backup',
      desiredSpecs: backup.specs, defaults: backup.defaults,
      skippedCount: backup.skippedCount,
      rulesTruncated: backup.rulesTruncated,
      specsTruncated: backup.specsTruncated }, true);
    return { ok: true, plan, exportedAt: backup.exportedAt, hostname: backup.hostname };
  } finally { exportBusy = false; }
}

/* ---------------- Blocked-attempt log ---------------- */

const UFW_LOG_PATH = '/var/log/ufw.log';
const MOCK_LOG = [
  'Dec 27 06:01:11 testhost kernel: [100.1] [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=203.0.113.9 DST=192.168.1.2 LEN=60 PROTO=TCP SPT=5555 DPT=22 WINDOW=64240',
  'Dec 27 06:02:11 testhost kernel: [160.1] [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=198.51.100.7 DST=192.168.1.2 LEN=60 PROTO=UDP SPT=1234 DPT=53',
  'Dec 27 06:03:11 testhost kernel: [220.1] [UFW ALLOW] IN=eth0 OUT= MAC=aa SRC=192.168.1.50 DST=192.168.1.2 LEN=60 PROTO=TCP SPT=4444 DPT=443',
  'Dec 27 06:04:11 testhost kernel: [280.1] [UFW BLOCK] IN=wlan0 OUT= MAC=aa SRC=203.0.113.9 DST=192.168.1.2 LEN=60 PROTO=TCP SPT=5556 DPT=3389',
].join('\n');

let logBusy = false;
async function readLog(admin) {
  if (logBusy) throw new Error('The log is already being read.');
  logBusy = true;
  try {
    if (MOCK) return { entries: core.parseUfwLog(MOCK_LOG), simulation: true };
    if (!admin) {
      let handle = null;
      try {
        handle = await fsp.open(UFW_LOG_PATH,
          fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
        const st = await handle.stat();
        if (!st.isFile()) throw new Error('The firewall log is not a regular file.');
        const size = Math.min(st.size, 2 * 1024 * 1024);
        const buffer = Buffer.alloc(size);
        await handle.read(buffer, 0, size, st.size - size);
        return { entries: core.parseUfwLog(buffer.toString('utf8')),
          truncated: st.size > size };
      } catch (e) {
        if (e && e.code === 'ENOENT') {
          return { entries: [], missing: true,
            message: 'No firewall log was found at /var/log/ufw.log. '
              + 'Logging may be off, or your system may log to the journal instead.' };
        }
        if (e && (e.code === 'EACCES' || e.code === 'EPERM')) {
          const pkexecPath = await which('pkexec');
          const tailPath = await which('tail');
          return { entries: [], needsAdmin: true,
            command: `${pkexecPath || 'pkexec'} ${tailPath || 'tail'} -n 5000 -- ${UFW_LOG_PATH}` };
        }
        throw e;
      } finally {
        if (handle) { try { await handle.close(); } catch {} }
      }
    }
    // Explicit, user-requested read-only privileged read; the exact
    // command was shown in the interface before this call.
    const pkexecPath = await which('pkexec');
    const tailPath = await which('tail');
    if (!pkexecPath || !tailPath) {
      throw new Error('pkexec or tail was not found, so the log cannot be read with approval.');
    }
    const result = await run(pkexecPath, [tailPath, '-n', '5000', '--', UFW_LOG_PATH], 120000);
    if (result.code !== 0) {
      throw new Error('Administrator approval was cancelled, or reading the log failed.');
    }
    return { entries: core.parseUfwLog(result.out) };
  } finally { logBusy = false; }
}

/* ---------------- IPC (narrow, sender-checked) ---------------- */

const INDEX_URL = require('url').pathToFileURL(path.join(__dirname, 'index.html')).href;
function guard(event) {
  const frame = event.senderFrame;
  if (!win || event.sender !== win.webContents || !frame || frame.url !== INDEX_URL) {
    throw new Error('Blocked sender');
  }
}
function handle(channel, fn) {
  ipcMain.handle(channel, async (event, payload) => { guard(event); return fn(payload || {}); });
}
handle('ff:overview', () => overview());
handle('ff:status-admin', () => readStatusWithAdmin());
handle('ff:plan-create', ({ request }) => createPlan(request));
handle('ff:plan-cancel', ({ planId }) => ({ cancelled: planStore.cancel(String(planId)) }));
handle('ff:plan-execute', ({ planId }) => backLawTrack(() => executePlan(String(planId))));
handle('ff:export-report', () => exportReport());
handle('ff:backup-export', () => exportBackup());
handle('ff:backup-import', () => importBackup());
handle('ff:log-read', ({ admin }) => readLog(admin === true));
handle('ff:profiles-list', () => listProfiles());
handle('ff:profiles-save', ({ name }) => saveProfile(String(name || '')));
handle('ff:profiles-delete', ({ name }) => deleteProfile(String(name || '')));
handle('ff:open-external', async ({ url }) => {
  const allowed = [
    'https://github.com/ARJ-CODEX',
    'https://github.com/ARJ-CODEX/firewallforge',
  ];
  if (!allowed.includes(String(url))) throw new Error('Blocked link');
  await shell.openExternal(String(url));
  return { ok: true };
});

/* ---------------- Window, smoke test, simulation ---------------- */

const sleep = ms => new Promise(r => setTimeout(r, ms));

/* Back law (2026-12-17): closing the window asks Stay / Exit first,
   with stronger wording while work is running; a confirmed exit runs
   cleanup and waits for it, leaving no zombie processes. */
let backLawBusy = 0;
function backLawTrack(fn) {
  backLawBusy++;
  return Promise.resolve().then(fn).finally(() => { backLawBusy--; });
}
const backLaw = installBackLaw({
  app, dialog, ipcMain, appName: 'FirewallForge',
  runningDetail: 'A firewall plan is being applied. Exiting will stop the command; check the rule list after reopening.',
  getRunning: () => backLawBusy > 0,
  cleanup: async () => {
    await killChildrenAndWait(children);
  },
});
function createWindow() {
  win = new BrowserWindow({
    width: 1180, height: 800, minWidth: 720, minHeight: 540,
    backgroundColor: '#0a0a0c', title: 'FirewallForge',
    icon: path.join(__dirname, 'icon-512.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, sandbox: true, nodeIntegration: false, webSecurity: true,
    },
  });
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (['https://github.com/ARJ-CODEX', 'https://arj-apps.pages.dev', 'https://arj-donate.pages.dev'].includes(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', e => e.preventDefault());
  win.webContents.on('will-attach-webview', e => e.preventDefault());
  win.webContents.session.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  backLaw.guard(win);
  win.loadFile(path.join(__dirname, 'index.html'));

  if (process.argv.includes('--smoke')) {
    win.webContents.once('did-finish-load', async () => {
      const js = code => win.webContents.executeJavaScript(code);
      const waitFor = async (expr, timeout = 30000) => {
        const start = Date.now();
        while (Date.now() - start < timeout) {
          if (await js(`!!(${expr})`)) return true;
          await sleep(300);
        }
        return false;
      };
      const shotDir = app.isPackaged ? os.tmpdir() : path.join(__dirname, 'docs');
      try {
        await waitFor(`document.querySelector('#statusBig')`);
        await sleep(700);
        const probe = await js(`({
          title: document.title,
          status: document.querySelector('#statusBig')?.textContent,
          overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
          views: document.querySelectorAll('.nav-item').length,
          banner: document.querySelector('#simBanner')?.textContent || ''
        })`);
        console.log('SMOKE ' + JSON.stringify(probe));
        const shot = await win.webContents.capturePage();
        await fsp.writeFile(path.join(shotDir, 'screenshot.png'), shot.toPNG()).catch(() => {});

        if (process.env.FF_SIMULATE === '1') {
          const results = {};
          const clickView = async view => {
            await js(`document.querySelector('[data-view="${view}"]').click()`);
            await sleep(550);
          };
          // Rules view + search/filter.
          await clickView('rules');
          results.rulesLoaded = await waitFor(`document.querySelectorAll('#rulesBody tbody tr').length > 0`);
          results.ruleRows = await js(`document.querySelectorAll('#rulesBody tbody tr').length`);
          await js(`{const s=document.querySelector('#ruleSearch'); s.value='443'; s.dispatchEvent(new Event('input'));}`);
          await sleep(400);
          results.filteredRows = await js(`document.querySelectorAll('#rulesBody tbody tr').length`);
          await js(`{const s=document.querySelector('#ruleSearch'); s.value=''; s.dispatchEvent(new Event('input'));}`);
          await sleep(300);
          // Delete-rule plan, then cancel: system must stay unchanged and
          // the cancelled token must be dead.
          await js(`document.querySelector('[data-delete="2"]').click()`);
          results.planShown = await waitFor(`document.querySelector('#planModal')`, 10000);
          results.planPreview = await js(`document.querySelector('#planCommands').textContent`);
          results.executeDisabledBeforeConfirm = await js(`document.querySelector('#planExecute').disabled`);
          await js(`document.querySelector('#planCancel').click()`);
          await sleep(400);
          results.modalClosedAfterCancel = await js(`!document.querySelector('#planModal')`);
          results.rulesAfterCancel = await js(`document.querySelectorAll('#rulesBody tbody tr').length`);
          // Presets: SSH deny-style high-risk path via Add Rule (deny 22).
          await clickView('add');
          await waitFor(`document.querySelector('#addForm')`);
          await js(`{
            document.querySelector('#fAction').value='deny';
            document.querySelector('#fPort').value='22';
            document.querySelector('#fProtocol').value='tcp';
            document.querySelector('#addSubmit').click();
          }`);
          results.denySshPlanShown = await waitFor(`document.querySelector('#planModal')`, 10000);
          results.denySshWarning = await js(`document.querySelector('#planWarnings').textContent.includes('lock yourself out')`);
          results.extraConfirmPresent = await js(`!!document.querySelector('#planExtra')`);
          await js(`document.querySelector('#planConfirm').click()`);
          await sleep(200);
          results.executeStillDisabledWithoutExtra = await js(`document.querySelector('#planExecute').disabled`);
          await js(`document.querySelector('#planExtra').click()`);
          await sleep(200);
          results.executeEnabledAfterBoth = await js(`!document.querySelector('#planExecute').disabled`);
          await js(`document.querySelector('#planExecute').click()`);
          await sleep(900);
          results.dryRunToast = await js(`document.querySelector('#toast').textContent`);
          // Hostile input must be rejected with a clear message, no modal.
          await clickView('add');
          await waitFor(`document.querySelector('#addForm')`);
          await js(`{
            document.querySelector('#fPort').value='22; rm -rf /';
            document.querySelector('#addSubmit').click();
          }`);
          await sleep(600);
          results.hostileRejected = await js(`!document.querySelector('#planModal') && document.querySelector('#toast').textContent.length > 0`);
          results.hostileToast = await js(`document.querySelector('#toast').textContent`);
          // Leaving the dirty Add Rule form asks Keep/Discard; choose
          // Discard so navigation proceeds (back law).
          await clickView('listening');
          await sleep(400);
          results.discardDialogShown = await js(
            `[...document.querySelectorAll('button')].some(b => b.textContent === 'Discard changes')`);
          await js(`[...document.querySelectorAll('button')]
            .find(b => b.textContent === 'Discard changes')?.click()`);
          await sleep(500);
          results.listeningRows = await js(`document.querySelectorAll('#listenBody tbody tr').length`);
          // Escape cancels an open plan modal.
          await clickView('rules');
          await waitFor(`document.querySelector('[data-delete="2"]')`);
          await js(`document.querySelector('[data-delete="2"]').click()`);
          await waitFor(`document.querySelector('#planModal')`, 10000);
          await js(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))`);
          await sleep(400);
          results.escapeCancelsPlan = await js(`!document.querySelector('#planModal')`);
          // Expired plan modal: execute stays disabled, expiry is stated.
          await js(`showPlan({ planId: 'expired-sim', title: 'Expired plan',
            effect: 'Simulation only.', steps: [{ preview: 'pkexec ufw allow 80/tcp' }],
            warnings: [], risk: 'low', requiresExtra: false, dryRun: true,
            expiresAt: Date.now() - 1000 })`);
          await sleep(300);
          results.expiredPlanDisabled = await js(
            `document.querySelector('#planExecute').disabled
             && document.querySelector('#planConfirm').disabled
             && document.querySelector('#planExpiry').textContent.includes('expired')`);
          await js(`document.querySelector('#planCancel').click()`);
          await sleep(300);
          // Re-entry: a second showPlan must not replace an open plan.
          await js(`document.querySelector('[data-delete="2"]').click()`);
          await waitFor(`document.querySelector('#planModal')`, 10000);
          await js(`window.__openPlanTitle = document.querySelector('#planTitle').textContent`);
          await js(`showPlan({ planId: 'second-sim', title: 'Second plan',
            effect: 'Simulation only.', steps: [{ preview: 'pkexec ufw allow 81/tcp' }],
            warnings: [], risk: 'low', requiresExtra: false, dryRun: true,
            expiresAt: Date.now() + 60000 })`);
          await sleep(300);
          results.planReentryGuarded = await js(
            `document.querySelector('#planTitle').textContent === window.__openPlanTitle`);
          await js(`document.querySelector('#planCancel').click()`);
          await sleep(300);

          // Group-4 features in simulation.
          await clickView('overview');
          await sleep(400);
          results.expiredTempBanner = await js(
            `document.body.textContent.includes('temporary rule(s) have expired')`);
          await clickView('rules');
          await waitFor(`document.querySelector('[data-edit="2"]')`);
          results.backupButtons = await js(
            `!!document.querySelector('#backupBtn') && !!document.querySelector('#restoreBtn')`);
          await js(`document.querySelector('[data-move-up="2"]').click()`);
          await sleep(600);
          results.reorderV6Refused = await js(
            `document.querySelector('#toast').textContent.includes('IPv6 companion')`);
          await js(`document.querySelector('[data-edit="2"]').click()`);
          await sleep(500);
          results.editFormPrefilled = await js(
            `document.querySelector('#fPort')?.value === '80'`);
          await js(`{document.querySelector('#fPort').value='8080';
            document.querySelector('#addSubmit').click();}`);
          results.editPlanShown = await waitFor(`document.querySelector('#planModal')`, 10000);
          results.editPlanPreview = await js(
            `document.querySelector('#planCommands').textContent`);
          await js(`document.querySelector('#planCancel').click()`);
          await sleep(400);
          await clickView('rules');
          await sleep(500);
          await js(`[...document.querySelectorAll('button')]
            .find(b => b.textContent === 'Discard changes')?.click()`);
          await sleep(500);
          await waitFor(`document.querySelector('[data-duplicate="2"]')`);
          await js(`document.querySelector('[data-duplicate="2"]').click()`);
          await sleep(500);
          results.duplicatePrefilled = await js(
            `document.querySelector('#fPort')?.value === '80'
             && document.querySelector('#fComment').value.includes('copy')`);
          await js(`{document.querySelector('#fPort').value='9001';
            document.querySelector('#fDuration').value='60';
            document.querySelector('#addSubmit').click();}`);
          results.tempPlanShown = await waitFor(`document.querySelector('#planModal')`, 10000);
          results.tempPlanTitle = await js(
            `document.querySelector('#planTitle').textContent`);
          await js(`document.querySelector('#planCancel').click()`);
          await sleep(400);
          await clickView('log');
          await sleep(500);
          await js(`[...document.querySelectorAll('button')]
            .find(b => b.textContent === 'Discard changes')?.click()`);
          await sleep(500);
          results.logRows = await waitFor(
            `document.querySelectorAll('#logBody tbody tr').length >= 4`, 10000);
          await js(`{const s=document.querySelector('#logSearch'); s.value='203.0.113.9';
            s.dispatchEvent(new Event('input'));}`);
          await sleep(400);
          results.logFilteredRows = await js(
            `document.querySelectorAll('#logBody tbody tr').length`);
          await js(`document.querySelector('[data-log-allow]').click()`);
          results.logAllowPlanShown = await waitFor(`document.querySelector('#planModal')`, 10000);
          results.logAllowPreview = await js(
            `document.querySelector('#planCommands').textContent`);
          await js(`document.querySelector('#planCancel').click()`);
          await sleep(400);
          await clickView('profiles');
          await waitFor(`document.querySelector('#profileName')`);
          await js(`{document.querySelector('#profileName').value='Home';
            document.querySelector('#profileSave').click();}`);
          results.profileSaved = await waitFor(
            `document.querySelector('[data-profile-switch="Home"]')`, 10000);
          await js(`document.querySelector('[data-profile-switch="Home"]').click()`);
          await sleep(700);
          results.profileSwitchNoopToast = await js(
            `document.querySelector('#toast').textContent`);
          await js(`document.querySelector('[data-profile-delete="Home"]').click()`);
          await sleep(500);
          await js(`[...document.querySelectorAll('button')]
            .filter(b => b.textContent === 'Delete profile').at(-1)?.click()`);
          await sleep(700);
          results.profileDeleted = await js(
            `!document.querySelector('[data-profile-switch="Home"]')`);
          await clickView('presets');
          results.presetCards = await js(`document.querySelectorAll('.preset-card').length`);
          await clickView('guide');
          results.guideLoaded = await js(`document.body.textContent.includes('Lockout safety')`);
          await clickView('support');
          results.supportLoaded = await js(`document.body.textContent.includes('no checkout')`);
          // Reduced motion + narrow width + large font overflow checks.
          await js(`document.querySelector('#reduceMotion').click()`);
          results.reducedMotion = await js(`document.body.classList.contains('reduced-motion')`);
          win.setSize(760, 640);
          win.webContents.setZoomFactor(1.35);
          await sleep(600);
          await clickView('overview');
          results.narrowOverflow = await js(
            `document.documentElement.scrollWidth > document.documentElement.clientWidth + 1`);
          win.webContents.setZoomFactor(1);
          win.setSize(1180, 800);
          await sleep(500);
          results.finalStatus = await js(`document.querySelector('#statusBig')?.textContent || ''`);
          const shot2 = await win.webContents.capturePage();
          await fsp.writeFile(path.join(shotDir, 'screenshot-simulate.png'), shot2.toPNG()).catch(() => {});
          console.log('SIMULATE ' + JSON.stringify(results));
        }
      } catch (e) { console.error('SMOKE-FAIL ' + e.message); }
      app.quit();
    });
  }
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) app.quit();
else {
  app.on('second-instance', () => {
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
  });
  app.whenReady().then(createWindow);
  app.on('window-all-closed', () => app.quit());
  app.on('before-quit', () => {
    for (const child of children) killTree(child, 'SIGKILL');
  });
}
