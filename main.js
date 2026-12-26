'use strict';
/* FirewallForge main process by A.R.J.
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
function cacheStatus(status, seq) {
  if (seq !== undefined && seq !== statusReadSeq) return status;
  lastStatus = status;
  lastStatusAt = Date.now();
  return status;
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
  ];
  if (MOCK === 'many') {
    for (let i = 9; i <= 208; i++) {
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
        profiles.push(...core.parseAppProfiles(text));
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
        for (const name of core.parseAppList(list.out)) {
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

async function readStatus() {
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

async function readStatusWithAdmin() {
  // Read-only privileged read, requested explicitly by the user. The exact
  // command is shown in the interface before this is called.
  if (MOCK) return readStatus();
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

async function createPlan(request) {
  // A cached status can go stale while the window sits open; checking a
  // delete snapshot or SSH warnings against hours-old rules is unsafe.
  if (lastStatus && Date.now() - lastStatusAt > STATUS_MAX_AGE_MS
      && lastStatus.status !== 'needs-admin' && lastStatus.status !== 'unknown') {
    await readStatus().catch(() => {});
  }
  const status = lastStatus || await readStatus();
  if (!status.ufwInstalled) {
    throw new Error('UFW is not installed, so no change can be planned or executed.');
  }
  if (status.status === 'needs-admin' || status.status === 'unknown') {
    throw new Error('Load the current firewall status first, so this change can be checked against it.');
  }
  if (Date.now() - lastStatusAt > STATUS_MAX_AGE_MS) {
    throw new Error('The firewall status shown is out of date. Refresh it, review the current rules, then try again.');
  }
  const { profiles } = await readProfiles().catch(() => ({ profiles: [] }));
  const profilePorts = {};
  for (const p of profiles) if (p.ports) profilePorts[p.name] = p.ports;
  const plan = core.buildPlan(request, {
    active: status.active,
    rules: status.rules || [],
    rulesKnown: true,
    rulesNumbered: status.rulesNumbered !== false,
    knownProfiles: profiles.map(p => p.name),
    profilePorts,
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
  return { planId, expiresAt, ...plan, dryRun: DRY_RUN, simulation: MOCK !== '' };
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
  const plan = planStore.consume(planId); // single-use; throws if expired/replayed
  if (DRY_RUN) {
    return {
      ok: true, dryRun: true,
      message: 'Dry run: nothing was executed and the system firewall is unchanged.',
      steps: plan.steps.map(s => ({ preview: s.preview, ok: true, output: 'Simulated.' })),
    };
  }
  const results = [];
  for (const step of plan.steps) {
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
  lastStatus = null; // force a fresh read after any change
  return { ok: true, dryRun: false, message: 'Done. The change is now in effect.', steps: results };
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
