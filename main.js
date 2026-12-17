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

/* Simulation is opt-in through the environment only (never from the
   renderer) and never executes a privileged command. It exists so the
   interface can be tested on machines without UFW. */
const MOCK = process.env.FF_MOCK || ''; // "active" | "inactive" | "many" | "missing"
const DRY_RUN = process.env.FF_DRY_RUN === '1' || MOCK !== '';

function run(cmd, args, timeoutMs = 20000) {
  return runProcess(cmd, args, { timeoutMs, children });
}

async function which(cmd) {
  for (const dir of ['/usr/sbin', '/usr/bin', '/sbin', '/bin']) {
    try { await fsp.access(path.join(dir, cmd), fs.constants.X_OK); return path.join(dir, cmd); }
    catch {}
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

let lastProfilesTruncated = false;
async function readProfiles() {
  lastProfilesTruncated = false;
  if (MOCK && MOCK !== 'missing') return MOCK_PROFILES;
  const profiles = [];
  try {
    const names = await fsp.readdir('/etc/ufw/applications.d');
    lastProfilesTruncated = names.length > 100;
    for (const name of names.slice(0, 100)) {
      if (!/^[A-Za-z0-9._-]+$/.test(name) || name === '.' || name === '..') continue;
      try {
        const file = path.join('/etc/ufw/applications.d', name);
        const st = await fsp.lstat(file);
        if (!st.isFile() || st.isSymbolicLink()) continue;
        const text = await fsp.readFile(file, 'utf8');
        profiles.push(...core.parseAppProfiles(text.slice(0, 200000)));
      } catch {}
    }
  } catch {}
  if (!profiles.length) {
    const list = await run('ufw', ['app', 'list'], 10000);
    if (list.code === 0) {
      for (const name of core.parseAppList(list.out)) {
        profiles.push({ name, title: '', description: '', ports: '' });
      }
    }
  }
  const seen = new Set();
  return profiles.filter(p => !seen.has(p.name) && seen.add(p.name))
    .sort((a, b) => a.name.localeCompare(b.name));
}

async function readStatus() {
  const ufwPath = MOCK === 'missing' ? null : await which('ufw');
  const pkexecPath = await which('pkexec');
  const base = {
    hostname: os.hostname(),
    ufwInstalled: Boolean(ufwPath) || (MOCK !== '' && MOCK !== 'missing'),
    pkexecInstalled: Boolean(pkexecPath) || MOCK !== '',
    simulation: MOCK !== '',
    dryRun: DRY_RUN,
  };
  if (MOCK === 'missing' || (!MOCK && !ufwPath)) {
    lastStatus = { ...base, available: false, active: false, status: 'missing', rules: [],
      defaults: { incoming: null, outgoing: null, routed: null }, logging: null,
      error: 'UFW (the firewall program) was not found on this system. '
        + 'Install it with your package manager (package name: ufw), then refresh. '
        + 'FirewallForge will not change anything while UFW is missing.' };
    return lastStatus;
  }
  if (MOCK) {
    lastStatus = { ...base, ...core.parseUfwStatus(mockStatusText()) };
    return lastStatus;
  }
  // Prefer the numbered listing so rule numbers match delete operations;
  // the verbose listing carries default policies. Try both unprivileged.
  const [verbose, numbered] = await Promise.all([
    run('ufw', ['status', 'verbose'], 15000),
    run('ufw', ['status', 'numbered'], 15000),
  ]);
  const parsed = core.parseUfwStatus(verbose.out || verbose.err);
  if (parsed.status === 'needs-admin' || parsed.status === 'unknown') {
    lastStatus = { ...base, ...parsed, rules: [] };
    return lastStatus;
  }
  const numberedRules = core.parseUfwRules(numbered.out);
  if (numberedRules.length) parsed.rules = numberedRules;
  lastStatus = { ...base, ...parsed };
  return lastStatus;
}

async function readStatusWithAdmin() {
  // Read-only privileged read, requested explicitly by the user. The exact
  // command is shown in the interface before this is called.
  if (MOCK) return readStatus();
  if (!(await which('pkexec'))) {
    throw new Error('pkexec was not found, so administrator approval is unavailable. '
      + 'FirewallForge fails closed and will not ask for your password itself.');
  }
  const verbose = await run('pkexec', ['ufw', 'status', 'verbose'], 120000);
  if (verbose.code !== 0) {
    throw new Error('Administrator approval was cancelled, or reading the status failed.');
  }
  const parsed = core.parseUfwStatus(verbose.out);
  const numbered = await run('pkexec', ['ufw', 'status', 'numbered'], 120000);
  const numberedRules = core.parseUfwRules(numbered.out);
  if (numberedRules.length) parsed.rules = numberedRules;
  lastStatus = {
    hostname: os.hostname(), ufwInstalled: true, pkexecInstalled: true,
    simulation: false, dryRun: DRY_RUN, ...parsed,
  };
  return lastStatus;
}

async function readListening() {
  if (MOCK) return core.parseListening(MOCK_LISTENING);
  let result = await run('ss', ['-tulnp'], 15000);
  if (result.code !== 0 || !result.out.trim()) result = await run('ss', ['-tuln'], 15000);
  if (result.missing) throw new Error('The ss tool was not found, so listening ports cannot be listed.');
  return core.parseListening(result.out);
}

async function overview() {
  const [status, listening, profiles] = await Promise.all([
    readStatus(),
    readListening().catch(() => []),
    readProfiles().catch(() => []),
  ]);
  return { status, listening, profiles, profilesTruncated: lastProfilesTruncated,
    presets: core.PRESETS };
}

/* ---------------- Plans: create, cancel, execute once ---------------- */

async function createPlan(request) {
  const status = lastStatus || await readStatus();
  if (!status.ufwInstalled) {
    throw new Error('UFW is not installed, so no change can be planned or executed.');
  }
  if (status.status === 'needs-admin' || status.status === 'unknown') {
    throw new Error('Load the current firewall status first, so this change can be checked against it.');
  }
  const profiles = await readProfiles().catch(() => []);
  const plan = core.buildPlan(request, {
    active: status.active,
    rules: status.rules || [],
    rulesKnown: true,
    knownProfiles: profiles.map(p => p.name),
  });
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
  const plan = planStore.consume(planId); // single-use; throws if expired/replayed
  if (DRY_RUN) {
    return {
      ok: true, dryRun: true,
      message: 'Dry run: nothing was executed and the system firewall is unchanged.',
      steps: plan.steps.map(s => ({ preview: s.preview, ok: true, output: 'Simulated.' })),
    };
  }
  if (!(await which('pkexec'))) {
    throw new Error('pkexec was not found. FirewallForge will not run privileged commands '
      + 'without the system administrator prompt, so nothing was changed.');
  }
  const results = [];
  for (const step of plan.steps) {
    const r = await run('pkexec', ['ufw', ...step.argv], 180000);
    const output = core.cleanText(r.out || r.err, 500);
    results.push({ preview: step.preview, ok: r.code === 0, output });
    if (r.code !== 0) {
      const cancelled = r.code === 126 || r.code === 127;
      return {
        ok: false, dryRun: false,
        message: cancelled
          ? 'Administrator approval was cancelled. Later steps were not run.'
          : 'A step failed, so later steps were not run. Review the output and the current rules.',
        steps: results,
      };
    }
  }
  lastStatus = null; // force a fresh read after any change
  return { ok: true, dryRun: false, message: 'Done. The change is now in effect.', steps: results };
}

async function exportReport() {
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
  await fsp.writeFile(choice.filePath, text, 'utf8');
  return { ok: true, path: choice.filePath };
}

/* ---------------- IPC (narrow, sender-checked) ---------------- */

function guard(event) {
  const frame = event.senderFrame;
  if (!frame || !String(frame.url || '').startsWith('file://')) throw new Error('Blocked sender');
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
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', e => e.preventDefault());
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
          // Listening, presets, guide, support.
          await clickView('listening');
          results.listeningRows = await js(`document.querySelectorAll('#listenBody tbody tr').length`);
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
