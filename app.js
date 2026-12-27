'use strict';
/* FirewallForge interface. Owner: A.R.J. The renderer holds no privileges:
   it requests plans from the main process and renders what it is given. */
const api = window.firewallForge;
const $ = sel => document.querySelector(sel);
const content = $('#content');
const fmt = new Intl.NumberFormat('en-US');

const VIEWS = [
  ['overview', 'Overview', 'Firewall status at a glance'],
  ['rules', 'Rules', 'Active rules, search, and delete'],
  ['add', 'Add Rule', 'Allow or deny a port or profile'],
  ['presets', 'Presets', 'Reviewed plans for common needs'],
  ['listening', 'Listening Ports', 'Services accepting connections'],
  ['log', 'Blocked Attempts', 'Firewall log search and allow plans'],
  ['profiles', 'Network Profiles', 'Saved rule sets such as Home and Public'],
  ['guide', 'Guide', 'Complete user guide'],
  ['support', 'Support', 'Pro, sponsor, and about'],
];
let state = { data: null, view: 'overview', history: [], prefill: null, addDraft: null, editing: null, logData: null, logFilter: { query: '', action: 'all' }, profilesData: null, ruleFilter: { query: '', action: 'all', direction: 'all' } };
let addFormInitial = null;
function addFormValues() {
  const g = id => { const e = document.getElementById(id); return e ? e.value : null; };
  if (!document.getElementById('addForm')) return null;
  return {
    action: g('fAction'), direction: g('fDirection'), mode: g('fMode'),
    port: g('fPort'), protocol: g('fProtocol'), from: g('fFrom'),
    profile: g('fProfile'), comment: g('fComment'), duration: g('fDuration'),
  };
}
function addFormDirty() {
  const v = addFormValues();
  return !!v && addFormInitial !== null && JSON.stringify(v) !== addFormInitial;
}

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
let toastTimer = null;
function cleanError(e) {
  return String((e && e.message) || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
}
function toast(message) {
  const el = $('#toast');
  el.textContent = message;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 5200);
}
function loading(label) {
  content.innerHTML = `<div class="loading"><div class="spinner"></div><span>${esc(label)}</span></div>`;
}

/* ---------------- Navigation ---------------- */

function buildNav() {
  $('#nav').innerHTML = VIEWS.map(([id, label]) =>
    `<button class="nav-item${state.view === id ? ' active' : ''}" data-view="${id}"><span class="dot"></span>${esc(label)}</button>`).join('');
  for (const btn of document.querySelectorAll('.nav-item')) {
    btn.addEventListener('click', () => navigate(btn.dataset.view));
  }
}
async function navigate(view, pushHistory = true) {
  if (document.querySelector('#planModal')) return false; // review or cancel the plan first
  if (state.view === 'add' && addFormDirty()) {
    const ok = await backLawConfirm({
      title: 'Discard unsaved rule changes?',
      body: 'The Add Rule form has unsaved changes. Discard them and leave, or keep editing?',
      keepLabel: 'Keep editing', discardLabel: 'Discard changes',
    });
    if (!ok) return false;
    state.addDraft = null; addFormInitial = null; state.editing = null;
  }
  if (state.view === 'add' && view !== 'add') state.editing = null;
  if (pushHistory && state.view !== view) state.history.push(state.view);
  state.view = view;
  const meta = VIEWS.find(v => v[0] === view);
  $('#viewTitle').textContent = meta[1];
  $('#viewSub').textContent = meta[2];
  $('#backBtn').hidden = state.history.length === 0;
  $('#drawer').classList.remove('open');
  $('#scrim').hidden = true;
  buildNav();
  render();
  content.focus({ preventScroll: true });
  return true;
}
$('#backBtn').addEventListener('click', async () => {
  const previous = state.history[state.history.length - 1] || 'overview';
  if (await navigate(previous, false)) state.history.pop();
});
$('#menuBtn').addEventListener('click', () => {
  $('#drawer').classList.add('open');
  $('#scrim').hidden = false;
});
$('#scrim').addEventListener('click', () => {
  $('#drawer').classList.remove('open');
  $('#scrim').hidden = true;
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && $('#drawer').classList.contains('open')) {
    $('#drawer').classList.remove('open');
    $('#scrim').hidden = true;
  }
});
$('#reduceMotion').addEventListener('change', e => {
  document.body.classList.toggle('reduced-motion', e.target.checked);
});
$('#refreshBtn').addEventListener('click', () => {
  if (document.querySelector('#planModal')) {
    toast('Review or cancel the open plan before refreshing.');
    return;
  }
  refresh(true);
});

let refreshSeq = 0;
let exportBusyUi = false;
let adminReadBusy = false;
async function refresh(announce) {
  const seq = ++refreshSeq;
  if (state.view === 'add' && addFormInitial !== null) {
    const draft = addFormValues();
    if (draft) state.addDraft = draft;
  }
  loading('Reading firewall status...');
  try {
    const data = await api.overview();
    if (seq !== refreshSeq) return; // a newer refresh superseded this one
    state.data = data;
    const s = state.data.status;
    const banner = $('#simBanner');
    if (s.simulation) {
      banner.hidden = false;
      banner.textContent = 'Simulation mode: sample data is shown and executing a plan only simulates it. The real firewall is never touched.';
    } else if (s.dryRun) {
      banner.hidden = false;
      banner.textContent = 'Dry-run mode: plans are reviewed but never executed.';
    } else banner.hidden = true;
    render();
    if (announce) toast('Firewall status refreshed.');
  } catch (e) {
    if (seq !== refreshSeq) return;
    content.innerHTML = `<div class="alert danger"><h3>Could not read the firewall</h3><p>${esc(cleanError(e))}</p></div>`;
  }
}

function render() {
  if (!state.data) return;
  const renderers = {
    overview: renderOverview, rules: renderRules, add: renderAdd,
    presets: renderPresets, listening: renderListening,
    log: renderLog, profiles: renderProfiles,
    guide: renderGuide, support: renderSupport,
  };
  renderers[state.view]();
}

/* ---------------- Plan review modal ---------------- */

let planRequestBusy = false;
async function requestPlan(request) {
  if (planRequestBusy || document.querySelector('#planModal')) return;
  planRequestBusy = true;
  let plan;
  try {
    plan = await api.planCreate(request);
  } catch (e) {
    toast(cleanError(e));
    return;
  } finally {
    planRequestBusy = false;
  }
  showPlan(plan);
}

let activePlanOpen = false;
function showPlan(plan) {
  // Re-entry guard: a second plan must never replace an open review
  // modal (the first plan's token and key handler would be orphaned).
  // The incoming plan is cancelled; the open review stays untouched.
  if (activePlanOpen || document.querySelector('#planModal')) {
    if (plan && plan.planId) api.planCancel(plan.planId).catch(() => {});
    toast('A plan is already open for review. Finish or cancel it first.');
    return false;
  }
  if (!plan || !Array.isArray(plan.steps) || !plan.steps.length
      || !Array.isArray(plan.warnings)) {
    toast('This plan could not be shown safely. Review the change again.');
    return false;
  }
  activePlanOpen = true;
  const root = $('#modalRoot');
  const expiry = new Date(plan.expiresAt).toLocaleTimeString('en-US');
  root.innerHTML = `
  <div class="modal-back">
    <div class="modal" id="planModal" role="dialog" aria-modal="true" aria-labelledby="planTitle">
      <h2 id="planTitle">${esc(plan.title)}</h2>
      <p>${esc(plan.effect)}</p>
      <p><strong>Exact command${plan.steps.length > 1 ? 's' : ''}</strong> (administrator approval is requested by the system):</p>
      <div class="commands" id="planCommands">${esc(plan.steps.map(s => s.preview).join('\n'))}</div>
      ${plan.warnings.length ? `<div class="warnings" id="planWarnings"><strong>Please read carefully:</strong><ul>${
        plan.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>` : '<div id="planWarnings"></div>'}
      ${plan.dryRun ? '<p><span class="pill warn">Dry run</span> Executing this plan only simulates it. The system firewall will not change.</p>' : ''}
      <label class="confirm-row"><input type="checkbox" id="planConfirm">
        <span>I reviewed the exact command and its effect, and I want to ${plan.dryRun ? 'simulate' : 'apply'} this change.</span></label>
      ${plan.requiresExtra ? `<label class="confirm-row"><input type="checkbox" id="planExtra">
        <span>I understand the lockout and protection risks described above and I have another way to reach this computer if needed.</span></label>` : ''}
      <p class="sub" id="planExpiry">This plan expires at ${esc(expiry)} and can be used only once. Before applying, the current status is re-read and compared with this reviewed plan; if the firewall changed, the plan is refused. Cancelling leaves the system unchanged.</p>
      ${plan.dryRun ? '' : `<p class="sub">Administrator approval disclosure: ${plan.steps.length > 1
        ? 'the steps above run in order under one approval through a fixed batch runner (pkexec python3 -c with the exact steps above as data; no shell).'
        : 'the command above runs through pkexec exactly as shown (with absolute tool paths).'}
      On systems where reading the status needs approval, FirewallForge may also ask approval to re-read the status before applying and to read it back afterwards, using only the read-only commands
      <span class="mono">pkexec ufw status verbose</span> and <span class="mono">pkexec ufw status numbered</span>.
      Nothing else runs with administrator rights.</p>`}
      <div class="actions">
        <button class="btn ghost" id="planCancel">Cancel (Back)</button>
        <button class="btn ${plan.risk === 'high' ? 'danger' : ''}" id="planExecute" disabled>
          ${plan.dryRun ? 'Simulate plan' : 'Execute with administrator approval'}</button>
      </div>
    </div>
  </div>`;
  const confirmBox = $('#planConfirm');
  const extraBox = $('#planExtra');
  const executeBtn = $('#planExecute');
  let expired = false;
  let executing = false;
  const update = () => {
    executeBtn.disabled = expired || executing
      || !(confirmBox.checked && (!extraBox || extraBox.checked));
  };
  confirmBox.addEventListener('change', update);
  if (extraBox) extraBox.addEventListener('change', update);
  const previouslyFocused = document.activeElement;
  let expiryTimer = null;
  const close = () => {
    if (expiryTimer) clearTimeout(expiryTimer);
    activePlanOpen = false;
    root.innerHTML = '';
    document.removeEventListener('keydown', onModalKey, true);
    if (previouslyFocused && previouslyFocused.focus) previouslyFocused.focus();
  };
  // Expiry is enforced in the modal itself, not only when Execute is
  // clicked after the deadline: confirmations lock, the token is
  // cancelled, and the user is told to review again.
  const expire = () => {
    if (expired || executing) return;
    expired = true;
    confirmBox.disabled = true;
    if (extraBox) extraBox.disabled = true;
    update();
    const note = $('#planExpiry');
    if (note) note.textContent = 'This plan has expired and can no longer be '
      + 'executed. Cancel it and review the change again.';
    api.planCancel(plan.planId).catch(() => {});
    const cancelBtn = $('#planCancel');
    if (cancelBtn) cancelBtn.focus();
  };
  const msLeft = Number(plan.expiresAt) - Date.now();
  if (!(msLeft > 0)) setTimeout(expire, 0);
  else expiryTimer = setTimeout(expire, Math.min(msLeft, 2147483647));
  let cancelling = false;
  const cancelPlan = async () => {
    // Escape/backdrop/Cancel must not close the modal while execution
    // is in flight: the result would race the cancellation toast.
    if (cancelling || executing) return;
    cancelling = true;
    try { await api.planCancel(plan.planId); } catch {}
    close();
    toast('Plan cancelled. Nothing was changed.');
  };
  const onModalKey = e => {
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); cancelPlan(); return; }
    if (e.key !== 'Tab') return;
    const focusables = [...root.querySelectorAll('button:not([disabled]), input:not([disabled])')];
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  };
  document.addEventListener('keydown', onModalKey, true);
  root.querySelector('.modal-back').addEventListener('click', e => {
    if (e.target === e.currentTarget) cancelPlan();
  });
  $('#planCancel').addEventListener('click', cancelPlan);
  executeBtn.addEventListener('click', async () => {
    if (executing || expired) return;
    executing = true;
    executeBtn.disabled = true;
    executeBtn.textContent = 'Working...';
    try {
      const result = await api.planExecute(plan.planId);
      close();
      state.addDraft = null; addFormInitial = null; state.editing = null;
      toast(result.message);
      await refresh(false);
    } catch (e) {
      close();
      toast(cleanError(e));
      await refresh(false);
    }
  });
  confirmBox.focus();
  return true;
}

/* ---------------- Overview ---------------- */

function statusLabel(s) {
  return { active: 'Firewall is ON', inactive: 'Firewall is OFF',
    missing: 'UFW not found', 'needs-admin': 'Approval needed to read status',
    unknown: 'Status unknown' }[s.status] || 'Status unknown';
}

function renderOverview() {
  const { status: s, listening, profiles, profilesTruncated } = state.data;
  // D2: active alone is not protection. A default-allow incoming
  // policy or an allow-all incoming rule means NOT PROTECTED, and a
  // stale status must not claim current protection.
  const allowAllRule = (s.rules || []).some(r => r.action === 'allow'
    && r.direction === 'in'
    && /^anywhere(\s+\(v6\))?(\s+on\s+\S+)?$/i.test(String(r.from || ''))
    && (/^anywhere\b/i.test(String(r.to || ''))
      || /^1:65535(\/(tcp|udp))?(\s+\(v6\))?$/i.test(String(r.to || ''))));
  const exposedProtection = s.active && !s.stale
    && ((s.defaults && s.defaults.incoming === 'allow') || allowAllRule);
  const shieldClass = exposedProtection || s.status === 'inactive' ? 'off'
    : (s.active && !s.stale && s.defaults && s.defaults.incoming ? 'on' : 'unknown');
  const shieldText = exposedProtection || s.status === 'inactive' ? 'NOT PROTECTED'
    : (s.active && s.stale ? 'CHECK STATUS'
      : (shieldClass === 'on' ? 'PROTECTED' : 'UNKNOWN'));
  const profilePorts = {};
  for (const p of profiles) if (p.ports) profilePorts[p.name] = p.ports;
  const specHasSsh = spec => String(spec || '').split('|').some(part => {
    const token = part.trim().split(/\s+/)[0].replace(/\(v6\)$/i, '');
    const slash = token.lastIndexOf('/');
    const ports = slash === -1 ? token : token.slice(0, slash);
    const proto = slash === -1 ? '' : token.slice(slash + 1).toLowerCase();
    if (proto && proto !== 'tcp') return false;
    return ports.split(',').some(piece => {
      const range = piece.match(/^(\d{1,5}):(\d{1,5})$/);
      return range ? (Number(range[1]) <= 22 && Number(range[2]) >= 22) : piece === '22';
    });
  });
  const sshAllowed = (s.rules || []).some(r => r.direction === 'in'
    && (r.action === 'allow' || r.action === 'limit')
    && (specHasSsh(r.to) || /openssh/i.test(r.to) || specHasSsh(profilePorts[r.to])));
  const exposed = listening.filter(r => !r.loopback).length;
  let alerts = '';
  if (s.status === 'missing') {
    alerts += `<div class="alert danger"><h3>UFW is not installed</h3><p>${esc(s.error)}</p></div>`;
  } else if (s.status === 'needs-admin' || s.status === 'unknown') {
    alerts += `<div class="alert"><h3>Status needs administrator approval</h3>
      <p>${esc(s.error || '')} The exact read-only commands are
      <span class="mono">${esc(s.pkexecPath || 'pkexec')} ${esc(s.ufwPath || 'ufw')} status verbose</span> and then
      <span class="mono">${esc(s.pkexecPath || 'pkexec')} ${esc(s.ufwPath || 'ufw')} status numbered</span>.
      The system may ask for administrator approval for each one.</p>
      <p><button class="btn" id="adminReadBtn">Load status with administrator approval</button></p></div>`;
  } else if (!s.active) {
    alerts += `<div class="alert danger"><h3>The firewall is off</h3>
      <p>Rules are stored but not enforced. Every listening service is reachable from the network.</p></div>`;
  }
  if (s.stale) {
    alerts += `<div class="alert"><h3>Showing the last approved status</h3>
      <p>${esc(s.staleReason || 'The latest refresh could not read the firewall status without administrator approval.')}
      The rules below are from the last approved read and may have changed since.
      Reloading runs the exact read-only commands
      <span class="mono">${esc(s.pkexecPath || 'pkexec')} ${esc(s.ufwPath || 'ufw')} status verbose</span> and then
      <span class="mono">${esc(s.pkexecPath || 'pkexec')} ${esc(s.ufwPath || 'ufw')} status numbered</span>;
      the system may ask for administrator approval for each one.</p>
      <p><button class="btn" id="adminReadBtn">Reload status with administrator approval</button></p></div>`;
  }
  if (exposedProtection) {
    alerts += `<div class="alert danger"><h3>The firewall is on but not protecting this computer</h3>
      <p>${s.defaults && s.defaults.incoming === 'allow'
        ? 'The default incoming policy allows all traffic that matches no rule.'
        : 'An incoming rule allows all ports from anywhere.'}
      Change the default incoming policy to deny or reject, or delete the allow-all rule.</p></div>`;
  }
  if (s.active && !sshAllowed) {
    alerts += `<div class="alert"><h3>SSH is not allowed by any rule</h3>
      <p>Remote SSH sign-in (port 22) will be blocked by the default policy. That is fine if you do not use SSH.</p></div>`;
  }
  if (!s.pkexecInstalled && !s.simulation) {
    alerts += `<div class="alert danger"><h3>pkexec was not found</h3>
      <p>Administrator approval is unavailable, so FirewallForge cannot apply changes. It fails closed and changes nothing.</p></div>`;
  }
  // Fresh4 M1: an unreadable status carries rules: [] because the
  // rules are unknown, not because there are none. Never show a
  // fabricated 0 count for it.
  const rulesUnreadable = s.status !== 'active' && s.status !== 'inactive';
  const expiredTemp = (s.tempRules || []).filter(t => t.expired);
  if (expiredTemp.length) {
    alerts += `<div class="alert danger"><h3>${fmt.format(expiredTemp.length)} temporary rule(s) have expired</h3>
      <p>Temporary rules never delete themselves without your approval. Review a deletion plan for each expired rule:</p>
      <div class="toolbar">${expiredTemp.map(t =>
        `<button class="btn ghost small" data-expired-delete="${t.number}">Delete expired rule ${fmt.format(t.number)} (${esc(t.to)})...</button>`).join('')}</div></div>`;
  }
  content.innerHTML = `
    ${alerts}
    <div class="card hero">
      <div class="shield ${shieldClass}">${esc(shieldText)}</div>
      <div class="hero-main">
        <div class="big" id="statusBig">${esc(statusLabel(s))}</div>
        <p class="sub">Computer: ${esc(s.hostname)}${s.logging ? ` - Logging: ${esc(s.logging)}` : ''}</p>
        <div class="toolbar">
          ${s.status === 'active' ? '<button class="btn danger" id="disableBtn">Turn firewall off...</button>' : ''}
          ${s.status === 'inactive' ? '<button class="btn" id="enableBtn">Turn firewall on...</button>' : ''}
          <button class="btn ghost" id="exportBtn">Export rules report</button>
        </div>
      </div>
    </div>
    <div class="grid grid-spaced">
      <div class="card"><h3>Default incoming</h3><div class="big">${esc(s.defaults.incoming || 'Unknown')}</div>
        <p class="sub">Traffic arriving that matches no rule.</p>
        <div class="toolbar">${['allow', 'deny', 'reject'].map(p =>
          `<button class="btn ghost small" data-policy="incoming:${p}" ${s.defaults.incoming === p ? 'disabled' : ''}>${p}</button>`).join('')}</div></div>
      <div class="card"><h3>Default outgoing</h3><div class="big">${esc(s.defaults.outgoing || 'Unknown')}</div>
        <p class="sub">Traffic leaving that matches no rule.</p>
        <div class="toolbar">${['allow', 'deny', 'reject'].map(p =>
          `<button class="btn ghost small" data-policy="outgoing:${p}" ${s.defaults.outgoing === p ? 'disabled' : ''}>${p}</button>`).join('')}</div></div>
      <div class="card"><h3>Rules</h3><div class="big">${rulesUnreadable ? 'Unknown' : fmt.format((s.rules || []).length)}</div>
        <p class="sub">${rulesUnreadable
          ? 'The rule list could not be read, so the count is unknown. This does not mean there are no rules.'
          : `${s.stale ? 'From the last approved read; may have changed. ' : ''}${s.rulesTruncated ? 'Rule list truncated at the display limit. ' : ''}${fmt.format((s.rules || []).filter(r => r.action === 'allow').length)} allow,
        ${fmt.format((s.rules || []).filter(r => r.action === 'deny' || r.action === 'reject').length)} block,
        ${fmt.format((s.rules || []).filter(r => r.action === 'limit').length)} limit.`}</p>
        <button class="btn ghost small" id="gotoRules">Review rules</button></div>
      <div class="card"><h3>Listening ports</h3><div class="big">${fmt.format(listening.length)}</div>
        <p class="sub">${state.data.listeningTruncated ? 'Listening list truncated at the display limit. ' : ''}${fmt.format(exposed)} reachable beyond this computer before firewall filtering.
        ${fmt.format(profiles.length)} application profiles installed${profilesTruncated ? ' (profile list truncated at 100 files)' : ''}.</p>
        <button class="btn ghost small" id="gotoListening">Review listening ports</button></div>
    </div>`;
  const on = (sel, fn) => { const el = $(sel); if (el) el.addEventListener('click', fn); };
  on('#enableBtn', () => requestPlan({ kind: 'enable' }));
  on('#disableBtn', () => requestPlan({ kind: 'disable' }));
  for (const btn of document.querySelectorAll('[data-expired-delete]')) {
    btn.addEventListener('click', () => {
      const number = Number(btn.dataset.expiredDelete);
      const rule = (s.rules || []).find(r => r.number === number);
      requestPlan({ kind: 'delete-rule', number, snapshot: rule ? rule.raw : '' });
    });
  }
  on('#gotoRules', () => navigate('rules'));
  on('#gotoListening', () => navigate('listening'));
  on('#exportBtn', async () => {
    if (exportBusyUi) return;
    exportBusyUi = true;
    try {
      const result = await api.exportReport();
      toast(result.ok ? `Report saved to ${result.path}` : 'Export cancelled.');
    } catch (e) { toast(cleanError(e)); }
    finally { exportBusyUi = false; }
  });
  on('#adminReadBtn', async () => {
    if (adminReadBusy) return;
    adminReadBusy = true;
    const seq = ++refreshSeq; // supersede any in-flight overview refresh
    loading('Waiting for administrator approval...');
    try {
      const status = await api.statusWithAdmin();
      if (seq !== refreshSeq) return;
      state.data.status = status;
      render();
    } catch (e) {
      // Keep the status already shown; a cancelled prompt must not wipe it.
      toast(cleanError(e));
      if (seq === refreshSeq) render();
    } finally { adminReadBusy = false; }
  });
  for (const btn of document.querySelectorAll('[data-policy]')) {
    btn.addEventListener('click', () => {
      const [direction, policy] = btn.dataset.policy.split(':');
      requestPlan({ kind: 'default-policy', direction, policy });
    });
  }
}

/* ---------------- Rules ---------------- */

function actionPill(action) {
  const cls = action === 'allow' ? 'ok' : action === 'limit' ? 'gold' : 'bad';
  return `<span class="pill ${cls}">${esc(action.toUpperCase())}</span>`;
}

function renderRules() {
  const s = state.data.status;
  const f = state.ruleFilter;
  content.innerHTML = `
    <div class="toolbar">
      <input type="search" id="ruleSearch" placeholder="Search rules (port, address, comment...)"
        value="${esc(f.query)}" aria-label="Search rules">
      <select id="ruleAction" aria-label="Filter by action">
        ${['all', 'allow', 'deny', 'reject', 'limit'].map(a =>
          `<option value="${a}" ${f.action === a ? 'selected' : ''}>${a === 'all' ? 'All actions' : a}</option>`).join('')}
      </select>
      <select id="ruleDirection" aria-label="Filter by direction">
        ${[['all', 'All directions'], ['in', 'Incoming'], ['out', 'Outgoing'], ['fwd', 'Forwarded']].map(([v, label]) =>
          `<option value="${v}" ${f.direction === v ? 'selected' : ''}>${label}</option>`).join('')}
      </select>
      <span class="spacer"></span>
      <button class="btn ghost" id="exportBtn2">Export report</button>
      <button class="btn ghost" id="backupBtn">Back up rules</button>
      <button class="btn ghost" id="restoreBtn">Restore backup...</button>
      <button class="btn" id="gotoAdd">Add rule</button>
    </div>
    <p class="sub">Backing up needs a current rule list. On systems where reading the
    status needs administrator approval, "Back up rules" may ask approval for the
    read-only commands <span class="mono">pkexec ufw status verbose</span> and
    <span class="mono">pkexec ufw status numbered</span> first; cancelling saves nothing.</p>
    <div id="rulesBody"></div>`;
  const draw = () => {
    const q = f.query.trim().toLowerCase();
    const rows = (s.rules || []).filter(r =>
      (f.action === 'all' || r.action === f.action)
      && (f.direction === 'all' || r.direction === f.direction)
      && (!q || [r.number, r.to, r.action, r.direction, r.from, r.comment || '']
        .join(' ').toLowerCase().includes(q)));
    // Cap rendered rows: a several-thousand-row table scrolls badly.
    // Search/filter still covers every rule; the note says so plainly.
    const shownRows = rows.slice(0, 500);
    $('#rulesBody').innerHTML = rows.length ? `
      <p class="sub">Showing ${fmt.format(shownRows.length)} of ${fmt.format(rows.length)} matching rules
      (${fmt.format((s.rules || []).length)} total).${rows.length > shownRows.length
        ? ' Refine the search or filters to see the rest.' : ''}
      Rules are evaluated in number order.</p>
      <div class="table-wrap"><table>
        <thead><tr><th>#</th><th>To</th><th>Action</th><th>Direction</th><th>From</th><th>Comment</th><th></th></tr></thead>
        <tbody>${shownRows.map(r => `<tr>
          <td>${fmt.format(r.number)}</td>
          <td class="mono">${esc(r.to)}</td>
          <td>${actionPill(r.action)}</td>
          <td>${r.direction === 'in' ? 'Incoming' : r.direction === 'fwd' ? 'Forwarded' : 'Outgoing'}</td>
          <td class="mono">${esc(r.from)}</td>
          <td>${esc(r.comment || '')}${r.tempExpiresAt ? ` <span class="pill ${r.tempExpired ? 'bad' : 'warn'}">${r.tempExpired ? 'temporary: expired' : `temporary until ${esc(new Date(r.tempExpiresAt).toLocaleString('en-US'))}`}</span>` : ''}</td>
          <td><div class="row-actions">
            <button class="btn ghost small" data-edit="${r.number}">Edit...</button>
            <button class="btn ghost small" data-duplicate="${r.number}">Duplicate</button>
            <button class="btn ghost small" data-move-up="${r.number}" aria-label="Move rule ${r.number} up">Move up</button>
            <button class="btn ghost small" data-move-down="${r.number}" aria-label="Move rule ${r.number} down">Move down</button>
            <button class="btn ghost small" data-delete="${r.number}">Delete...</button>
          </div></td>
        </tr>`).join('')}</tbody></table></div>`
      : `<div class="empty">${s.status !== 'active' && s.status !== 'inactive'
          ? 'The current rules could not be read, so this list is unknown. Load the status with administrator approval from the Overview. This does not mean there are no rules.'
          : (s.rules || []).length
            ? 'No rules match this search. Clear the search or change the filters.'
            : 'No rules yet. Add a rule or apply a preset; the default policies apply meanwhile.'}</div>`;
    for (const btn of document.querySelectorAll('[data-delete]')) {
      btn.addEventListener('click', () => {
        const number = Number(btn.dataset.delete);
        const rule = (s.rules || []).find(r => r.number === number);
        requestPlan({ kind: 'delete-rule', number, snapshot: rule ? rule.raw : '' });
      });
    }
    const specPrefill = rule => {
      const spec = rule.specs && rule.specs[0];
      if (!spec) return null;
      return spec.profile
        ? { action: spec.action, direction: spec.direction, mode: 'profile',
            profile: spec.profile, comment: spec.comment || '' }
        : { action: spec.action, direction: spec.direction, mode: 'port',
            port: spec.port, protocol: spec.protocol, from: spec.from || '',
            comment: spec.comment || '' };
    };
    const openDraft = async (rule, editing) => {
      if (!rule.specs || rule.specs.length !== 1) {
        toast(rule.unsupportedReason
          ? `This rule cannot be ${editing ? 'edited' : 'duplicated'} safely here: ${rule.unsupportedReason}`
          : 'This rule cannot be changed safely here.');
        return;
      }
      const draft = state.addDraft;
      const draftMeaningful = draft && (draft.port || draft.comment || draft.from
        || draft.action !== 'allow' || draft.direction !== 'in'
        || draft.mode === 'profile' || draft.protocol !== 'tcp');
      if (draftMeaningful && !state.editing) {
        const ok = await backLawConfirm({
          title: 'Discard unsaved rule changes?',
          body: 'The Add Rule form has unsaved changes. Discard them, or keep editing?',
          keepLabel: 'Keep editing', discardLabel: 'Discard changes',
        });
        if (!ok) return;
        state.addDraft = null; addFormInitial = null;
      }
      state.prefill = specPrefill(rule);
      if (!editing) {
        const base = state.prefill.comment || '';
        state.prefill.comment = (base ? `${base} copy` : 'copy').slice(0, 64);
      }
      state.editing = editing ? { number: rule.number, snapshot: rule.raw } : null;
      navigate('add');
    };
    for (const btn of document.querySelectorAll('[data-edit]')) {
      btn.addEventListener('click', () => {
        const rule = (s.rules || []).find(r => r.number === Number(btn.dataset.edit));
        if (rule) openDraft(rule, true);
      });
    }
    for (const btn of document.querySelectorAll('[data-duplicate]')) {
      btn.addEventListener('click', () => {
        const rule = (s.rules || []).find(r => r.number === Number(btn.dataset.duplicate));
        if (rule) openDraft(rule, false);
      });
    }
    for (const [attr, delta] of [['moveUp', -1], ['moveDown', 1]]) {
      for (const btn of document.querySelectorAll(`[data-move-${delta < 0 ? 'up' : 'down'}]`)) {
        btn.addEventListener('click', () => {
          const number = Number(btn.dataset[attr]);
          const rule = (s.rules || []).find(r => r.number === number);
          requestPlan({ kind: 'reorder-rule', number, delta,
            snapshot: rule ? rule.raw : '' });
        });
      }
    }
  };
  draw();
  $('#ruleSearch').addEventListener('input', e => { f.query = e.target.value; draw(); });
  $('#ruleAction').addEventListener('change', e => { f.action = e.target.value; draw(); });
  $('#ruleDirection').addEventListener('change', e => { f.direction = e.target.value; draw(); });
  $('#gotoAdd').addEventListener('click', () => navigate('add'));
  $('#backupBtn').addEventListener('click', async () => {
    if (exportBusyUi) return;
    exportBusyUi = true;
    try {
      const result = await api.backupExport();
      toast(result.ok
        ? `Backup saved to ${result.path} (${fmt.format(result.ruleCount)} rules`
          + `${result.skippedCount ? `, ${fmt.format(result.skippedCount)} skipped entries listed in the file` : ''})`
          + `${result.rulesTruncated || result.specsTruncated ? '. Warning: this backup is incomplete (a reading/expanded-rule limit was reached); the file lists what was omitted' : ''}.`
        : 'Backup cancelled.');
    } catch (e) { toast(cleanError(e)); }
    finally { exportBusyUi = false; }
  });
  $('#restoreBtn').addEventListener('click', async () => {
    if (exportBusyUi || document.querySelector('#planModal')) return;
    exportBusyUi = true;
    try {
      const result = await api.backupImport();
      if (!result.ok) { toast('Restore cancelled. Nothing was changed.'); return; }
      showPlan(result.plan);
    } catch (e) { toast(cleanError(e)); }
    finally { exportBusyUi = false; }
  });
  $('#exportBtn2').addEventListener('click', async () => {
    if (exportBusyUi) return;
    exportBusyUi = true;
    try {
      const result = await api.exportReport();
      toast(result.ok ? `Report saved to ${result.path}` : 'Export cancelled.');
    } catch (e) { toast(cleanError(e)); }
    finally { exportBusyUi = false; }
  });
}

/* ---------------- Add Rule ---------------- */

function renderAdd() {
  const profiles = state.data.profiles || [];
  const pre = state.prefill || state.addDraft || {};
  state.prefill = null;
  content.innerHTML = `
  <form id="addForm" class="card" novalidate>
    <h3 class="form-title">${state.editing ? `Edit rule ${fmt.format(state.editing.number)}` : 'New rule'}</h3>
    <p class="sub">${state.editing
      ? 'Submitting builds a replacement plan for your review. The old rule is removed only as part of that reviewed plan.'
      : 'Nothing is applied from this form directly. Submitting builds a plan for your review.'}</p>
    <div class="field"><label>Action</label>
      <div class="radio-row">
        ${[['allow', 'Allow', 'Permit matching traffic'], ['deny', 'Deny', 'Silently block it'],
           ['reject', 'Reject', 'Block with a refusal'], ['limit', 'Limit', 'Allow, rate-limited']]
          .map(([v, label, hint]) => `<label class="radio-card">
            <input type="radio" name="action" value="${v}" ${(pre.action || 'allow') === v ? 'checked' : ''}>
            <strong>${label}</strong><small>${hint}</small></label>`).join('')}
      </div>
      <select id="fAction" aria-label="Action" hidden>
        ${['allow', 'deny', 'reject', 'limit'].map(a =>
          `<option value="${a}" ${(pre.action || 'allow') === a ? 'selected' : ''}>${a}</option>`).join('')}
      </select>
    </div>
    <div class="form-grid">
      <div class="field"><label for="fDirection">Direction</label>
        <select id="fDirection">
          <option value="in" ${pre.direction !== 'out' ? 'selected' : ''}>Incoming (to this computer)</option>
          <option value="out" ${pre.direction === 'out' ? 'selected' : ''}>Outgoing (from this computer)</option>
        </select></div>
      <div class="field"><label for="fMode">Target type</label>
        <select id="fMode">
          <option value="port" ${pre.mode !== 'profile' ? 'selected' : ''}>Port</option>
          <option value="profile" ${pre.mode === 'profile' ? 'selected' : ''} ${profiles.length ? '' : 'disabled'}>Application profile${profiles.length ? '' : ' (none installed)'}</option>
        </select></div>
    </div>
    <div id="portFields" ${pre.mode === 'profile' ? 'hidden' : ''}>
      <div class="form-grid">
        <div class="field"><label for="fPort">Port or range</label>
          <input type="text" id="fPort" inputmode="numeric" placeholder="22 or 8000:8010" value="${esc(pre.port || '')}">
          <p class="hint">A number from 1 to 65535, or an inclusive range.</p></div>
        <div class="field"><label for="fProtocol">Protocol</label>
          <select id="fProtocol">
            <option value="tcp" ${pre.protocol !== 'udp' && pre.protocol !== 'any' ? 'selected' : ''}>TCP</option>
            <option value="udp" ${pre.protocol === 'udp' ? 'selected' : ''}>UDP</option>
            <option value="any" ${pre.protocol === 'any' ? 'selected' : ''}>Both (TCP and UDP)</option>
          </select></div>
        <div class="field"><label for="fFrom">Only from/to this address (optional)</label>
          <input type="text" id="fFrom" placeholder="192.168.1.0/24" value="${esc(pre.from || '')}">
          <p class="hint">An IP address or network. Leave empty for everywhere; restricting is safer.</p></div>
      </div>
    </div>
    <div id="profileFields" ${pre.mode === 'profile' ? '' : 'hidden'}>
      <div class="field"><label for="fProfile">Application profile</label>
        <select id="fProfile">${profiles.map(p =>
          `<option value="${esc(p.name)}" ${pre.profile === p.name ? 'selected' : ''}>${esc(p.name)}${p.ports ? ` (ports ${esc(p.ports)})` : ''}${p.title ? ` - ${esc(p.title)}` : ''}</option>`).join('')}
        </select>
        <p class="hint">Profiles are provided by installed applications.</p></div>
    </div>
    <div class="field"><label for="fComment">Comment (optional)</label>
      <input type="text" id="fComment" maxlength="64" placeholder="Why this rule exists" value="${esc(pre.comment || '')}">
      <p class="hint">Letters, numbers, spaces, and . , _ - only.</p></div>
    ${state.editing ? '' : `<div class="field"><label for="fDuration">Temporary rule</label>
      <select id="fDuration">
        ${[[0, 'Permanent'], [15, 'Temporary: 15 minutes'], [60, 'Temporary: 1 hour'],
           [240, 'Temporary: 4 hours'], [1440, 'Temporary: 24 hours'], [10080, 'Temporary: 7 days']]
          .map(([v, label]) => `<option value="${v}" ${String(pre.duration || '0') === String(v) ? 'selected' : ''}>${label}</option>`).join('')}
      </select>
      <p class="hint">A temporary rule is marked with its expiry time. When it expires, FirewallForge
      asks you to review a deletion plan; it never deletes a rule silently without administrator approval.</p></div>`}
    <div class="toolbar">
      <button type="button" class="btn ghost" id="addBack">Back</button>
      <span class="spacer"></span>
      <button type="submit" class="btn" id="addSubmit">${state.editing ? 'Review edit plan...' : 'Review plan...'}</button>
    </div>
  </form>`;
  const mode = $('#fMode');
  mode.addEventListener('change', () => {
    $('#portFields').hidden = mode.value !== 'port';
    $('#profileFields').hidden = mode.value !== 'profile';
  });
  for (const radio of document.querySelectorAll('input[name=action]')) {
    radio.addEventListener('change', () => { $('#fAction').value = radio.value; });
  }
  $('#fAction').addEventListener('change', e => {
    for (const radio of document.querySelectorAll('input[name=action]')) {
      radio.checked = radio.value === e.target.value;
    }
  });
  addFormInitial = JSON.stringify(addFormValues());
  $('#addBack').addEventListener('click', () => $('#backBtn').click());
  $('#addForm').addEventListener('submit', e => {
    e.preventDefault();
    const rule = {
      action: $('#fAction').value,
      direction: $('#fDirection').value,
      comment: $('#fComment').value.trim(),
    };
    if (mode.value === 'profile') rule.profile = $('#fProfile').value;
    else {
      rule.port = $('#fPort').value.trim();
      rule.protocol = $('#fProtocol').value;
      rule.from = $('#fFrom').value.trim();
    }
    if (state.editing) {
      requestPlan({ kind: 'edit-rule', number: state.editing.number,
        snapshot: state.editing.snapshot, rule });
    } else {
      const duration = Number(($('#fDuration') || {}).value || 0);
      requestPlan({ kind: 'rule', ...rule,
        ...(duration ? { tempMinutes: duration } : {}) });
    }
  });
}

/* ---------------- Presets ---------------- */

function renderPresets() {
  const presets = state.data.presets || [];
  content.innerHTML = `
    <p class="sub">A preset only prepares a plan. You review the exact commands and confirm before anything runs.</p>
    <div class="grid">${presets.map(p => `
      <div class="card preset-card">
        <h3>${esc(p.title)}</h3>
        <span class="pill ${p.risk === 'high' ? 'bad' : p.risk === 'medium' ? 'warn' : 'ok'}">${esc(p.risk)} risk</span>
        <p>${esc(p.description)}</p>
        <button class="btn" data-preset="${esc(p.id)}">Review plan...</button>
      </div>`).join('')}
      <div class="card preset-card">
        <h3>Custom port</h3>
        <span class="pill gold">your choice</span>
        <p>Allow or deny any port, range, protocol, address, or application profile with the Add Rule form.</p>
        <button class="btn ghost" id="customPreset">Open Add Rule</button>
      </div>
    </div>`;
  for (const btn of document.querySelectorAll('[data-preset]')) {
    btn.addEventListener('click', () => {
      const preset = presets.find(p => p.id === btn.dataset.preset);
      if (preset) requestPlan(JSON.parse(JSON.stringify(preset.request)));
    });
  }
  $('#customPreset').addEventListener('click', () => navigate('add'));
}

/* ---------------- Listening ---------------- */

function renderListening() {
  const allRows = state.data.listening || [];
  const rows = allRows.slice(0, 500); // render cap, as in the rules view
  content.innerHTML = `
    <p class="sub">Programs accepting connections on this computer. The firewall rules decide
    whether network traffic can actually reach them.${allRows.length > rows.length
      ? ` Showing the first ${fmt.format(rows.length)} of ${fmt.format(allRows.length)} listening ports.` : ''}</p>
    ${rows.length ? `<div class="table-wrap" id="listenBody"><table>
      <thead><tr><th>Port</th><th>Protocol</th><th>Address</th><th>Service</th><th>Program</th><th>Exposure</th><th></th></tr></thead>
      <tbody>${rows.map(r => `<tr>
        <td><strong>${fmt.format(r.port)}</strong></td>
        <td>${esc(r.protocol.toUpperCase())}</td>
        <td class="mono">${esc(r.address)}</td>
        <td>${esc(r.service || '')}</td>
        <td>${esc(r.process || 'Unknown')}</td>
        <td><span class="pill ${r.loopback ? 'dim' : 'warn'}">${esc(r.exposure)}</span></td>
        <td><div class="toolbar toolbar-flush">
          <button class="btn ghost small" data-listen-allow="${r.port}:${r.protocol}">Allow...</button>
          <button class="btn ghost small" data-listen-deny="${r.port}:${r.protocol}">Deny...</button>
        </div></td></tr>`).join('')}</tbody></table></div>`
    : '<div class="empty" id="listenBody">No listening ports were detected.</div>'}`;
  const wire = (attr, action) => {
    for (const btn of document.querySelectorAll(`[data-listen-${attr}]`)) {
      btn.addEventListener('click', async () => {
        const draft = state.addDraft;
        const draftMeaningful = draft && (draft.port || draft.comment || draft.from
          || draft.action !== 'allow' || draft.direction !== 'in'
          || draft.mode === 'profile' || draft.protocol !== 'tcp');
        if (draftMeaningful) {
          const ok = await backLawConfirm({
            title: 'Discard unsaved rule changes?',
            body: 'The Add Rule form has unsaved changes. Discard them and prepare this rule, or keep editing?',
            keepLabel: 'Keep editing', discardLabel: 'Discard changes',
          });
          if (!ok) return;
          state.addDraft = null; addFormInitial = null;
        }
        const [port, protocol] = btn.dataset[`listen${attr[0].toUpperCase()}${attr.slice(1)}`].split(':');
        state.prefill = { action, direction: 'in', port, protocol };
        navigate('add');
      });
    }
  };
  wire('allow', 'allow');
  wire('deny', 'deny');
}


/* ---------------- Blocked attempts log ---------------- */

let logLoadBusy = false;
async function loadLog(admin) {
  if (logLoadBusy) return;
  logLoadBusy = true;
  const box = $('#logBody');
  if (box) box.innerHTML = '<div class="loading"><div class="spinner"></div><span>Reading firewall log...</span></div>';
  try {
    state.logData = await api.logRead(admin);
  } catch (e) {
    state.logData = { entries: [], error: cleanError(e) };
  } finally { logLoadBusy = false; }
  if (state.view === 'log') drawLog();
}

/* Mirror of core.allowSpecForLog: only an inbound block with a valid
   source address can become an inbound allow plan. An outbound block
   or an invalid source must not even show the button (it would build
   the wrong rule, or always fail in the main process). */
function logAllowSpec(e) {
  if (!e || e.action !== 'block') return null;
  if (!e.ifaceIn || e.ifaceOut) return null;
  if (e.protocol !== 'tcp' && e.protocol !== 'udp') return null;
  const port = Number(e.dstPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const src = String(e.src || '');
  const v4 = src.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  const v4ok = v4 && v4.slice(1).every(o => Number(o) <= 255
    && !(o.length > 1 && o.startsWith('0')));
  const v6ok = src.includes(':') && /^[0-9A-Fa-f:.]+$/.test(src);
  if (!v4ok && !v6ok) return null;
  return { kind: 'rule', action: 'allow', direction: 'in',
    port: String(port), protocol: e.protocol, from: src,
    comment: 'FirewallForge log allow' };
}

function drawLog() {
  const box = $('#logBody');
  if (!box) return;
  const data = state.logData;
  if (!data) { box.innerHTML = '<div class="empty">Load the firewall log to see blocked attempts.</div>'; return; }
  if (data.error) {
    box.innerHTML = `<div class="alert danger"><h3>Could not read the log</h3><p>${esc(data.error)}</p></div>`;
    return;
  }
  if (data.needsAdmin) {
    box.innerHTML = `<div class="alert"><h3>Log needs administrator approval</h3>
      <p>Reading the firewall log needs approval on this system. The exact read-only command is
      <span class="mono">${esc(data.command)}</span>.</p>
      <p><button class="btn" id="logAdminBtn">Load log with administrator approval</button></p></div>`;
    $('#logAdminBtn').addEventListener('click', () => loadLog(true));
    return;
  }
  if (data.missing) {
    box.innerHTML = `<div class="empty">${esc(data.message)}</div>`;
    return;
  }
  const f = state.logFilter;
  const q = f.query.trim().toLowerCase();
  const rows = (data.entries || []).filter(e =>
    (f.action === 'all' || e.action === f.action)
    && (!q || [e.time, e.action, e.src, e.dst, e.protocol, e.srcPort, e.dstPort, e.ifaceIn]
      .join(' ').toLowerCase().includes(q)));
  const shown = rows.slice(0, 500);
  box.innerHTML = rows.length ? `
    <p class="sub">Showing ${fmt.format(shown.length)} of ${fmt.format(rows.length)} matching log entries
    (${fmt.format((data.entries || []).length)} loaded, newest first).${data.truncated
      ? ' Only the most recent part of the log file was read.' : ''}
    "Allow plan" prepares a reviewed rule for that source address and port; nothing runs until you confirm.</p>
    <div class="table-wrap"><table>
      <thead><tr><th>Time</th><th>Result</th><th>From</th><th>To port</th><th>Protocol</th><th>Interface</th><th></th></tr></thead>
      <tbody>${shown.map(e => {
        const idx = data.entries.indexOf(e);
        const canAllow = Boolean(logAllowSpec(e));
        return `<tr>
          <td>${esc(e.time)}</td>
          <td><span class="pill ${e.action === 'block' ? 'bad' : e.action === 'allow' ? 'ok' : 'dim'}">${esc(e.action.toUpperCase())}</span></td>
          <td class="mono">${esc(e.src)}${e.srcPort ? `:${fmt.format(e.srcPort)}` : ''}</td>
          <td><strong>${e.dstPort ? fmt.format(e.dstPort) : ''}</strong></td>
          <td>${esc(e.protocol.toUpperCase())}</td>
          <td>${esc(e.ifaceIn || '')}</td>
          <td>${canAllow ? `<button class="btn ghost small" data-log-allow="${idx}">Allow plan...</button>` : ''}</td>
        </tr>`;
      }).join('')}</tbody></table></div>`
    : `<div class="empty">${(data.entries || []).length
        ? 'No log entries match this search. Clear the search or change the filter.'
        : 'No blocked or allowed attempts were found in the recent firewall log.'}</div>`;
  for (const btn of document.querySelectorAll('[data-log-allow]')) {
    btn.addEventListener('click', () => {
      const entry = data.entries[Number(btn.dataset.logAllow)];
      const spec = logAllowSpec(entry);
      if (!spec) return;
      requestPlan(spec);
    });
  }
}

function renderLog() {
  const f = state.logFilter;
  content.innerHTML = `
    <div class="toolbar">
      <input type="search" id="logSearch" placeholder="Search log (address, port, protocol...)"
        value="${esc(f.query)}" aria-label="Search firewall log">
      <select id="logAction" aria-label="Filter by result">
        ${[['all', 'All results'], ['block', 'Blocked'], ['allow', 'Allowed'], ['audit', 'Audit'], ['limit', 'Limited']]
          .map(([v, label]) => `<option value="${v}" ${f.action === v ? 'selected' : ''}>${label}</option>`).join('')}
      </select>
      <button class="btn ghost" id="logReload">Reload log</button>
    </div>
    <div id="logBody"></div>`;
  $('#logSearch').addEventListener('input', e => { f.query = e.target.value; drawLog(); });
  $('#logAction').addEventListener('change', e => { f.action = e.target.value; drawLog(); });
  $('#logReload').addEventListener('click', () => loadLog(false));
  if (state.logData) drawLog(); else loadLog(false);
}

/* ---------------- Network profiles ---------------- */

let profilesLoadSeq = 0;
let profilesBusyUi = false;
async function loadProfiles() {
  const seq = ++profilesLoadSeq;
  try {
    const data = await api.profilesList();
    if (seq !== profilesLoadSeq) return;
    state.profilesData = data.profiles;
  } catch (e) {
    if (seq !== profilesLoadSeq) return;
    state.profilesData = [];
    toast(cleanError(e));
  }
  if (state.view === 'profiles') drawProfiles();
}

function drawProfiles() {
  const box = $('#profilesBody');
  if (!box) return;
  const profiles = state.profilesData || [];
  box.innerHTML = profiles.length ? `<div class="grid">${profiles.map(p => `
    <div class="card preset-card">
      <h3>${esc(p.name)}</h3>
      <p>${fmt.format(p.ruleCount)} rule(s). Default incoming ${esc(p.defaults.incoming || 'unchanged')},
      outgoing ${esc(p.defaults.outgoing || 'unchanged')}.
      ${p.createdAt ? `Saved ${esc(new Date(p.createdAt).toLocaleString('en-US'))}.` : ''}</p>
      <div class="row-actions">
        <button class="btn small" data-profile-switch="${esc(p.name)}">Switch to this profile...</button>
        <button class="btn ghost small" data-profile-apply="${esc(p.name)}">Add missing rules...</button>
        <button class="btn ghost small" data-profile-delete="${esc(p.name)}">Delete profile</button>
      </div>
    </div>`).join('')}</div>`
    : `<div class="empty">No network profiles saved yet. Set up your rules, then save them above
       as for example "Home" or "Public". Switching later is always a reviewed plan.</div>`;
  for (const btn of document.querySelectorAll('[data-profile-switch]')) {
    btn.addEventListener('click', () =>
      requestPlan({ kind: 'profile-switch', name: btn.dataset.profileSwitch, mode: 'replace' }));
  }
  for (const btn of document.querySelectorAll('[data-profile-apply]')) {
    btn.addEventListener('click', () =>
      requestPlan({ kind: 'profile-switch', name: btn.dataset.profileApply, mode: 'add' }));
  }
  for (const btn of document.querySelectorAll('[data-profile-delete]')) {
    btn.addEventListener('click', async () => {
      if (profilesBusyUi) return;
      const name = btn.dataset.profileDelete;
      const ok = await backLawConfirm({
        title: `Delete network profile "${name}"?`,
        body: 'Only the saved profile is deleted. Your current firewall rules are not changed.',
        keepLabel: 'Keep profile', discardLabel: 'Delete profile',
      });
      if (!ok) return;
      profilesBusyUi = true;
      try {
        await api.profilesDelete(name);
        toast(`Network profile "${name}" deleted. Current rules were not changed.`);
        await loadProfiles();
      } catch (e) { toast(cleanError(e)); }
      finally { profilesBusyUi = false; }
    });
  }
}

function renderProfiles() {
  content.innerHTML = `
    <div class="card">
      <h3 class="form-title">Save current rules as a network profile</h3>
      <p class="sub">A network profile stores the current rules and default policies on this computer,
      for example a relaxed "Home" set and a strict "Public" set. Switching to a profile later always
      shows a plan with exact commands first: "Switch" replaces the current rules with the profile,
      "Add missing rules" only adds what is missing. Nothing is applied silently.
      Saving needs a current rule list: on systems where reading the status needs
      administrator approval, saving may ask approval for the read-only commands
      <span class="mono">pkexec ufw status verbose</span> and
      <span class="mono">pkexec ufw status numbered</span> first; cancelling saves nothing.</p>
      <div class="toolbar">
        <input type="text" id="profileName" placeholder="Profile name, for example Home or Public"
          maxlength="64" aria-label="Network profile name">
        <button class="btn" id="profileSave">Save current rules</button>
      </div>
    </div>
    <div class="grid-spaced" id="profilesBody">
      <div class="loading"><div class="spinner"></div><span>Loading network profiles...</span></div>
    </div>`;
  $('#profileSave').addEventListener('click', async () => {
    if (profilesBusyUi) return;
    const name = $('#profileName').value.trim();
    if (!name) { toast('Enter a profile name first, for example Home or Public.'); return; }
    const exists = (state.profilesData || [])
      .some(p => p.name.toLowerCase() === name.toLowerCase());
    if (exists) {
      const ok = await backLawConfirm({
        title: `Replace network profile "${name}"?`,
        body: 'A profile with this name already exists. Replace it with the current rules?',
        keepLabel: 'Keep existing', discardLabel: 'Replace profile',
      });
      if (!ok) return;
    }
    profilesBusyUi = true;
    try {
      const result = await api.profilesSave(name);
      toast(`Network profile "${result.name}" ${result.replaced ? 'updated' : 'saved'} `
        + `(${fmt.format(result.ruleCount)} rules`
        + `${result.skipped && result.skipped.length
          ? `; ${fmt.format(result.skipped.length)} rule(s) could not be saved and were skipped` : ''}).`);
      $('#profileName').value = '';
      await loadProfiles();
    } catch (e) { toast(cleanError(e)); }
    finally { profilesBusyUi = false; }
  });
  loadProfiles();
}

/* ---------------- Guide and Support ---------------- */

function renderGuide() {
  content.innerHTML = `<div class="card guide">${(window.FF_GUIDE || [])
    .map(([title, body]) => `<h3>${esc(title)}</h3><p>${esc(body)}</p>`).join('')}</div>`;
}

function renderSupport() {
  content.innerHTML = `
    <div class="grid">
      <div class="card"><h3>Free version</h3>
        <p>FirewallForge is free to use. Status, rules, presets, listening ports, plan review, backup and restore,
        blocked-attempts log, edit/duplicate/reorder, temporary rules, network
        profiles, and report export are complete in the free version.</p></div>
      <div class="card"><h3>Pro and sponsor</h3>
        <p>A Pro path is prepared in the architecture. There is no checkout, no Pro price,
        and no license activation active in this release, and no fake checkout is shown.
        You can support A.R.J voluntarily through the coffee icon in this app, which opens the official donate page. No feature is locked behind a donation.</p></div>
      <div class="card"><h3>Project</h3>
        <dl class="kv">
          <dt>Owner</dt><dd>A.R.J</dd>
          <dt>License</dt><dd>Proprietary A.R.J license</dd>
          <dt>Version</dt><dd>1.0.12 (unsigned build)</dd>
        </dl></div>
      <div class="card"><h3>Contributor credit</h3>
        <p>A verified bug reporter may opt in to be credited by chosen display name and GitHub
        profile as a development contributor. A.R.J remains the owner. See CONTRIBUTING.md in the
        repository for the policy.</p></div>
    </div>`;
}

buildNav();
refresh(false);

/* ---------- Back law (2026-12-17) ----------
   Internal Back/navigation is immediate unless unsaved changes or a running
   operation would be lost; then a clear Keep/Discard (or Stay/Cancel)
   choice is shown. The renderer also reports dirty/running state to the
   main process, which asks Stay / Exit before the window closes. */
function backLawConfirm({ title, body, keepLabel = 'Keep editing', discardLabel = 'Discard' }) {
  return new Promise(resolve => {
    const overlay = document.createElement('div');
    overlay.setAttribute('role', 'alertdialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-label', title);
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;display:flex;' +
      'align-items:center;justify-content:center;padding:18px;box-sizing:border-box;' +
      'background:rgba(0,0,0,.72)';
    const card = document.createElement('div');
    card.style.cssText = 'box-sizing:border-box;width:min(440px,92vw);max-height:88vh;overflow:auto;' +
      'background:linear-gradient(160deg,#1c1a17,#0a0a0c 55%);color:#f5efe2;' +
      'border:1px solid #e8b33c;border-radius:16px;padding:22px;' +
      'box-shadow:0 18px 50px rgba(0,0,0,.65),inset 0 1px 0 rgba(255,255,255,.14);' +
      'font:15px/1.5 system-ui,sans-serif';
    const h = document.createElement('h2');
    h.textContent = title;
    h.style.cssText = 'margin:0 0 10px;font-size:19px;color:#ffd977;overflow-wrap:anywhere';
    const p = document.createElement('p');
    p.textContent = body;
    p.style.cssText = 'margin:0 0 18px;color:#e8e0cd;overflow-wrap:anywhere';
    const row = document.createElement('div');
    row.style.cssText = 'display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap';
    const keep = document.createElement('button');
    keep.type = 'button'; keep.textContent = keepLabel;
    keep.style.cssText = 'min-height:44px;padding:10px 18px;border-radius:10px;cursor:pointer;' +
      'background:transparent;color:#ffd977;border:1px solid #e8b33c;font:inherit;font-weight:600';
    const discard = document.createElement('button');
    discard.type = 'button'; discard.textContent = discardLabel;
    discard.style.cssText = 'min-height:44px;padding:10px 18px;border-radius:10px;cursor:pointer;' +
      'background:linear-gradient(160deg,#ff4d55,#b3001b);color:#fff;border:1px solid #ff8a90;' +
      'font:inherit;font-weight:700;box-shadow:inset 0 1px 0 rgba(255,255,255,.35)';
    const done = value => {
      document.removeEventListener('keydown', onKey, true);
      overlay.remove();
      resolve(value);
    };
    const onKey = e => {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); done(false); }
    };
    document.addEventListener('keydown', onKey, true);
    keep.addEventListener('click', () => done(false));
    discard.addEventListener('click', () => done(true));
    overlay.addEventListener('click', e => { if (e.target === overlay) done(false); });
    row.append(keep, discard);
    card.append(h, p, row);
    overlay.appendChild(card);
    document.body.appendChild(overlay);
    keep.focus();
  });
}
let __backLawLastState = '';
function backLawReport(bridge, dirty, running, detail) {
  const state = { dirty: !!dirty, running: !!running, detail: detail || '' };
  const key = JSON.stringify(state);
  if (key === __backLawLastState) return;
  __backLawLastState = key;
  try {
    if (bridge && typeof bridge.reportExitState === 'function') bridge.reportExitState(state);
  } catch { /* main process also tracks running work itself */ }
}
function backLawWatch(bridge, check) {
  const tick = () => {
    try {
      const r = check() || {};
      backLawReport(bridge, r.dirty, r.running, r.detail);
    } catch { /* a transient DOM state must never break the app */ }
  };
  tick();
  setInterval(tick, 600);
}

backLawWatch(window.firewallForge, () => {
  const draft = state.addDraft;
  const draftDirty = !!draft && !!(draft.port || draft.comment || draft.from ||
    draft.action !== 'allow' || draft.direction !== 'in' || draft.mode === 'profile' ||
    draft.protocol !== 'tcp');
  const dirty = addFormDirty() || draftDirty;
  return { dirty, detail: dirty ? 'The Add Rule form has unsaved changes.' : '' };
});
