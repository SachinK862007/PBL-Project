/**
 * SecureBrowse — Full Details dashboard controller.
 *
 * One section is visible at a time; the sidebar switches panels without
 * vertical scrolling through the whole application. Every statistic comes from
 * the local security-event store or the live engine state — nothing is seeded.
 *
 * The local account is verified here, inside an extension page. The password
 * and secret key are never sent to the Python host or stored in plaintext.
 */

import { DEFAULT_SETTINGS, ENGINE_VERSION, EVENT_TYPE, LEVEL, LEVEL_LABEL } from '../lib/constants.js';
import {
  changePassword,
  changeSecretKey,
  changeUsername,
  createLock,
  lockSummary,
  removeLock,
  validatePasswordRules,
  validateSecretKeyRules,
  validateUsernameRules,
} from '../lib/lock.js';
import { getEvents, getSettings } from '../lib/storage.js';
import {
  feedHealthLine,
  feedStateText,
  formatCount,
  threatIntelSummary,
} from '../lib/threat_health.js';
import { applyTheme, currentTheme, initTheme, saveTheme } from '../lib/theme.js';

const $ = (id) => document.getElementById(id);

const LEVEL_TONE = {
  low: 'tone-success',
  caution: 'tone-warning',
  high: 'tone-danger',
  blocked: 'tone-danger',
  unavailable: 'tone-neutral',
  info: 'tone-neutral',
};

const EVENT_LABEL = {
  [EVENT_TYPE.BLOCKED]: 'Website blocked',
  [EVENT_TYPE.WARNING]: 'Warning shown',
  [EVENT_TYPE.SCANNED]: 'URL scanned',
  [EVENT_TYPE.OVERRIDE]: 'Override approved',
  [EVENT_TYPE.OVERRIDE_DENIED]: 'Override denied',
  [EVENT_TYPE.PROTECTION_ON]: 'Protection enabled',
  [EVENT_TYPE.PROTECTION_OFF]: 'Protection disabled',
  [EVENT_TYPE.FAILED]: 'Detection error',
  [EVENT_TYPE.BLOCKLIST_ADD]: 'Blocklist updated',
  [EVENT_TYPE.BLOCKLIST_REMOVE]: 'Blocklist updated',
  [EVENT_TYPE.THREAT_UPDATE]: 'Threat intelligence',
};

const SECTIONS = {
  overview: ['Overview', 'Live protection state from your local engine.'],
  blocked: ['Blocked Websites', 'Every website SecureBrowse actually stopped.'],
  scanner: ['URL Scanner', 'Check a link immediately with the local engine.'],
  activity: ['Security Activity', 'Every event recorded on this device.'],
  settings: ['Protection Settings', 'Control real-time protection and local retention.'],
  engine: ['Detection Engine', 'Native host, heuristics and model status.'],
  testlab: ['Security Test Lab', 'Prove the real detection and blocking paths with a reserved test host.'],
  account: ['Local Account & Security', 'Credentials used for one-time high-risk overrides.'],
  privacy: ['Privacy & Data Management', 'What is stored locally and how to remove it.'],
  about: ['About SecureBrowse', 'Version, architecture, permissions and limits.'],
};

const state = {
  settings: null,
  lock: { configured: false },
  events: [],
  health: null,
  tabState: null,
  blocklist: [],
  blocklistLoaded: false,
  threat: null,
  threatRules: 0,
  section: 'overview',
  accountMode: null,
  test: null,
  testRunning: null,
  testError: null,
};

/* ------------------------------------------------------------------ helpers */

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

async function send(message) {
  try {
    const response = await chrome.runtime.sendMessage(message);
    if (!response) {
      return {
        ok: false,
        error: 'no_response',
        message: 'The extension background returned no response. Reload the extension at chrome://extensions and reopen this page.',
      };
    }
    return response;
  } catch (error) {
    const text = chrome.runtime.lastError?.message || error?.message || 'unknown error';
    // Never let a control fail silently: keep the real reason in the console.
    console.error('[SecureBrowse] message failed:', message?.type, text);
    return {
      ok: false,
      error: 'message_failed',
      message: `Could not reach the extension background (${text}). Reload the extension at chrome://extensions and reopen this page.`,
    };
  }
}

let toastTimer = null;
function toast(text) {
  const node = $('toast');
  node.textContent = text;
  node.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    node.hidden = true;
  }, 3200);
}

function formatDateTime(iso) {
  const stamp = Date.parse(iso);
  if (!Number.isFinite(stamp)) return '—';
  return new Date(stamp).toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

function eventTime(event) {
  if (event?.date && event?.time) return `${event.date} ${event.time}`;
  return formatDateTime(event?.timestamp);
}

function eventStamp(event) {
  const stamp = Date.parse(event?.timestamp);
  return Number.isFinite(stamp) ? stamp : 0;
}

function setText(node, value) {
  if (node) node.textContent = String(value ?? '');
}

function visible(node, show) {
  if (node) node.hidden = !show;
}

/* -------------------------------------------------------------------- data */

async function loadSettings() {
  state.settings = await getSettings();
  return state.settings;
}

async function loadLock() {
  state.lock = await lockSummary();
  return state.lock;
}

async function loadEvents() {
  state.events = await getEvents();
  return state.events;
}

async function loadHealth() {
  const response = await send({ type: 'sb:health' });
  state.health = {
    online: Boolean(response?.ok && response.online),
    modelAvailable: response?.modelAvailable ?? null,
    info: response?.info || null,
    reason: response?.reason || null,
    blocklistSize: Number(response?.blocklistSize) || 0,
    rules: Number(response?.rules) || 0,
    blockRules: Number(response?.blockRules) || 0,
    threatRules: Number(response?.threatRules) || 0,
    rulesReady: Boolean(response?.rulesReady),
    threat: response?.threat || response?.info?.threat_intel || null,
  };
  if (state.health.threat) state.threat = state.health.threat;
  return state.health;
}

async function loadThreatStatus() {
  const response = await send({ type: 'sb:threatStatus' });
  if (response?.ok && response.status) state.threat = response.status;
  else if (response?.status) state.threat = response.status;
  return state.threat;
}

async function loadTestLab() {
  const response = await send({ type: 'sb:testStatus' });
  state.testError = response?.ok ? null : testErrorText(response, 'The service worker did not answer.');
  state.test = response?.ok
    ? response
    : {
        ok: false,
        enabled: false,
        indicators: 0,
        testRules: 0,
        results: [],
        diagnostics: null,
        engineOk: false,
        engineError: state.testError,
      };
  return state.test;
}

function computeStats() {
  const events = state.events;
  const blocked = events.filter(
    (event) => event.eventType === EVENT_TYPE.BLOCKED || event.action === 'Blocked',
  ).length;
  const warnings = events.filter((event) => event.eventType === EVENT_TYPE.WARNING).length;
  const high = events.filter((event) => event.level === LEVEL.HIGH).length;
  // A blocked navigation is a block, not a scan: only real assessments count
  // here, so the two numbers cannot inflate each other.
  const scanned = events.filter(
    (event) =>
      event.level !== 'info' &&
      event.eventType !== EVENT_TYPE.FAILED &&
      event.action !== 'Blocked',
  ).length;
  return { scanned, blocked, warnings, high };
}

function lastSuccessfulScanTime() {
  const event = state.events.find(
    (entry) =>
      entry.level !== 'info' &&
      entry.eventType !== EVENT_TYPE.FAILED &&
      entry.action !== 'Blocked' &&
      eventStamp(entry),
  );
  return event ? eventTime(event) : null;
}

/* ------------------------------------------------------------------ shell */

function renderShell() {
  setText($('sidebar-version'), ENGINE_VERSION);

  const theme = currentTheme();
  setText($('sidebar-theme-text'), theme === 'dark' ? 'Light theme' : 'Dark theme');
  const icon = $('sidebar-theme').querySelector('use');
  if (icon) icon.setAttribute('href', theme === 'dark' ? '#i-sun' : '#i-moon');
}

function showSection(name, { updateHash = true } = {}) {
  const key = SECTIONS[name] ? name : 'overview';
  state.section = key;
  document.querySelectorAll('[data-panel]').forEach((panel) => {
    panel.hidden = panel.dataset.panel !== key;
  });
  document.querySelectorAll('.nav-item').forEach((item) => {
    if (item.dataset.section === key) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  });
  setText($('page-title'), SECTIONS[key][0]);
  setText($('page-subtitle'), SECTIONS[key][1]);
  if (updateHash) history.replaceState(null, '', `${window.location.pathname}${window.location.search}#${key}`);
  window.scrollTo({ top: 0, behavior: 'auto' });

  if (key === 'overview') renderOverview();
  if (key === 'blocked') renderBlocked();
  if (key === 'activity') renderActivity();
  if (key === 'settings') renderSettings();
  if (key === 'engine') renderEngine();
  if (key === 'testlab') {
    renderTestLab();
    loadTestLab().then(() => renderTestLab());
  }
  if (key === 'account') renderAccount();
  if (key === 'privacy') renderPrivacy();
  if (key === 'about') renderAbout();
}

/* --------------------------------------------------------------- overview */

function renderProtection() {
  const enabled = Boolean(state.settings?.protectionEnabled);
  const switchNode = $('overview-protection-switch');
  switchNode.setAttribute('aria-checked', String(enabled));
  switchNode.setAttribute('aria-label', enabled ? 'Turn protection off' : 'Turn protection on');
  setText($('overview-protection'), enabled ? 'Protection ON' : 'Protection OFF');
  setText($('overview-protection-state'), enabled ? 'ON' : 'OFF');
  setText(
    $('overview-protection-note'),
    enabled
      ? 'Pages are assessed locally as they load.'
      : 'Real-time scanning is paused. Existing history and your account are kept.',
  );
  $('overview-protection-card').classList.toggle('is-off', !enabled);

  const modelReady = Boolean(state.health?.modelAvailable || state.health?.info?.model?.available);
  setText(
    $('overview-protection-health'),
    !enabled
      ? 'Protection is OFF — no pages are assessed.'
      : !state.health
        ? 'Checking local engine and ML model…'
        : `Local engine ${state.health.online ? 'connected' : 'offline'} · ML model ${modelReady ? 'ready' : 'unavailable'}`,
  );
}

function renderOverview() {
  renderProtection();
  const stats = computeStats();
  setText($('stat-scans'), stats.scanned);
  setText($('stat-blocked'), stats.blocked);
  setText($('stat-warnings'), stats.warnings);
  setText($('stat-high'), stats.high);

  const last = lastSuccessfulScanTime();
  setText(
    $('overview-last-scan-line'),
    last ? `Last completed scan: ${last}` : 'No completed scan recorded yet.',
  );

  renderCurrentSite();
}

function renderCurrentSite() {
  const result = state.tabState?.result || null;
  const levelNode = $('overview-site-level');
  const domainNode = $('overview-site-domain');
  const scoreNode = $('overview-site-score');
  const summaryNode = $('overview-site-summary');
  const reasonsNode = $('overview-site-reasons');

  if (!result) {
    setText(domainNode, 'No active website');
    setText(levelNode, 'Not analysed');
    levelNode.className = 'badge tone-neutral';
    setText(scoreNode, '—');
    setText(summaryNode, 'Open a page and SecureBrowse will report what it observed there.');
    reasonsNode.innerHTML = '';
    return;
  }

  const unavailable = result.analysis_complete === false;
  setText(domainNode, result.display_host || result.domain || 'Unknown host');
  setText(levelNode, unavailable ? 'Analysis Unavailable' : result.label || LEVEL_LABEL[result.level] || '—');
  levelNode.className = `badge ${unavailable ? 'tone-neutral' : LEVEL_TONE[result.level] || 'tone-neutral'}`;
  setText(scoreNode, unavailable ? '—' : Math.round(Number(result.score) || 0));
  setText(summaryNode, result.explanation?.summary || (unavailable
    ? 'The local engine did not answer. No safety claim is made.'
    : 'No explanation was returned with this result.'));

  const reasons = (result.explanation?.reasons || []).filter((reason) => reason.tone !== 'info');
  reasonsNode.innerHTML = reasons.slice(0, 5).map((reason) => `
    <p class="reason-item">
      <svg width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><use href="#i-alert"/></svg>
      <span><strong style="color: oklch(var(--foreground))">${esc(reason.label)}</strong> — ${esc(reason.detail)}</span>
    </p>`).join('');
}

async function loadTabState() {
  const requested = Number(new URLSearchParams(window.location.search).get('tab'));
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const candidates = [Number.isInteger(requested) && requested > 0 ? requested : null, tab?.id ?? null]
    .filter((id, index, all) => id != null && all.indexOf(id) === index);

  let response = null;
  for (const tabId of candidates) {
    const attempt = await send({ type: 'sb:getState', tabId });
    response ??= attempt;
    if (attempt?.ok && attempt.state?.result) {
      response = attempt;
      break;
    }
  }
  state.tabState = response?.ok ? response.state : null;
}

async function scanCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url || !/^https?:/i.test(tab.url)) {
    toast('The active tab is not a http or https page.');
    return;
  }
  const button = $('overview-scan-site');
  button.disabled = true;
  const response = await send({ type: 'sb:scan', url: tab.url });
  button.disabled = false;
  if (!response?.ok) {
    toast(response?.message || 'The local engine could not be reached.');
  } else {
    toast(response.result?.analysis_complete === false ? 'Analysis unavailable' : `Scanned: ${response.result?.label || 'result stored'}`);
    const refreshed = await send({ type: 'sb:getState', tabId: tab.id });
    if (refreshed?.ok) state.tabState = refreshed.state;
  }
  await loadEvents();
  renderOverview();
}

/* ---------------------------------------------------------------- blocked */

function blockedEvents() {
  return state.events.filter(
    (event) => event.action === 'Blocked' || event.eventType === EVENT_TYPE.BLOCKED,
  );
}

function matchesSearch(event, needle) {
  if (!needle) return true;
  const haystack = [
    event.domain, event.displayHost, event.primaryReason, event.reason,
    event.eventType, event.action, event.label,
  ].join(' ').toLowerCase();
  return haystack.includes(needle);
}

async function loadBlocklist() {
  const response = await send({ type: 'sb:getBlocklist' });
  state.blocklist = response?.ok ? response.entries || [] : [];
  state.threatRules = Number(response?.threatRules) || 0;
  state.blocklistLoaded = true;
  return state.blocklist;
}

function renderRules() {
  const list = $('blocklist-rules');
  const empty = $('blocklist-rules-empty');
  const entries = state.blocklist;

  const paused = state.settings?.protectionEnabled === false;
  setText(
    $('blocklist-rules-count'),
    `${entries.length} ${entries.length === 1 ? 'rule' : 'rules'}${paused ? ' · not enforced while protection is OFF' : ''}`,
  );
  visible(empty, entries.length === 0);
  visible(list, entries.length > 0);

  list.innerHTML = entries.map((entry) => {
    const threat = entry.source === 'threat';
    const label = threat
      ? 'Confirmed threat'
      : entry.source === 'manual'
        ? 'Added by you'
        : 'Bundled with SecureBrowse';
    return `
    <div class="rule-row">
      <div class="grow">
        <p class="record-domain mono">${esc(entry.host)}</p>
        <p class="record-meta">${label}${entry.reason && !threat ? ` · ${esc(entry.reason)}` : ''}</p>
      </div>
      <span class="badge ${threat ? 'tone-danger' : 'tone-neutral'}">${threat ? 'Confirmed threat' : 'Domain + subdomains'}</span>
      ${entry.source === 'manual' && entry.removable !== false
        ? `<button class="btn btn-outline btn-sm" type="button" data-unblock="${esc(entry.host)}">Unblock Website</button>`
        : '<span class="hint">Read-only</span>'}
    </div>`;
  }).join('');
}

async function renderBlocked() {
  if (!state.blocklistLoaded) await loadBlocklist();
  renderRules();

  const query = $('blocked-search').value.trim().toLowerCase();
  const level = $('blocked-filter').value;
  const sort = $('blocked-sort').value;

  let records = blockedEvents().filter((event) => matchesSearch(event, query));
  if (level !== 'all') records = records.filter((event) => event.level === level);
  records.sort((a, b) => (sort === 'oldest' ? eventStamp(a) - eventStamp(b) : eventStamp(b) - eventStamp(a)));

  setText($('blocked-count'), `${records.length} ${records.length === 1 ? 'record' : 'records'}`);
  const list = $('blocked-list');
  const empty = $('blocked-empty');
  visible(empty, records.length === 0);
  visible(list, records.length > 0);
  empty.textContent = blockedEvents().length === 0
    ? 'No websites have been blocked yet.'
    : 'No blocked websites match these filters.';

  list.innerHTML = records.map((event) => {
    const id = esc(event.id);
    const stored = (event.reasons || []).filter((reason) => reason.tone !== 'info');
    const reasons = stored.length
      ? `<ul class="reason-list">${stored.map((reason) => `<li><span class="reason-bullet"></span><span><strong>${esc(reason.label)}</strong> — ${esc(reason.detail)}</span></li>`).join('')}</ul>`
      : '<p class="hint" style="margin-top:8px">No individual indicators were stored for this event.</p>';
    return `
      <article class="record">
        <div class="record-head">
          <div class="grow">
            <p class="record-domain mono">${esc(event.displayHost || event.domain || '—')}</p>
            <p class="record-meta">${esc(eventTime(event))} · ${esc(EVENT_LABEL[event.eventType] || 'Website blocked')}</p>
          </div>
          <span class="badge ${LEVEL_TONE[event.level] || 'tone-neutral'}">${esc(event.label || 'High Risk')}</span>
          <span class="record-score">${event.score == null ? '—' : Math.round(Number(event.score))}</span>
          <button class="link-btn" type="button" data-record="${id}">Details</button>
        </div>
        <div class="record-detail" id="blocked-detail-${id}" hidden>
          ${reasons}
          <div class="kv-grid">
            <div class="kv"><span class="k">Risk category</span><span class="v">${esc(event.label || '—')}</span></div>
            <div class="kv"><span class="k">Score</span><span class="v tabular">${event.score == null ? '—' : `${Math.round(Number(event.score))}/100`}</span></div>
            <div class="kv"><span class="k">Detection method</span><span class="v">${esc(event.detectionSource || '—')}</span></div>
            <div class="kv"><span class="k">Action taken</span><span class="v">${esc(event.action || 'Blocked')}</span></div>
            <div class="kv"><span class="k">Triggered by</span><span class="v">${esc(event.source === 'manual' ? 'Manual scan' : 'Automatic protection')}</span></div>
            <div class="kv"><span class="k">Why</span><span class="v">${esc(event.reason || event.primaryReason || '—')}</span></div>
            <div class="kv"><span class="k">Model</span><span class="v">${esc(event.modelVersion || 'heuristic-only')}</span></div>
            <div class="kv"><span class="k">Engine</span><span class="v">v${esc(event.engineVersion || ENGINE_VERSION)}</span></div>
          </div>
        </div>
      </article>`;
  }).join('');
}

/* --------------------------------------------------------------- activity */

function activityMatchesType(event, filter) {
  if (filter === 'all') return true;
  if (filter === 'protection') {
    return event.eventType === EVENT_TYPE.PROTECTION_ON || event.eventType === EVENT_TYPE.PROTECTION_OFF;
  }
  const map = {
    scanned: EVENT_TYPE.SCANNED,
    blocked: EVENT_TYPE.BLOCKED,
    warning: EVENT_TYPE.WARNING,
    override: EVENT_TYPE.OVERRIDE,
    denied: EVENT_TYPE.OVERRIDE_DENIED,
    failed: EVENT_TYPE.FAILED,
  };
  return event.eventType === map[filter];
}

function renderActivity() {
  const query = $('activity-search').value.trim().toLowerCase();
  const type = $('activity-filter').value;
  const level = $('activity-level').value;
  const sort = $('activity-sort').value;

  let records = state.events.filter((event) => activityMatchesType(event, type));
  records = records.filter((event) => matchesSearch(event, query));
  if (level !== 'all') records = records.filter((event) => (event.level || 'info') === level);
  records.sort((a, b) => (sort === 'oldest' ? eventStamp(a) - eventStamp(b) : eventStamp(b) - eventStamp(a)));

  setText($('activity-count'), `${records.length} ${records.length === 1 ? 'event' : 'events'}`);
  const list = $('activity-list');
  visible($('activity-empty'), records.length === 0);
  visible(list, records.length > 0);
  $('activity-empty').textContent = state.events.length === 0
    ? 'No security events recorded yet.'
    : 'No events match these filters.';

  list.innerHTML = records.map((event) => {
    const id = esc(event.id);
    const stored = (event.reasons || []).filter((reason) => reason.tone !== 'info');
    const reasons = stored.length
      ? `<ul class="reason-list">${stored.map((reason) => `<li><span class="reason-bullet"></span><span><strong>${esc(reason.label)}</strong> — ${esc(reason.detail)}</span></li>`).join('')}</ul>`
      : '';
    return `
      <article class="record">
        <div class="record-head">
          <span class="mini-dot ${esc(event.level || '')}"></span>
          <div class="grow">
            <p class="record-domain mono">${esc(event.domain || '—')}</p>
            <p class="record-meta">${esc(eventTime(event))} · ${esc(EVENT_LABEL[event.eventType] || event.eventType || 'Event')}</p>
          </div>
          <span class="badge ${LEVEL_TONE[event.level] || 'tone-neutral'}">${esc(event.label || 'System')}</span>
          <span class="hint">${esc(event.action || '')}</span>
          <button class="link-btn" type="button" data-record="${id}">Details</button>
        </div>
        <div class="record-detail" id="activity-detail-${id}" hidden>
          ${reasons}
          <div class="kv-grid">
            <div class="kv"><span class="k">Reason</span><span class="v">${esc(event.reason || '—')}</span></div>
            <div class="kv"><span class="k">Score</span><span class="v tabular">${event.score == null ? '—' : `${Math.round(Number(event.score))}/100`}</span></div>
            <div class="kv"><span class="k">Detection method</span><span class="v">${esc(event.detectionSource || '—')}</span></div>
            <div class="kv"><span class="k">Model</span><span class="v">${esc(event.modelVersion || '—')}</span></div>
            <div class="kv"><span class="k">Engine</span><span class="v">${event.engineVersion ? `v${esc(event.engineVersion)}` : '—'}</span></div>
            <div class="kv"><span class="k">Stored URL</span><span class="v mono" style="font-size:11px">${esc(event.redactedUrl || event.domain || '—')}</span></div>
          </div>
        </div>
      </article>`;
  }).join('');
}

/* ---------------------------------------------------------------- scanner */

function normalizeInput(value) {
  const text = String(value || '').trim();
  if (!text) return '';
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`;
}

function resultTone(result) {
  if (result?.analysis_complete === false) return 'tone-neutral';
  return LEVEL_TONE[result?.level] || 'tone-neutral';
}

function connectionStatus(result) {
  if (!result?.scheme) return 'Unknown';
  return result.scheme === 'https'
    ? 'Encrypted (HTTPS) — TLS is not independently verified'
    : 'Not encrypted (HTTP) — connection security only, not a risk verdict';
}

function blockingStatus(result) {
  if (result?.threat_intel?.matched) {
    return `Confirmed threat — Chrome rule installed for ${result.threat_intel.indicator || result?.domain}`;
  }
  if (result?.blocked || (result?.blocklist?.matched && result.blocklist?.kind === 'block')) {
    return `Blocked by the local rule for ${result?.blocklist?.entry || result?.domain || 'this host'}`;
  }
  return 'No local blocking rule';
}

function resultCard(result) {
  const unavailable = result?.analysis_complete === false;
  const reasons = (result?.explanation?.reasons || []).filter((reason) => reason.tone !== 'info');
  return `
    <div class="result-card">
      <div class="result-head">
        <p class="mono record-domain grow">${esc(result?.display_host || result?.domain || result?.url || 'Unknown')}</p>
        <span class="badge ${resultTone(result)}">${esc(unavailable ? 'Analysis Unavailable' : result?.label || '—')}</span>
        <span class="result-score tabular">${unavailable ? '—' : Math.round(Number(result?.score) || 0)}</span>
      </div>
      <p class="hint" style="margin-top:6px">${esc(result?.explanation?.summary || (unavailable ? 'The local engine did not answer. No safety claim is made.' : ''))}</p>
      ${reasons.length ? `<ul class="reason-list">${reasons.slice(0, 8).map((reason) => `<li><span class="reason-bullet"></span><span><strong>${esc(reason.label)}</strong> — ${esc(reason.detail)}</span></li>`).join('')}</ul>` : ''}
      ${result?.analysis_complete === false || !result?.domain ? '' : `
      <div class="result-actions">
        ${result?.threat_intel?.matched
          ? '<span class="hint"><strong>Confirmed threat.</strong> A verified blocking rule is installed for this domain; it cannot be removed or overridden.</span>'
          : result?.blocked || (result?.blocklist?.matched && result.blocklist?.kind === 'block')
            ? '<span class="hint">A local blocking rule already covers this domain. Manage it under Blocked Websites.</span>'
            : `<button class="btn btn-outline btn-sm" type="button" data-block-host="${esc(result.domain)}">Block Website</button>
               <span class="hint">Blocks <strong>${esc(result.domain)}</strong> and all of its subdomains in Chrome.</span>`}
      </div>`}
      <div class="kv-grid">
        <div class="kv"><span class="k">Engine</span><span class="v">v${esc(result?.engine?.version || ENGINE_VERSION)}</span></div>
        <div class="kv"><span class="k">Model</span><span class="v">${result?.ml?.available ? `${esc(result.ml.label)} · ${Number(result.ml.probability_phishing ?? 0).toFixed(3)}` : 'unavailable'}</span></div>
        <div class="kv"><span class="k">Scan time</span><span class="v tabular">${result?.engine?.timing_ms ?? '—'} ms</span></div>
        <div class="kv"><span class="k">Connection</span><span class="v">${esc(connectionStatus(result))}</span></div>
        <div class="kv"><span class="k">Blocking status</span><span class="v">${esc(blockingStatus(result))}</span></div>
        <div class="kv"><span class="k">Threat intelligence</span><span class="v">${esc(threatIntelSummary(result?.threat_intel))}</span></div>
        <div class="kv"><span class="k">Local blocklist</span><span class="v">${result?.blocklist?.matched && result.blocklist.kind === 'block' ? `match: ${esc(result.blocklist.entry)}` : 'no match'}</span></div>
        <div class="kv"><span class="k">Stored URL</span><span class="v mono" style="font-size:11px">${esc(result?.redacted_url || result?.domain || '')}</span></div>
      </div>
    </div>`;
}

async function blockDomain(host, button) {
  if (!host) return;
  const original = button?.innerHTML;
  if (button) {
    button.disabled = true;
    button.textContent = 'Updating Protection…';
  }
  const response = await send({ type: 'sb:blockSite', host });

  if (!response?.ok) {
    if (button && original) {
      button.disabled = false;
      button.textContent = 'Could Not Block';
      setTimeout(() => {
        if (button.isConnected && original) button.innerHTML = original;
      }, 2600);
    }
    toast(response?.message || 'Chrome did not install the blocking rule.');
    return;
  }

  toast(
    response.already
      ? `${response.host} is already blocked`
      : `${response.host} blocked — domain and subdomains`,
  );
  await loadBlocklist();
  renderRules();
  await loadEvents();
  renderOverview();
  loadHealth().then(() => renderOverview());
}

async function unblockDomain(host, button) {
  if (!host) return;
  const original = button?.innerHTML;
  if (button) {
    button.disabled = true;
    button.textContent = 'Updating Protection…';
  }
  const response = await send({ type: 'sb:unblockSite', host });

  if (!response?.ok) {
    if (button && original) {
      button.disabled = false;
      button.innerHTML = original;
    }
    toast(response?.message || 'Chrome still reports the rule as active.');
    return;
  }

  toast(`${response.host} unblocked`);
  await loadBlocklist();
  renderRules();
  await loadEvents();
  renderOverview();
  loadHealth().then(() => renderOverview());
}

async function runScan(event) {
  event.preventDefault();
  const url = normalizeInput($('scan-url').value);
  const errorNode = $('scan-error');
  errorNode.hidden = true;

  if (!/^https?:\/\//i.test(url)) {
    errorNode.hidden = false;
    errorNode.textContent = 'Enter a http or https address.';
    return;
  }

  $('scan-button').disabled = true;
  setText($('scan-button-text'), 'Scanning…');
  visible($('scan-loading'), true);
  visible($('scan-empty'), false);
  $('scan-result').innerHTML = '';

  const response = await send({ type: 'sb:scan', url });
  visible($('scan-loading'), false);
  $('scan-button').disabled = false;
  setText($('scan-button-text'), 'Scan now');

  if (!response?.ok) {
    errorNode.hidden = false;
    errorNode.textContent = response?.message || 'The local engine did not answer. No result was produced.';
    visible($('scan-empty'), true);
    return;
  }
  $('scan-result').innerHTML = resultCard(response.result);
  await loadEvents();
  renderOverview();
}

async function runBatch() {
  const urls = [...new Set($('batch-input').value.split(/\r?\n/).map(normalizeInput).filter(Boolean))]
    .filter((url) => /^https?:\/\//i.test(url))
    .slice(0, 25);
  const container = $('batch-results');
  if (!urls.length) {
    container.innerHTML = '<p class="hint">Enter at least one http or https address.</p>';
    return;
  }
  $('batch-button').disabled = true;
  container.innerHTML = '<div class="inline-status"><span class="spinner"></span> Analysing locally…</div>';
  const response = await send({ type: 'sb:scanBatch', urls });
  $('batch-button').disabled = false;
  if (!response?.ok) {
    container.innerHTML = '<p class="hint">The local engine did not answer. No results were produced.</p>';
    return;
  }
  const results = [...(response.results || [])].sort(
    (a, b) => Number(a?.score ?? 0) - Number(b?.score ?? 0),
  );
  container.innerHTML = results.map((result) => `
    <div class="batch-item">
      <span class="mono grow truncate">${esc(result.domain || result.url || '—')}</span>
      <span class="badge ${resultTone(result)}">${esc(result.label || '—')}</span>
      <span class="tabular">${result.analysis_complete === false ? '—' : Math.round(Number(result.score) || 0)}</span>
    </div>`).join('') || '<p class="hint">No addresses could be analysed.</p>';
  await loadEvents();
  renderOverview();
}

/* --------------------------------------------------------------- settings */

function renderSettings() {
  const settings = state.settings || DEFAULT_SETTINGS;
  document.querySelectorAll('[data-setting]').forEach((button) => {
    button.setAttribute('aria-checked', String(Boolean(settings[button.dataset.setting])));
  });
  $('retention-select').value = String(settings.retentionDays ?? 30);
}

async function patchSettings(patch) {
  const response = await send({ type: 'sb:setSettings', patch });
  if (response?.ok) {
    state.settings = response.settings;
    renderSettings();
  } else {
    $('protection-error').hidden = false;
    $('protection-error').textContent = 'The setting could not be saved locally.';
  }
  return response;
}

async function toggleProtection(enabled) {
  const response = await send({ type: 'sb:setProtection', enabled });
  if (response?.ok) {
    state.settings = response.settings;
    renderShell();
    renderSettings();
    await loadEvents();
    renderOverview();
    toast(enabled ? 'Protection enabled' : 'Protection disabled — your account and history are unchanged');
  }
}

/* ----------------------------------------------------------------- engine */

function renderEngine() {
  const health = state.health;
  const info = health?.info || null;
  const online = Boolean(health?.online);

  const badge = $('engine-badge');
  badge.textContent = online ? 'Connected' : 'Not connected';
  badge.className = `badge ${online ? 'tone-success' : 'tone-danger'}`;

  const onlineNode = $('engine-online');
  onlineNode.textContent = online ? 'Connected to native host' : 'Not connected — analysis unavailable';
  onlineNode.style.color = online ? 'oklch(var(--success))' : 'oklch(var(--destructive))';

  setText($('engine-version'), info?.engine_version || ENGINE_VERSION);
  setText($('engine-scorer'), info?.scorer_version ? `indicator index v${info.scorer_version}` : '—');
  setText($('engine-features'), info?.feature_count != null ? info.feature_count : '—');
  setText(
    $('engine-blocklist'),
    info?.lists
      ? `${info.lists.blocklist_entries} blocked · ${info.lists.allowlist_entries} allowed`
      : `${health?.blocklistSize ?? 0} blocked`,
  );
  setText(
    $('engine-heuristic'),
    info?.heuristics
      ? `Active — ${info.heuristics.rules} checks`
      : online
        ? 'Active'
        : '—',
  );
  setText(
    $('engine-network'),
    'Threat-feed downloads only — addresses you visit are never sent',
  );
  setText(
    $('engine-installed-rules'),
    state.health?.rulesReady && health?.rules != null
      ? `${health.rules} installed in Chrome`
      : health?.rules
        ? `${health.rules} installed · not verified`
        : '—',
  );
  setText($('engine-last'), lastSuccessfulScanTime() || 'None yet');

  const errorNode = $('engine-error');
  if (!online && health?.reason) {
    errorNode.hidden = false;
    errorNode.textContent = `Engine error: ${health.reason}`;
  } else if (!online) {
    errorNode.hidden = false;
    errorNode.textContent = 'The native messaging host did not answer. Reinstall it with scripts/register_native_host.ps1.';
  } else {
    errorNode.hidden = true;
  }

  const model = info?.model;
  const modelNode = $('model-state');
  if (!health) {
    setText(modelNode, 'Checking…');
  } else if (model?.available) {
    setText(modelNode, 'Loaded and integrity-verified');
  } else {
    setText(modelNode, 'Unavailable — heuristics only');
  }
  modelNode.style.color = model?.available ? 'oklch(var(--success))' : 'oklch(var(--warning))';
  setText($('model-version'), model?.version || '—');
  setText($('model-algorithm'), model?.algorithm || '—');
  setText($('model-trained'), model?.trained_at ? formatDateTime(model.trained_at) : '—');
  const metrics = model?.metrics;
  setText(
    $('model-accuracy'),
    metrics?.accuracy != null ? `${(Number(metrics.accuracy) * 100).toFixed(2)}% on synthetic test split` : '—',
  );
  if (metrics?.caveat) setText($('model-caveat'), metrics.caveat);

  renderThreat();
}

const THREAT_STATE = {
  active: { label: 'Active', tone: 'tone-success', text: 'Active — checked locally on every analysis' },
  stale: { label: 'Stale', tone: 'tone-warning', text: 'Active, but the dataset is stale' },
  disabled: { label: 'Disabled', tone: 'tone-neutral', text: 'Disabled in Settings — no feed downloads' },
  unavailable: { label: 'Unavailable', tone: 'tone-neutral', text: 'Unavailable — no validated dataset on this device' },
};

function formatAge(hours) {
  if (hours == null || !Number.isFinite(Number(hours))) return 'unknown age';
  const value = Number(hours);
  if (value < 1) return `${Math.max(1, Math.round(value * 60))} min old`;
  if (value < 48) return `${Math.round(value)} h old`;
  return `${Math.round(value / 24)} days old`;
}

function renderThreat() {
  const threat = state.threat;
  const badge = $('threat-badge');
  const errorNode = $('threat-error');
  if (!badge) return;

  if (!threat) {
    badge.textContent = 'Checking…';
    badge.className = 'badge tone-neutral';
    setText($('threat-status'), 'Waiting for the local engine');
    setText($('threat-indicators'), '—');
    setText($('threat-updated'), '—');
    setText($('threat-freshness'), '—');
    setText($('threat-sources'), '—');
    setText($('threat-attempt'), '—');
    return;
  }

  const key = threat.display_status || threat.status || 'unavailable';
  const meta = THREAT_STATE[key] || THREAT_STATE.unavailable;
  badge.textContent = meta.label;
  badge.className = `badge ${meta.tone}`;

  setText($('threat-status'), meta.text);
  setText($('threat-indicators'), Number(threat.indicators) || 0);
  setText($('threat-updated'), threat.updated_at ? formatDateTime(threat.updated_at) : 'Never');
  setText(
    $('threat-freshness'),
    threat.indicators
      ? `${threat.stale ? 'Stale' : 'Fresh'} — ${formatAge(threat.age_hours)}. Refresh after ${threat.refresh_after_hours} h; stale after ${threat.stale_after_hours} h.`
      : 'No dataset yet.',
  );

  const sources = threat.sources || [];
  $('threat-sources').innerHTML = sources.length
    ? sources
        .map((source) => {
          // Every value here is a real measurement from the last download
          // attempt: HTTP status, bytes/lines received, hosts parsed, failure.
          const updated = source.last_ok_at ? formatDateTime(source.last_ok_at) : 'never';
          const error =
            source.last_ok === false && source.last_error
              ? ` · last error: ${source.last_error}`
              : '';
          return `<span class="threat-source"><strong>${esc(source.name)}</strong> — ${esc(feedStateText(source))} · ${esc(feedHealthLine(source))} · ${formatCount(source.indicators)} stored · last success ${esc(updated)}${esc(error)}</span>`;
        })
        .join('')
    : '<span class="threat-source">No sources recorded.</span>';

  const attempt = threat.last_attempt;
  setText(
    $('threat-attempt'),
    threat.updating
      ? 'Update in progress — downloading public feed files…'
      : attempt
        ? `${attempt.ok ? 'Last update succeeded' : 'Last update failed'} — ${formatDateTime(attempt.at)}${attempt.message ? `. ${attempt.message}` : ''}`
        : 'No update has been attempted yet.',
  );

  const installed = state.health?.threatRules ?? state.threatRules;
  setText($('threat-rules'), `${Number(installed) || 0} domain${Number(installed) === 1 ? '' : 's'}`);

  if (threat.attribution?.length) {
    setText(
      $('threat-note'),
      `Sources: ${threat.attribution.join(' · ')}. Only feed files are downloaded; the addresses you visit are never sent.`,
    );
  }

  if (key !== 'unavailable' || threat.indicators) {
    errorNode.hidden = true;
  } else if (threat.last_attempt?.ok === false) {
    errorNode.hidden = false;
    errorNode.textContent = threat.last_attempt.message || 'The last threat-intelligence update failed.';
  }
}

async function updateThreatIntel() {
  const button = $('threat-update');
  if (!button || button.disabled) return;
  const text = $('threat-update-text');
  const spinner = $('threat-spinner');
  const errorNode = $('threat-error');

  button.disabled = true;
  spinner.hidden = false;
  text.textContent = 'Updating…';
  errorNode.hidden = true;

  const response = await send({ type: 'sb:threatUpdate' });

  spinner.hidden = true;
  text.textContent = 'Update Threat Intelligence';
  button.disabled = false;

  if (!response?.ok) {
    errorNode.hidden = false;
    errorNode.textContent = response?.message || 'The update failed.';
    if (response?.status) state.threat = response.status;
    renderThreat();
    toast(response?.message || 'Threat-intelligence update failed');
    return;
  }

  if (response.status) state.threat = response.status;
  await loadHealth();
  await loadBlocklist();
  renderThreat();
  renderEngine();
  renderBlocked();
  toast(`Threat intelligence updated — ${Number(response.indicators) || 0} indicators`);
}

async function testEngine() {
  const button = $('engine-test');
  button.disabled = true;
  await loadHealth();
  button.disabled = false;
  renderEngine();
  renderOverview();
  toast(state.health?.online ? 'Engine responded' : 'Engine did not respond');
}

/* --------------------------------------------------------------- test lab */

const TEST_ERROR_TEXT = Object.freeze({
  test_running: 'A Security Test Lab run is already in progress. Wait for it to finish.',
  test_mode_disabled: 'Enable Test Mode before running this test.',
  unknown_message_type: 'The extension background is running older code. Reload the extension at chrome://extensions, then reopen this dashboard.',
  timeout: 'The local Python host did not answer in time. Try the action again — the packaged host can be slow on its first start.',
  host_unavailable: 'The local Python host is not connected. Re-register it with scripts/register_native_host.ps1, then restart Chrome.',
  disconnected: 'The local Python host disconnected. Re-register it with scripts/register_native_host.ps1, then restart Chrome.',
});

function testErrorText(response, fallback) {
  return TEST_ERROR_TEXT[response?.error] || response?.message || fallback;
}

function setTestProgress(text) {
  const node = $('test-progress');
  if (!node) return;
  node.hidden = !text;
  setText($('test-progress-text'), text || '');
}

function renderTestDiagnostics(lab) {
  const diag = lab?.diagnostics || null;
  const badge = $('test-diag-badge');

  if (!lab) {
    badge.textContent = 'Checking…';
    badge.className = 'badge tone-neutral';
    setText($('test-diag-sw'), 'Asking the extension background…');
    setText($('test-diag-host'), '—');
    setText($('test-diag-permission'), '—');
    setText($('test-diag-rules'), '—');
    setText($('test-diag-extension'), '—');
    setText($('test-diag-note'), '');
    return;
  }

  if (!lab.ok || !diag) {
    badge.textContent = 'No response';
    badge.className = 'badge tone-danger';
    setText($('test-diag-sw'), 'Did not answer');
    setText($('test-diag-host'), '—');
    setText($('test-diag-permission'), '—');
    setText($('test-diag-rules'), '—');
    setText($('test-diag-extension'), '—');
    setText(
      $('test-diag-note'),
      state.testError || 'Reload the extension at chrome://extensions, then reopen this dashboard.',
    );
    return;
  }

  const problems = [];
  if (diag.navigationPermission === false) problems.push('webNavigation is not granted');
  if (!diag.nativePortOpen) problems.push('native host port is closed');

  badge.textContent = problems.length ? 'Attention' : 'Ready';
  badge.className = `badge ${problems.length ? 'tone-warning' : 'tone-success'}`;
  setText($('test-diag-sw'), 'Answered');
  setText(
    $('test-diag-host'),
    diag.nativePortOpen
      ? (lab.engineOk ? 'Connected' : 'Port open — last call failed')
      : 'Not connected',
  );
  setText(
    $('test-diag-permission'),
    diag.navigationPermission === true
      ? 'Granted'
      : diag.navigationPermission === false
        ? 'Missing — reload the extension'
        : 'Unknown',
  );
  setText(
    $('test-diag-rules'),
    diag.dynamicRules == null
      ? '—'
      : `${diag.dynamicRules} total · ${diag.testRules ?? 0} temporary`,
  );
  setText($('test-diag-extension'), diag.extensionId || '—');
  setText(
    $('test-diag-note'),
    problems.length
      ? `${problems.join('; ')}. The native host manifest must allow chrome-extension://${diag.extensionId}/.`
      : `The native host manifest must allow chrome-extension://${diag.extensionId}/. No temporary rule should remain after a run.`,
  );
}

function renderTestLab() {
  const lab = state.test;
  const enabled = Boolean(lab?.enabled);
  const running = Boolean(lab?.running) || Boolean(state.testRunning);

  visible($('test-mode-banner'), enabled);

  const badge = $('test-status-badge');
  badge.textContent = enabled ? 'Test mode active' : 'Disabled';
  badge.className = `badge ${enabled ? 'tone-warning' : 'tone-neutral'}`;

  setText(
    $('test-mode-state'),
    enabled
      ? 'Enabled — temporary test indicators are active'
      : 'Disabled — no test indicator exists and no test rule is installed',
  );
  setText($('test-host'), lab?.host || 'securebrowse-test.invalid');
  setText($('test-indicator-count'), enabled ? Number(lab?.indicators) || 0 : 0);
  setText($('test-rule-count'), Number(lab?.testRules) || 0);
  setText(
    $('test-engine-state'),
    lab?.engineOk
      ? enabled
        ? 'Connected — temporary test store active'
        : 'Connected — test store off'
      : `Unavailable — ${lab?.engineError || 'the local engine did not answer'}`,
  );
  setText(
    $('test-last-run'),
    lab?.lastRun
      ? `${formatDateTime(lab.lastRun.at)} — ${lab.lastRun.kind === 'blocking' ? 'Blocking test' : 'Detection test'} ${lab.lastRun.passed ? 'passed' : 'failed'}`
      : 'Never',
  );

  renderTestDiagnostics(lab);

  const errorNode = $('test-error');
  const message = state.testError
    || lab?.storeError
    || (lab?.drift ? 'The temporary test store was missing, so test mode was switched off.' : null);
  if (message) {
    errorNode.hidden = false;
    errorNode.textContent = message;
  } else {
    errorNode.hidden = true;
  }

  const toggle = $('test-toggle');
  toggle.textContent = enabled ? 'Disable Test Mode' : 'Enable Test Mode';
  toggle.disabled = running;
  $('test-run-detection').disabled = running;
  $('test-run-blocking').disabled = running;
  $('test-remove-data').disabled = running;
  $('test-clear-results').disabled = running;

  renderTestResults(Array.isArray(lab?.results) ? lab.results : []);
}

function renderTestResults(runs) {
  const container = $('test-results');
  setText($('test-results-count'), `${runs.length} run${runs.length === 1 ? '' : 's'}`);
  visible($('test-results-empty'), runs.length === 0);

  container.innerHTML = runs.map((run) => {
    const checks = Array.isArray(run?.checks) ? run.checks : [];
    const title = run?.kind === 'blocking' ? 'Blocking test' : 'Detection test';
    const passed = run?.passed === true;

    const rows = checks.map((check) => `
      <div class="test-check">
        <span class="badge ${check.passed ? 'tone-success' : 'tone-danger'}">${check.passed ? 'PASS' : 'FAIL'}</span>
        <div class="test-check-body">
          <p class="test-check-label">${esc(check.label || check.id || 'Check')}</p>
          <p class="test-check-detail">${esc(check.detail || '')}</p>
        </div>
      </div>`).join('');

    const notes = [];
    if (run?.kind === 'detection') {
      if (run.classification) {
        notes.push(`<p class="test-run-note"><strong>Risk classification:</strong> ${esc(run.classification)}</p>`);
      }
      if (run.reason) {
        notes.push(`<p class="test-run-note"><strong>Detection reason:</strong> ${esc(run.reason)}</p>`);
      }
      if (run.productionUnchanged != null) {
        notes.push(`<p class="test-run-note"><strong>Production dataset:</strong> ${run.productionUnchanged
          ? `unchanged — ${esc(run.productionIndicatorsBefore)} indicators before and after the test`
          : 'changed during the run — check the threat-intelligence panel before trusting test mode'}</p>`);
      }
    } else {
      if (run?.errorCode) {
        notes.push(`<p class="test-run-note"><strong>Navigation result:</strong> <span class="mono">${esc(run.errorCode)}</span></p>`);
      }
      if (run?.ruleId) {
        notes.push(`<p class="test-run-note"><strong>Temporary rule:</strong> <span class="mono">${esc(run.ruleId)}</span> (reserved test id range ${esc(run.ruleRange || '')})</p>`);
      }
    }

    return `
      <div class="test-run ${passed ? '' : 'is-failed'}">
        <div class="test-run-head">
          <div>
            <p class="test-run-title">${esc(title)}</p>
            <p class="hint">${esc(formatDateTime(run?.at))}</p>
          </div>
          <span class="badge ${passed ? 'tone-success' : 'tone-danger'}">${passed ? 'All checks passed' : 'Failed'}</span>
        </div>
        ${rows}
        ${notes.join('')}
      </div>`;
  }).join('');
}

async function toggleTestMode() {
  const enabled = Boolean(state.test?.enabled);
  if (state.testRunning) return;
  const button = $('test-toggle');
  const original = button.textContent;
  button.disabled = true;
  button.textContent = enabled ? 'Disabling…' : 'Enabling…';
  setTestProgress(
    enabled
      ? 'Removing the temporary test store and any temporary Chrome rules…'
      : 'Starting the local Python host, then writing the temporary indicator store. The first start can take up to 30 seconds…',
  );

  const response = await send({ type: enabled ? 'sb:testDisable' : 'sb:testEnable' });

  setTestProgress(null);
  button.textContent = original;
  button.disabled = false;

  if (!response?.ok) {
    // Read the state back first, then keep the failure visible: loadTestLab()
    // clears the previous error when the service worker answers normally.
    await loadTestLab();
    state.testError = testErrorText(response, 'Test mode could not be changed.');
    renderTestLab();
    toast(state.testError);
    return;
  }

  state.testError = null;
  state.test = response;
  renderTestLab();
  toast(enabled ? 'Test Mode disabled — temporary rules removed' : 'Test Mode enabled with the reserved test host');
}

async function runLabTest(kind) {
  const blocking = kind === 'blocking';
  if (state.testRunning) return;
  const button = $(blocking ? 'test-run-blocking' : 'test-run-detection');
  const original = button.innerHTML;

  state.testRunning = kind;
  button.innerHTML = '<span class="spinner spinner-sm"></span> Running…';
  setTestProgress(
    blocking
      ? 'Installing a temporary rule, verifying it with getDynamicRules(), then waiting for Chrome to report the real navigation result…'
      : 'Running the reserved host through the real local detection pipeline. A cold host can take up to 30 seconds…',
  );
  renderTestLab();

  const response = await send({ type: blocking ? 'sb:testRunBlocking' : 'sb:testRunDetection' });

  state.testRunning = null;
  setTestProgress(null);
  button.innerHTML = original;
  if (response?.state) state.test = response.state;
  else await loadTestLab();
  state.testError = response?.ok ? null : testErrorText(response, 'The test could not run.');
  renderTestLab();

  if (!response?.ok) {
    toast(state.testError);
    return;
  }

  toast(
    response.run?.passed
      ? `${blocking ? 'Blocking' : 'Detection'} test passed`
      : `${blocking ? 'Blocking' : 'Detection'} test reported a failure — see the results below`,
  );
}

async function removeTestData() {
  const answer = await openConfirm({
    title: 'Remove all Security Test Lab data?',
    text: 'Deletes the temporary test indicator store, every temporary Chrome rule and all stored test results. Your local account, settings, security log, blocklist, allowlist and downloaded threat intelligence are kept.',
    requirePassword: false,
  });
  if (!answer) return;

  const response = await send({ type: 'sb:testRemoveData' });
  if (!response?.ok) {
    toast(testErrorText(response, 'Test data could not be removed.'));
    return;
  }
  state.testError = null;
  state.test = response;
  renderTestLab();
  if (response.storeError) {
    $('test-error').hidden = false;
    $('test-error').textContent = response.storeError;
  }
  toast(`Test data removed — ${Number(response.rulesRemoved) || 0} temporary rule(s) deleted`);
}

async function clearTestResults() {
  const response = await send({ type: 'sb:testClearResults' });
  if (!response?.ok) {
    toast(testErrorText(response, 'Test results could not be cleared.'));
    return;
  }
  state.testError = null;
  state.test = response;
  renderTestLab();
  toast('Test results cleared');
}

/* ---------------------------------------------------------------- account */

function renderAccount() {
  const configured = Boolean(state.lock?.configured);
  visible($('account-create'), !configured);
  visible($('account-profile'), configured);

  if (!configured) {
    $('account-form').hidden = true;
    return;
  }

  const badge = $('account-badge');
  badge.textContent = 'Configured';
  badge.className = 'badge tone-success';
  setText($('account-username'), state.lock.username || '—');
  setText($('account-created'), formatDateTime(state.lock.createdAt));
  setText($('account-password-updated'), formatDateTime(state.lock.passwordUpdatedAt));
  setText($('account-secret-updated'), formatDateTime(state.lock.secretUpdatedAt));

  const failures = Number(state.lock.failedAttempts) || 0;
  setText(
    $('account-attempts'),
    state.lock.cooldownActive
      ? `Temporarily locked after ${failures} failed attempts. Try again shortly.`
      : failures > 0
        ? `${failures} failed verification attempt${failures === 1 ? '' : 's'} recorded.`
        : 'No failed verification attempts.',
  );
}

function clearAccountCreationForm() {
  for (const id of ['acct-username', 'acct-password', 'acct-password-2', 'acct-secret', 'acct-secret-2']) {
    const node = $(id);
    node.value = '';
    if (node.type === 'text') node.type = node.id === 'acct-username' ? 'text' : 'password';
  }
}

function showAccountError(node, message) {
  node.hidden = false;
  node.textContent = message;
}

async function createAccount() {
  const errorNode = $('acct-error');
  errorNode.hidden = true;

  const username = $('acct-username').value.trim();
  const password = $('acct-password').value;
  const secretKey = $('acct-secret').value;

  const userCheck = validateUsernameRules(username);
  if (!userCheck.ok) return showAccountError(errorNode, userCheck.message);
  if (password !== $('acct-password-2').value) {
    return showAccountError(errorNode, 'The passwords do not match.');
  }
  const passCheck = validatePasswordRules(password);
  if (!passCheck.ok) return showAccountError(errorNode, passCheck.message);
  if (secretKey !== $('acct-secret-2').value) {
    return showAccountError(errorNode, 'The secret keys do not match.');
  }
  const secretCheck = validateSecretKeyRules(secretKey);
  if (!secretCheck.ok) return showAccountError(errorNode, secretCheck.message);

  $('acct-create').disabled = true;
  const response = await createLock({ username, password, secretKey });
  $('acct-create').disabled = false;
  if (!response.ok) return showAccountError(errorNode, response.message || 'The account could not be created.');

  clearAccountCreationForm();
  state.lock = await lockSummary();
  renderAccount();
  toast('Local account created');
}

const ACCOUNT_FORMS = {
  username: {
    title: 'Change username',
    description: 'Enter your current password, then choose a new username.',
    submit: 'Save username',
  },
  password: {
    title: 'Change password',
    description: 'Enter your current password, then choose a new one.',
    submit: 'Save password',
  },
  secret: {
    title: 'Change secret key',
    description: 'Enter your current password, then choose a new secret key.',
    submit: 'Save secret key',
  },
};

function openAccountForm(mode) {
  state.accountMode = mode;
  const form = $('account-form');
  form.hidden = false;
  $('account-form-error').hidden = true;
  $('account-current-password').value = '';
  $('account-new-username').value = '';
  $('account-new-password').value = '';
  $('account-new-password-2').value = '';
  $('account-new-secret').value = '';
  $('account-new-secret-2').value = '';

  $('account-username-field').hidden = mode !== 'username';
  $('account-password-fields').hidden = mode !== 'password';
  $('account-secret-fields').hidden = mode !== 'secret';

  const meta = ACCOUNT_FORMS[mode];
  setText($('account-form-title'), meta.title);
  setText($('account-form-desc'), meta.description);
  setText($('account-form-submit'), meta.submit);
  $('account-current-password').focus();
}

async function submitAccountForm() {
  const mode = state.accountMode;
  const errorNode = $('account-form-error');
  errorNode.hidden = true;
  const currentPassword = $('account-current-password').value;

  if (!currentPassword) return showAccountError(errorNode, 'Enter your current password.');

  let response;
  if (mode === 'username') {
    const username = $('account-new-username').value.trim();
    const rules = validateUsernameRules(username);
    if (!rules.ok) return showAccountError(errorNode, rules.message);
    response = await changeUsername({ currentPassword, newUsername: username });
    if (response.ok) toast('Username updated');
  } else if (mode === 'password') {
    const next = $('account-new-password').value;
    if (next !== $('account-new-password-2').value) {
      return showAccountError(errorNode, 'The new passwords do not match.');
    }
    const rules = validatePasswordRules(next);
    if (!rules.ok) return showAccountError(errorNode, rules.message);
    response = await changePassword({ currentPassword, newPassword: next });
    if (response.ok) toast('Password updated');
  } else if (mode === 'secret') {
    const next = $('account-new-secret').value;
    if (next !== $('account-new-secret-2').value) {
      return showAccountError(errorNode, 'The new secret keys do not match.');
    }
    const rules = validateSecretKeyRules(next);
    if (!rules.ok) return showAccountError(errorNode, rules.message);
    response = await changeSecretKey({ currentPassword, newSecretKey: next });
    if (response.ok) toast('Secret key updated');
  }

  if (!response?.ok) {
    return showAccountError(errorNode, response?.message || 'The current password was not accepted.');
  }
  $('account-form').hidden = true;
  state.lock = await lockSummary();
  renderAccount();
}

async function removeLocalAccount() {
  if (!state.lock?.configured) return;
  const answer = await openConfirm({
    title: 'Remove the local account?',
    text: 'The password and secret key will be deleted. Security history and settings are kept. High-risk overrides will no longer be possible until you create a new account.',
    requirePassword: true,
  });
  if (!answer) return;
  const response = await removeLock({ currentPassword: answer.password });
  if (!response.ok) {
    toast(response.message || 'The password was not accepted.');
    return;
  }
  state.lock = await lockSummary();
  renderAccount();
  toast('Local account removed');
}

/* ----------------------------------------------------------------- privacy */

function renderPrivacy() {
  setText($('privacy-events'), state.events.length);
  setText($('privacy-account'), state.lock?.configured ? 'Configured (password + secret key)' : 'Not configured');
  setText($('privacy-settings'), state.settings ? 'Stored locally' : '—');
  setText($('privacy-history-state'), state.settings?.storeHistory === false ? 'Disabled' : 'Enabled');
  setText($('about-events'), state.events.length);
  setText($('about-blocklist'), state.health?.info?.lists?.blocklist_entries ?? state.health?.blocklistSize ?? 0);
  setText($('about-version'), ENGINE_VERSION);
}

async function exportEvents() {
  const events = state.events.map((event) => ({
    timestamp: event.timestamp,
    date: event.date,
    time: event.time,
    domain: event.domain,
    level: event.level,
    label: event.label,
    score: event.score,
    action: event.action,
    eventType: event.eventType,
    reason: event.reason,
    detectionSource: event.detectionSource,
    modelVersion: event.modelVersion,
    engineVersion: event.engineVersion,
    redactedUrl: event.redactedUrl || '',
  }));
  const payload = {
    exportedAt: new Date().toISOString(),
    application: 'SecureBrowse',
    note: 'Sanitised export: query strings, fragments, page text and credentials are never stored.',
    count: events.length,
    events,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  await chrome.downloads.download({
    url,
    filename: `securebrowse-logs-${new Date().toISOString().slice(0, 10)}.json`,
    saveAs: true,
  });
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  toast('Sanitised export prepared');
}

/**
 * Reset the security log. Confirmation is required, only the event store is
 * cleared, and the view is rebuilt from the store so a stale in-memory copy can
 * never make deleted events reappear.
 */
async function resetLogs() {
  const count = state.events.length;
  const answer = await openConfirm({
    title: 'Reset the security log?',
    text: count
      ? `This permanently deletes the ${count} security event${count === 1 ? '' : 's'} recorded on this device. Your local account, blocklists, allowlist, protection settings and downloaded threat intelligence are kept.`
      : 'No security events are stored right now. The stored log will still be cleared; nothing else is deleted.',
    requirePassword: false,
  });
  if (!answer) return;

  const button = $('activity-reset-logs');
  const original = button ? button.innerHTML : '';
  if (button) {
    button.disabled = true;
    button.textContent = 'Clearing…';
  }

  const response = await send({ type: 'sb:resetEvents' });

  if (button) {
    button.disabled = false;
    button.innerHTML = original;
  }

  if (!response?.ok) {
    toast(response?.message || 'The security log could not be cleared.');
    return;
  }

  // Re-read from storage: the UI is never trusted as the source of truth.
  state.events = await getEvents();
  renderOverview();
  renderActivity();
  renderBlocked();
  renderPrivacy();
  toast(
    response.cleared
      ? `Security log cleared — ${response.cleared} event${response.cleared === 1 ? '' : 's'} deleted`
      : 'Security log was already empty',
  );
}

async function resetSettings() {
  const answer = await openConfirm({
    title: 'Reset application settings?',
    text: 'Protection, privacy and theme settings return to their defaults. Your account and security history are kept.',
    requirePassword: false,
  });
  if (!answer) return;
  const response = await send({ type: 'sb:setSettings', patch: { ...DEFAULT_SETTINGS } });
  if (response?.ok) {
    state.settings = response.settings;
    applyTheme(state.settings.theme);
    renderShell();
    renderSettings();
    toast('Settings reset to defaults');
  }
}

/* ------------------------------------------------------------------- theme */

async function chooseTheme(theme) {
  const applied = await saveTheme(theme);
  if (state.settings) state.settings.theme = applied;
  renderShell();
  toast(`${applied === 'dark' ? 'Dark' : 'Light'} theme saved`);
}

/* ------------------------------------------------------------------ about */

function renderAbout() {
  renderPrivacy();
}

/* ------------------------------------------------------------------ dialog */

function openConfirm({ title, text, requirePassword }) {
  return new Promise((resolve) => {
    const overlay = $('confirm-overlay');
    setText($('confirm-title'), title);
    setText($('confirm-text'), text);
    $('confirm-error').hidden = true;
    $('confirm-password-field').hidden = !requirePassword;
    $('confirm-password').value = '';
    overlay.hidden = false;

    const cleanup = (value) => {
      overlay.hidden = true;
      $('confirm-ok').removeEventListener('click', onOk);
      $('confirm-cancel').removeEventListener('click', onCancel);
      resolve(value);
    };
    const onOk = () => {
      if (requirePassword && !$('confirm-password').value) {
        $('confirm-error').hidden = false;
        $('confirm-error').textContent = 'Enter your current password.';
        return;
      }
      cleanup(requirePassword ? { confirmed: true, password: $('confirm-password').value } : { confirmed: true });
    };
    const onCancel = () => cleanup(null);
    $('confirm-ok').addEventListener('click', onOk);
    $('confirm-cancel').addEventListener('click', onCancel);
  });
}

/* -------------------------------------------------------------------- wire */

function wireReveals() {
  document.querySelectorAll('[data-reveal]').forEach((button) => {
    button.addEventListener('click', () => {
      const input = $(button.dataset.reveal);
      if (!input) return;
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      button.textContent = show ? 'Hide' : 'Show';
    });
  });
}

function wire() {
  $('back-button').addEventListener('click', () => window.close());

  document.addEventListener('click', (event) => {
    const nav = event.target.closest('[data-section]');
    if (nav) {
      showSection(nav.dataset.section);
      return;
    }
    const goto = event.target.closest('[data-goto]');
    if (goto) {
      showSection(goto.dataset.goto);
      return;
    }
    const unblock = event.target.closest('[data-unblock]');
    if (unblock) {
      unblockDomain(unblock.dataset.unblock, unblock);
      return;
    }
    const block = event.target.closest('[data-block-host]');
    if (block) {
      blockDomain(block.dataset.blockHost, block);
      return;
    }
    const record = event.target.closest('[data-record]');
    if (record) {
      const panel = document.querySelector('[data-panel]:not([hidden])');
      const detail = panel?.querySelector(`.record-detail[id$="${record.dataset.record}"]`);
      if (detail) detail.hidden = !detail.hidden;
    }
  });

  $('sidebar-theme').addEventListener('click', () => {
    chooseTheme(currentTheme() === 'dark' ? 'light' : 'dark');
  });

  $('overview-protection-switch').addEventListener('click', () => {
    toggleProtection(!state.settings.protectionEnabled);
  });
  $('overview-scan-site').addEventListener('click', scanCurrentTab);

  document.querySelectorAll('[data-setting]').forEach((button) => {
    button.addEventListener('click', async () => {
      const key = button.dataset.setting;
      await patchSettings({ [key]: !state.settings[key] });
      renderOverview();
    });
  });
  $('retention-select').addEventListener('change', (event) => {
    patchSettings({ retentionDays: Number(event.target.value) }).then(() => toast('Retention updated'));
  });

  $('blocked-search').addEventListener('input', renderBlocked);
  $('blocked-filter').addEventListener('change', renderBlocked);
  $('blocked-sort').addEventListener('change', renderBlocked);
  $('blocked-clear-filters').addEventListener('click', () => {
    $('blocked-search').value = '';
    $('blocked-filter').value = 'all';
    $('blocked-sort').value = 'newest';
    renderBlocked();
  });

  $('scan-form').addEventListener('submit', runScan);
  $('batch-button').addEventListener('click', runBatch);

  $('activity-search').addEventListener('input', renderActivity);
  $('activity-filter').addEventListener('change', renderActivity);
  $('activity-level').addEventListener('change', renderActivity);
  $('activity-sort').addEventListener('change', renderActivity);
  $('activity-reset').addEventListener('click', () => {
    $('activity-search').value = '';
    $('activity-filter').value = 'all';
    $('activity-level').value = 'all';
    $('activity-sort').value = 'newest';
    renderActivity();
  });
  $('activity-export').addEventListener('click', exportEvents);
  $('activity-reset-logs').addEventListener('click', resetLogs);

  $('engine-test').addEventListener('click', testEngine);
  $('reload-engine').addEventListener('click', async () => {
    const response = await send({ type: 'sb:engineReload' });
    await loadHealth();
    renderEngine();
    renderOverview();
    toast(response?.online ? 'Engine reloaded' : 'Engine is not reachable');
  });

  $('acct-create').addEventListener('click', createAccount);
  document.querySelectorAll('[data-account-form]').forEach((button) => {
    button.addEventListener('click', () => openAccountForm(button.dataset.accountForm));
  });
  $('account-form-cancel').addEventListener('click', () => {
    $('account-form').hidden = true;
  });
  $('account-form-submit').addEventListener('click', submitAccountForm);
  $('account-remove').addEventListener('click', removeLocalAccount);

  $('privacy-clear-history').addEventListener('click', resetLogs);
  $('privacy-reset-settings').addEventListener('click', resetSettings);
  $('threat-update').addEventListener('click', updateThreatIntel);

  $('test-toggle').addEventListener('click', toggleTestMode);
  $('test-run-detection').addEventListener('click', () => runLabTest('detection'));
  $('test-run-blocking').addEventListener('click', () => runLabTest('blocking'));
  $('test-remove-data').addEventListener('click', removeTestData);
  $('test-clear-results').addEventListener('click', clearTestResults);

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.channel === 'sb:tab' && state.section === 'overview') {
      loadTabState().then(() => loadEvents()).then(() => renderOverview());
    }
    if (message?.channel === 'sb:settings' && message.settings) {
      state.settings = message.settings;
      renderShell();
      renderSettings();
    }
    if (message?.channel === 'sb:blocklist') {
      loadBlocklist().then(() => {
        if (state.section === 'blocked') renderRules();
      });
    }
    if (message?.channel === 'sb:events' && message.reset) {
      // Another page cleared the log: rebuild from storage, never from memory.
      getEvents().then((events) => {
        state.events = events;
        renderOverview();
        renderActivity();
        renderBlocked();
        renderPrivacy();
      });
    }
    if (message?.channel === 'sb:threat') {
      loadThreatStatus().then(() => {
        renderThreat();
        if (state.section === 'engine') renderEngine();
      });
    }
  });
}

/* --------------------------------------------------------------------- main */

async function main() {
  await initTheme();
  wireReveals();
  wire();

  await Promise.all([loadSettings(), loadLock(), loadEvents()]);
  renderShell();

  const params = new URLSearchParams(window.location.search);
  const initial = params.get('section') || window.location.hash.replace('#', '') || 'overview';
  showSection(initial, { updateHash: false });

  await loadTabState();
  renderOverview();
  renderEngine();
  renderThreat();
  renderTestLab();

  loadTestLab().then(() => {
    if (state.section === 'testlab') renderTestLab();
  });

  loadThreatStatus().then(() => {
    if (state.section === 'engine') renderThreat();
  });

  loadHealth().then(() => {
    renderOverview();
    if (state.section === 'engine') renderEngine();
  });
}

main().catch((error) => {
  console.error('[SecureBrowse] dashboard init failed', error);
  const content = document.querySelector('.content');
  if (content) {
    content.innerHTML = `<div class="banner banner-danger">SecureBrowse could not load this page: ${esc(error?.message || 'unknown error')}</div>`;
  }
});
