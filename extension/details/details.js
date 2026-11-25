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
import { clearEvents, getEvents, getSettings } from '../lib/storage.js';
import { applyTheme, currentTheme, initTheme, saveTheme } from '../lib/theme.js';

const $ = (id) => document.getElementById(id);

const LEVEL_TONE = {
  low: 'tone-success',
  caution: 'tone-warning',
  high: 'tone-danger',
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
};

const SECTIONS = {
  overview: ['Overview', 'Live protection state from your local engine.'],
  blocked: ['Blocked Websites', 'Every website SecureBrowse actually stopped.'],
  scanner: ['URL Scanner', 'Check a link immediately with the local engine.'],
  activity: ['Security Activity', 'Every event recorded on this device.'],
  settings: ['Protection Settings', 'Control real-time protection and local retention.'],
  engine: ['Detection Engine', 'Native host, heuristics and model status.'],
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
  section: 'overview',
  accountMode: null,
};

/* ------------------------------------------------------------------ helpers */

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

function send(message) {
  return chrome.runtime.sendMessage(message).catch(() => ({ ok: false }));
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
    rulesReady: Boolean(response?.rulesReady),
  };
  return state.health;
}

function computeStats() {
  const events = state.events;
  const blocked = events.filter(
    (event) => event.eventType === EVENT_TYPE.BLOCKED || event.action === 'Blocked',
  ).length;
  const warnings = events.filter((event) => event.eventType === EVENT_TYPE.WARNING).length;
  const high = events.filter((event) => event.level === LEVEL.HIGH).length;
  const scanned = events.filter(
    (event) => event.level !== 'info' && event.eventType !== EVENT_TYPE.FAILED,
  ).length;
  return { scanned, blocked, warnings, high };
}

function lastSuccessfulScanTime() {
  const event = state.events.find(
    (entry) => entry.level !== 'info' && entry.eventType !== EVENT_TYPE.FAILED && eventStamp(entry),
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

  const reasons = result.explanation?.reasons || [];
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

function renderBlocked() {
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
    const reasons = (event.reasons || []).length
      ? `<ul class="reason-list">${event.reasons.map((reason) => `<li><span class="reason-bullet"></span><span><strong>${esc(reason.label)}</strong> — ${esc(reason.detail)}</span></li>`).join('')}</ul>`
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
    const reasons = (event.reasons || []).length
      ? `<ul class="reason-list">${event.reasons.map((reason) => `<li><span class="reason-bullet"></span><span><strong>${esc(reason.label)}</strong> — ${esc(reason.detail)}</span></li>`).join('')}</ul>`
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

function resultCard(result) {
  const unavailable = result?.analysis_complete === false;
  const reasons = result?.explanation?.reasons || [];
  return `
    <div class="result-card">
      <div class="result-head">
        <p class="mono record-domain grow">${esc(result?.display_host || result?.domain || result?.url || 'Unknown')}</p>
        <span class="badge ${resultTone(result)}">${esc(unavailable ? 'Analysis Unavailable' : result?.label || '—')}</span>
        <span class="result-score tabular">${unavailable ? '—' : Math.round(Number(result?.score) || 0)}</span>
      </div>
      <p class="hint" style="margin-top:6px">${esc(result?.explanation?.summary || (unavailable ? 'The local engine did not answer. No safety claim is made.' : ''))}</p>
      ${reasons.length ? `<ul class="reason-list">${reasons.slice(0, 8).map((reason) => `<li><span class="reason-bullet"></span><span><strong>${esc(reason.label)}</strong> — ${esc(reason.detail)}</span></li>`).join('')}</ul>` : ''}
      <div class="kv-grid">
        <div class="kv"><span class="k">Engine</span><span class="v">v${esc(result?.engine?.version || ENGINE_VERSION)}</span></div>
        <div class="kv"><span class="k">Model</span><span class="v">${result?.ml?.available ? `${esc(result.ml.label)} · ${Number(result.ml.probability_phishing ?? 0).toFixed(3)}` : 'unavailable'}</span></div>
        <div class="kv"><span class="k">Scan time</span><span class="v tabular">${result?.engine?.timing_ms ?? '—'} ms</span></div>
        <div class="kv"><span class="k">Local blocklist</span><span class="v">${result?.blocklist?.matched && result.blocklist.kind === 'block' ? `match: ${esc(result.blocklist.entry)}` : 'no match'}</span></div>
        <div class="kv"><span class="k">Stored URL</span><span class="v mono" style="font-size:11px">${esc(result?.redacted_url || result?.domain || '')}</span></div>
      </div>
    </div>`;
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

async function clearHistory() {
  const answer = await openConfirm({
    title: 'Clear the security history?',
    text: 'All locally stored security events will be deleted. Your account and settings are kept.',
    requirePassword: false,
  });
  if (!answer) return;
  state.events = await clearEvents();
  renderOverview();
  renderBlocked();
  renderActivity();
  renderPrivacy();
  toast('Security history cleared');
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

  $('privacy-clear-history').addEventListener('click', clearHistory);
  $('privacy-reset-settings').addEventListener('click', resetSettings);

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.channel === 'sb:tab' && state.section === 'overview') {
      loadTabState().then(() => loadEvents()).then(() => renderOverview());
    }
    if (message?.channel === 'sb:settings' && message.settings) {
      state.settings = message.settings;
      renderShell();
      renderSettings();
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
