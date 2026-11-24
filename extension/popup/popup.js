/**
 * SecureBrowse — popup controller.
 *
 * Reads security events and settings straight from chrome.storage.local and asks
 * the service worker only for things that need the engine (scans, health).
 */

import { EVENT_TYPE, LEVEL, LEVEL_LABEL, LIMITS, THRESHOLDS } from '../lib/constants.js';
import { isLockConfigured, verifyPassword } from '../lib/lock.js';
import { clearEvents, deleteEvent, getEvents, getSettings, updateSettings } from '../lib/storage.js';
import { normalizeUserInput } from '../lib/url.js';

const $ = (id) => document.getElementById(id);

const TONE_BY_LEVEL = {
  [LEVEL.LOW]: 'success',
  [LEVEL.CAUTION]: 'warning',
  [LEVEL.HIGH]: 'danger',
  [LEVEL.UNAVAILABLE]: 'neutral',
};

const COLOR_BY_LEVEL = {
  [LEVEL.LOW]: 'oklch(0.76 0.155 158)',
  [LEVEL.CAUTION]: 'oklch(0.81 0.145 78)',
  [LEVEL.HIGH]: 'oklch(0.63 0.2 22)',
  [LEVEL.UNAVAILABLE]: 'oklch(0.7 0.022 255)',
};

const LEVEL_RANK = { low: 0, caution: 1, high: 2, unavailable: 3 };

const state = {
  settings: null,
  tabId: null,
  result: null,
  health: null,
  events: [],
  filters: { query: '', level: 'all', from: '', to: '', sort: 'newest' },
  activeTab: 'home',
  scanBusy: false,
};

/* ---------------------------------------------------------------- utilities */

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

function send(message) {
  return chrome.runtime.sendMessage(message).catch((error) => ({
    ok: false,
    error: error?.message || 'extension_error',
  }));
}

let toastTimer = null;
function toast(text) {
  const node = $('toast');
  node.textContent = text;
  node.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    node.hidden = true;
  }, 2600);
}

function levelTone(level) {
  return `tone-${TONE_BY_LEVEL[level] || 'neutral'}`;
}

function relativeTime(iso) {
  if (!iso) return '—';
  const stamp = Date.parse(iso);
  if (!Number.isFinite(stamp)) return '—';
  const diff = Date.now() - stamp;
  if (diff < 60000) return 'just now';
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
  return new Date(stamp).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function formatDate(iso) {
  const date = new Date(`${iso}T00:00:00`);
  if (Number.isNaN(date.getTime())) return iso || '—';
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

/* -------------------------------------------------------------------- gauge */

const GAUGE = { size: 196, stroke: 12, radius: 92, arc: 0.78 };
const CIRC = 2 * Math.PI * GAUGE.radius;

function renderGauge(result, enabled) {
  const wrap = $('gauge-wrap');
  const track = $('gauge-track');
  const arc = $('gauge-arc');
  const valueNode = $('gauge-value');
  const levelNode = $('gauge-level');
  const stop = $('gauge-stop-2');

  track.setAttribute('stroke-dasharray', `${CIRC * GAUGE.arc} ${CIRC}`);
  track.setAttribute('stroke-dashoffset', '0');

  const unavailable = !result || result.level === LEVEL.UNAVAILABLE || result.analysis_complete === false;
  const level = enabled ? (result?.level || LEVEL.UNAVAILABLE) : LEVEL.UNAVAILABLE;
  const score = Number(result?.score ?? 0);

  wrap.classList.toggle('paused', !enabled);
  stop.setAttribute('stop-color', COLOR_BY_LEVEL[level] || COLOR_BY_LEVEL[LEVEL.UNAVAILABLE]);

  if (unavailable || !enabled) {
    arc.setAttribute('stroke-dasharray', `0 ${CIRC}`);
    valueNode.textContent = '—';
    levelNode.textContent = enabled ? (result ? LEVEL_LABEL[result.level] || 'Analysis Unavailable' : 'Not analysed') : 'Paused';
    levelNode.className = 'gauge-level muted';
    return;
  }

  const progress = (Math.max(0, Math.min(100, score)) / 100) * GAUGE.arc;
  arc.style.transition = 'stroke-dasharray 0.9s cubic-bezier(0.4,0,0.2,1)';
  arc.setAttribute('stroke-dasharray', `${CIRC * progress} ${CIRC}`);
  valueNode.textContent = String(Math.round(score));
  levelNode.textContent = LEVEL_LABEL[level] || level;
  levelNode.className = `gauge-level ${level === LEVEL.LOW ? 'ok' : level === LEVEL.CAUTION ? 'warn' : level === LEVEL.HIGH ? 'bad' : 'muted'}`;
}

/* ------------------------------------------------------------------ signals */

function renderSignals(result, enabled) {
  const list = $('signal-list');
  const badge = $('signals-level');
  if (!result) {
    list.innerHTML = '';
    badge.textContent = '—';
    badge.className = 'risk-badge tone-neutral';
    return;
  }
  const signals = result.explanation?.signals || [];
  badge.textContent = enabled ? (LEVEL_LABEL[result.level] || 'Unavailable') : 'Paused';
  badge.className = `risk-badge ${enabled ? levelTone(result.level) : 'tone-neutral'}`;

  const iconFor = { success: 'i-check', warning: 'i-alert', info: 'i-info', destructive: 'i-shield-alert' };
  list.innerHTML = signals.map((signal) => {
    const tone = signal.tone === 'destructive' ? 'danger' : signal.tone;
    const toneClass = `tone-${tone}`;
    return `
      <div class="signal">
        <span class="signal-dot ${toneClass}">
          <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#${iconFor[signal.tone] || 'i-info'}"/></svg>
        </span>
        <div style="min-width: 0; flex: 1 1 auto">
          <p class="signal-title truncate">${esc(signal.label)}</p>
          <p class="signal-detail truncate ${toneClass}">${esc(signal.detail)}</p>
        </div>
      </div>`;
  }).join('');
}

function renderReasons(result) {
  const container = $('home-reasons');
  const reasons = result?.explanation?.reasons || [];
  if (!result) {
    container.innerHTML = '<p class="hint">No analysis has run for the current tab yet.</p>';
    return;
  }
  if (result.analysis_complete === false) {
    container.innerHTML = `<div class="banner banner-danger"><svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-alert"/></svg><span>${esc(result.explanation?.summary || 'Analysis did not complete.')}</span></div>`;
    return;
  }
  if (!reasons.length) {
    container.innerHTML = '<p class="hint">No negative indicators fired. That is not a promise that the site is safe.</p>';
    return;
  }
  container.innerHTML = reasons.slice(0, 6).map((reason) => {
    const tone = reason.tone === 'destructive' ? 'tone-danger' : reason.tone === 'success' ? 'tone-success' : 'tone-warning';
    return `
      <div class="reason-item">
        <span class="reason-dot ${tone}" style="background-color: currentColor"></span>
        <div style="min-width: 0">
          <p style="font-weight: 600; color: oklch(var(--foreground))">${esc(reason.label)} <span class="hint" style="font-weight: 400">${reason.weight ? `· weight ${reason.weight}` : ''}</span></p>
          <p class="hint">${esc(reason.detail)}</p>
        </div>
      </div>`;
  }).join('');
}

/* --------------------------------------------------------------------- home */

async function renderHome() {
  const settings = state.settings;
  const enabled = Boolean(settings?.protectionEnabled);
  const result = state.result;

  $('home-domain').textContent = result?.display_host || result?.domain || (result?.url ? 'Unknown site' : 'No active website');
  const verified = $('home-verified');
  if (!result) {
    verified.textContent = '—';
    verified.className = 'risk-badge tone-neutral';
  } else if (result.analysis_complete === false) {
    verified.textContent = 'Unavailable';
    verified.className = 'risk-badge tone-neutral';
  } else {
    verified.textContent = LEVEL_LABEL[result.level] || 'Unknown';
    verified.className = `risk-badge ${levelTone(result.level)}`;
  }

  const pill = $('protection-pill');
  pill.className = `pill ${enabled ? 'on' : 'off'}`;
  $('protection-pill-text').textContent = enabled ? 'Protection ON' : 'Protection OFF';
  $('protection-switch').setAttribute('aria-checked', String(enabled));
  $('toggle-card').className = `toggle-card ${enabled ? 'on' : 'off'}`;
  $('toggle-title').textContent = `${enabled ? 'Protection ON' : 'Protection OFF'}`;
  $('toggle-sub').textContent = enabled ? 'Scanning every page you open' : 'Sites are not being checked';
  $('toggle-card').querySelector('.toggle-icon').innerHTML =
    `<svg width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><use href="#${enabled ? 'i-shield-check' : 'i-shield-off'}"/></svg>`;

  renderGauge(result, enabled);
  renderSignals(result, enabled);
  renderReasons(result);

  $('gauge-explain').textContent = !enabled
    ? 'Protection is off, so sites are not being scored. Turn it back on to resume checks.'
    : result?.explanation?.summary ||
      'Open a website to see its risk assessment. Scores are an indicator index, not a probability of safety.';

  // System status
  const health = state.health || {};
  const engineNode = $('engine-status');
  const online = Boolean(health.online);
  engineNode.className = `status-value ${online ? 'ok' : 'bad'}`;
  engineNode.innerHTML = `<span class="dot"></span>${online ? 'Connected' : 'Offline'}`;

  const modelNode = $('model-status');
  const modelAvailable = Boolean(health.modelAvailable);
  modelNode.className = `status-value ${modelAvailable ? 'ok' : 'warn'}`;
  modelNode.innerHTML = `<span class="dot"></span>${modelAvailable ? 'Random Forest ready' : 'Heuristic only'}`;

  $('last-scan').textContent = state.events[0]
    ? `${relativeTime(state.events[0].timestamp)} · ${esc(state.events[0].domain)}`
    : 'None yet';
  $('last-scan').title = state.events[0]?.domain || '';

  const alert = $('home-alert');
  if (!online) {
    alert.hidden = false;
    alert.innerHTML = `<div class="banner banner-danger" style="margin-top:10px">
      <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-alert"/></svg>
      <span>Python engine offline — pages are reported as <strong>Analysis Unavailable</strong>, never as safe. Local blocklist rules still apply.</span>
    </div>`;
  } else {
    alert.hidden = true;
  }
}

function renderStats() {
  const events = state.events;
  const scans = events.filter((event) => event.eventType === EVENT_TYPE.SCANNED).length;
  const warnings = events.filter((event) => event.level === LEVEL.CAUTION).length;
  const blocked = events.filter((event) => event.eventType === EVENT_TYPE.BLOCKED).length;
  $('stat-scans').textContent = String(scans);
  $('stat-warnings').textContent = String(warnings);
  $('stat-blocked').textContent = String(blocked);
}

/* --------------------------------------------------------------------- scan */

function renderScanResult(result) {
  const container = $('scan-result');
  if (!result) {
    container.innerHTML = '';
    $('scan-empty').hidden = false;
    return;
  }
  $('scan-empty').hidden = true;

  const level = result.level;
  const tone = levelTone(level);
  const reasons = result.explanation?.reasons || [];
  const signals = result.explanation?.signals || [];
  const ml = result.ml || {};
  const heuristics = result.heuristics || {};
  const candidates = result.explanation?.official_candidates || [];
  const incomplete = result.analysis_complete === false;

  container.innerHTML = `
    <div class="gauge-card" style="margin-top: 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px">
        <div style="min-width: 0">
          <p class="label">Website</p>
          <p class="site-domain truncate mono" style="font-size: 13px">${esc(result.display_host || result.domain || '—')}</p>
        </div>
        <span class="risk-badge ${tone}">${esc(result.label || LEVEL_LABEL[level])}</span>
      </div>
      <div style="display: flex; align-items: baseline; gap: 8px; margin-top: 12px">
        <span class="gauge-score" style="font-size: 40px">${incomplete ? '—' : Math.round(result.score)}</span>
        <span class="hint">/100 indicator score</span>
      </div>
      <p class="body-sm" style="margin-top: 6px">${esc(result.explanation?.summary || '')}</p>
      <p class="hint" style="margin-top: 6px; font-size: 10.5px">${esc(result.url || '')}</p>
    </div>

    <div class="result-block" style="margin-top: 10px">
      <p class="label" style="margin-bottom: 6px">Detected reasons</p>
      ${reasons.length
        ? reasons.map((reason) => `
          <div class="reason-item">
            <span class="reason-dot" style="background-color: ${reason.tone === 'destructive' ? 'oklch(var(--destructive))' : reason.tone === 'success' ? 'oklch(var(--success))' : 'oklch(var(--warning))'}"></span>
            <div style="min-width: 0">
              <p style="font-weight: 600">${esc(reason.label)}</p>
              <p class="hint">${esc(reason.detail)}</p>
            </div>
          </div>`).join('')
        : '<p class="hint">No indicators fired for this address.</p>'}
    </div>

    <div class="result-block">
      <p class="label" style="margin-bottom: 6px">Supporting evidence</p>
      ${signals.map((signal) => `
        <div class="reason-item">
          <span class="reason-dot" style="background-color: ${signal.tone === 'destructive' ? 'oklch(var(--destructive))' : signal.tone === 'success' ? 'oklch(var(--success))' : 'oklch(var(--accent))'}"></span>
          <div style="min-width: 0"><p style="font-weight: 600">${esc(signal.label)}</p><p class="hint">${esc(signal.detail)}</p></div>
        </div>`).join('')}
    </div>

    <div class="result-block">
      <p class="label" style="margin-bottom: 6px">Classification sources</p>
      <div class="status-row" style="border:0;background:transparent;padding:2px 0">
        <span class="status-key">ML model</span>
        <span class="status-value ${ml.available ? 'ok' : 'warn'}"><span class="dot"></span>${ml.available ? `${esc(ml.label)} · p=${Number(ml.probability_phishing ?? 0).toFixed(3)}` : 'Unavailable'}</span>
      </div>
      <div class="status-row" style="border:0;background:transparent;padding:2px 0">
        <span class="status-key">Heuristics</span>
        <span class="status-value muted">score ${Number(heuristics.score ?? 0)} · ${(heuristics.findings || []).length} finding(s)</span>
      </div>
      <div class="status-row" style="border:0;background:transparent;padding:2px 0">
        <span class="status-key">Engine</span>
        <span class="status-value muted">v${esc(result.engine?.version || '—')} · ${result.engine?.timing_ms ?? '—'} ms</span>
      </div>
      ${result.blocklist?.matched ? `<div class="status-row" style="border:0;background:transparent;padding:2px 0"><span class="status-key">Local list</span><span class="status-value ${result.blocklist.kind === 'block' ? 'bad' : 'ok'}">${esc(result.blocklist.kind)} · ${esc(result.blocklist.entry || '')}</span></div>` : ''}
    </div>

    <div class="banner ${level === LEVEL.HIGH ? 'banner-danger' : level === LEVEL.CAUTION ? 'banner-warning' : 'banner-info'}" style="margin-top: 10px">
      <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-shield-check"/></svg>
      <span><strong>Recommended action:</strong> ${esc(result.explanation?.recommendation || '')}</span>
    </div>

    ${candidates.length ? `
      <div class="result-block">
        <p class="label" style="margin-bottom: 6px">Possible official website</p>
        ${candidates.map((candidate) => `
          <p class="hint" style="margin-bottom:6px">${esc(candidate.reason)}</p>
          <a class="btn btn-outline btn-sm btn-block" href="${esc(candidate.url)}" target="_blank" rel="noopener noreferrer">
            <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-external"/></svg>
            ${esc(candidate.domain)}
          </a>
          <p class="hint" style="margin-top:6px;font-size:10px">Unverified candidate from the bundled brand list — SecureBrowse cannot confirm it.</p>`).join('')}
      </div>` : ''}

    <p class="hint" style="margin-top: 10px; font-size: 10px">${esc((result.explanation?.limitations || []).join(' '))}</p>
  `;
}

function setScanBusy(busy) {
  state.scanBusy = busy;
  $('scan-button').disabled = busy;
  $('scan-loading').hidden = !busy;
  $('scan-button-text').textContent = busy ? 'Scanning' : 'Scan now';
  $('scan-icon').outerHTML = busy
    ? '<svg class="spin" width="16" height="16" id="scan-icon" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" style="display:inline-block"><use href="#i-loader"/></svg>'
    : '<svg width="16" height="16" id="scan-icon" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-scan"/></svg>';
}

async function runScan(rawUrl) {
  if (state.scanBusy) return;
  const validation = normalizeUserInput(rawUrl);
  const errorNode = $('scan-error');
  if (!validation.ok) {
    errorNode.hidden = false;
    errorNode.innerHTML = `<svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-alert"/></svg>${esc(validation.message)}`;
    $('scan-url').setAttribute('aria-invalid', 'true');
    return;
  }
  errorNode.hidden = true;
  $('scan-url').removeAttribute('aria-invalid');
  setScanBusy(true);
  const started = performance.now();
  const response = await send({ type: 'sb:scan', url: validation.url });
  const elapsed = Math.round(performance.now() - started);
  setScanBusy(false);

  if (!response?.ok) {
    errorNode.hidden = false;
    errorNode.textContent = response?.message || 'The scan could not be completed.';
    return;
  }
  renderScanResult(response.result);
  if (!response.engineOnline) {
    toast('Engine offline — analysis unavailable.');
  } else {
    toast(`Scanned in ${elapsed} ms`);
  }
  await loadEvents();
  renderStats();
  if (state.health) await refreshHealth();
}

async function runBatch() {
  const raw = $('batch-input').value
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .slice(0, LIMITS.maxBatch);
  const container = $('batch-results');
  if (!raw.length) {
    container.innerHTML = '<p class="hint">Add at least one URL.</p>';
    return;
  }
  const urls = [];
  const invalid = [];
  for (const line of raw) {
    const validation = normalizeUserInput(line);
    if (validation.ok) urls.push(validation.url);
    else invalid.push(line);
  }
  if (!urls.length) {
    container.innerHTML = '<p class="error-text">None of those lines is a valid URL.</p>';
    return;
  }
  container.innerHTML = '<p class="hint">Analysing…</p>';
  const response = await send({ type: 'sb:scanBatch', urls });
  if (!response?.ok) {
    container.innerHTML = '<p class="error-text">Batch analysis failed. Is the Python engine running?</p>';
    return;
  }
  const results = [...(response.results || [])].sort(
    (a, b) => (LEVEL_RANK[a.level] ?? 3) - (LEVEL_RANK[b.level] ?? 3) || b.score - a.score,
  );
  container.innerHTML = results
    .map((result) => `
      <div class="status-row" style="margin-top:6px">
        <span class="status-key mono truncate" style="max-width: 170px">${esc(result.display_host || result.domain || result.url)}</span>
        <span class="status-value ${result.level === LEVEL.LOW ? 'ok' : result.level === LEVEL.CAUTION ? 'warn' : 'bad'}"><span class="dot"></span>${esc(result.label)} · ${Math.round(result.score)}</span>
      </div>`)
    .join('') + (invalid.length ? `<p class="hint" style="margin-top:6px">${invalid.length} line(s) skipped: not a valid URL.</p>` : '');
  await loadEvents();
  renderStats();
}

/* --------------------------------------------------------------------- logs */

async function loadEvents() {
  state.events = await getEvents();
}

function filteredEvents() {
  const { query, level, from, to, sort } = state.filters;
  const needle = query.trim().toLowerCase();
  let events = state.events.filter((event) => {
    if (level !== 'all' && event.level !== level) return false;
    if (needle && !String(event.domain || '').toLowerCase().includes(needle)) return false;
    if (from && event.date < from) return false;
    if (to && event.date > to) return false;
    return true;
  });
  events = events.sort((a, b) => {
    const delta = Date.parse(a.timestamp) - Date.parse(b.timestamp);
    return sort === 'oldest' ? delta : -delta;
  });
  return events;
}

function renderLogs() {
  const events = filteredEvents();
  const list = $('logs-list');
  const emptyBox = $('logs-empty');
  $('logs-count').textContent = `${events.length} ${events.length === 1 ? 'event' : 'events'}`;

  if (!events.length) {
    list.innerHTML = '';
    emptyBox.hidden = false;
    const filtering = state.filters.query || state.filters.level !== 'all' || state.filters.from || state.filters.to;
    $('logs-empty-title').textContent = state.events.length ? 'No matching events' : 'No security events yet';
    $('logs-empty-text').textContent = filtering
      ? 'Try a different domain, risk level or date range.'
      : 'Scans, warnings and blocks will appear here. Only security events are recorded.';
    return;
  }
  emptyBox.hidden = true;
  list.innerHTML = events.map((event) => {
    const tone = levelTone(event.level);
    return `
      <li>
        <button class="log-entry" type="button" data-event-id="${esc(event.id)}" data-ocid="logs.item">
          <span class="log-icon ${tone}">
            <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-globe"/></svg>
          </span>
          <span class="log-main">
            <span class="log-domain truncate" style="display:block">${esc(event.domain)}</span>
            <span class="log-meta"><span class="tabular">${esc(formatDate(event.date))}</span><span>·</span><span class="tabular">${esc(event.time)}</span></span>
          </span>
          <span class="log-right">
            <span class="risk-badge ${tone}">${esc(event.label)}</span>
            <span class="log-action ${event.action === 'Blocked' ? 'bad' : event.action === 'Warned' ? 'warn' : 'muted'}">${esc(event.action)}</span>
          </span>
          <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="color: oklch(var(--muted-foreground)); flex:0 0 auto"><use href="#i-chevron"/></svg>
        </button>
      </li>`;
  }).join('');
}

function renderLogDetail(event) {
  const view = $('logs-detail-view');
  $('logs-list-view').hidden = true;
  view.hidden = false;
  const tone = levelTone(event.level);
  const features = event.featureSnapshot || {};

  view.innerHTML = `
    <button class="btn btn-ghost btn-sm" type="button" id="log-back" data-ocid="logs.detail.back_button" style="margin-bottom:8px;padding-left:4px">
      <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-arrow-left"/></svg>
      Back to logs
    </button>

    <div class="panel" style="padding: 14px">
      <div style="display:flex;align-items:flex-start;gap:10px">
        <span class="log-icon ${tone}">
          <svg width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-globe"/></svg>
        </span>
        <div style="min-width:0;flex:1 1 auto">
          <p class="site-domain truncate">${esc(event.domain)}</p>
          <p class="hint tabular">${esc(formatDate(event.date))} · ${esc(event.time)}</p>
        </div>
        <span class="risk-badge ${tone}">${esc(event.label)}</span>
      </div>

      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:12px">
        <div class="panel-quiet" style="padding:8px 10px">
          <p class="label" style="font-size:9.5px">Risk score</p>
          <p class="tabular" style="font-family:var(--font-display);font-size:18px;font-weight:600">${Number(event.score)}<span class="hint" style="font-size:10px">/100</span></p>
        </div>
        <div class="panel-quiet" style="padding:8px 10px">
          <p class="label" style="font-size:9.5px">Action taken</p>
          <p style="font-family:var(--font-display);font-size:18px;font-weight:600" class="${event.action === 'Blocked' ? 'bad' : event.action === 'Warned' ? 'warn' : ''}">${esc(event.action)}</p>
        </div>
      </div>

      <p class="body-sm" style="margin-top:10px">${esc(event.reason)}</p>
    </div>

    <div class="result-block" style="margin-top:10px">
      <p class="label" style="margin-bottom:6px">Detection reasons</p>
      ${(event.reasons || []).length
        ? event.reasons.map((reason) => `<div class="reason-item"><span class="reason-dot" style="background-color:oklch(var(--warning))"></span><div style="min-width:0"><p style="font-weight:600">${esc(reason.label)}</p><p class="hint">${esc(reason.detail)}</p></div></div>`).join('')
        : '<p class="hint">No individual reasons were recorded for this event.</p>'}
    </div>

    <div class="result-block">
      <p class="label" style="margin-bottom:6px">Event metadata</p>
      <div class="status-row" style="border:0;background:transparent;padding:2px 0"><span class="status-key">Event type</span><span class="status-value muted">${esc(event.eventType)}</span></div>
      <div class="status-row" style="border:0;background:transparent;padding:2px 0"><span class="status-key">Detection source</span><span class="status-value muted">${esc(event.detectionSource || 'heuristic')}</span></div>
      <div class="status-row" style="border:0;background:transparent;padding:2px 0"><span class="status-key">Model version</span><span class="status-value muted">${esc(event.modelVersion || 'heuristic-only')}</span></div>
      <div class="status-row" style="border:0;background:transparent;padding:2px 0"><span class="status-key">Engine version</span><span class="status-value muted">${esc(event.engineVersion || '—')}</span></div>
      ${event.note ? `<div class="status-row" style="border:0;background:transparent;padding:2px 0"><span class="status-key">Note</span><span class="status-value muted" style="text-align:right;max-width:60%">${esc(event.note)}</span></div>` : ''}
    </div>

    <div class="result-block">
      <p class="label" style="margin-bottom:6px">Why it was ${event.action === 'Blocked' ? 'blocked' : event.action === 'Warned' ? 'flagged' : 'recorded'}</p>
      <p class="hint">${esc(event.reason)}</p>
      <p class="hint" style="margin-top:6px">Override status: ${event.eventType === EVENT_TYPE.OVERRIDE ? 'User verified the local lock and continued once.' : 'No override was recorded.'}</p>
    </div>

    <div class="result-block">
      <p class="label" style="margin-bottom:6px">Feature snapshot</p>
      ${Object.keys(features).length
        ? `<div style="display:grid;grid-template-columns:1fr 1fr;gap:4px 10px">${Object.entries(features).slice(0, 14).map(([key, value]) => `<div style="display:flex;justify-content:space-between;gap:6px"><span class="hint mono truncate" style="font-size:10px">${esc(key)}</span><span class="hint tabular" style="font-size:10px">${esc(value)}</span></div>`).join('')}</div>`
        : '<p class="hint">No feature values were stored for this event.</p>'}
    </div>

    <p class="hint" style="margin-top:10px;font-size:10px">Stored URL: ${esc(event.redactedUrl || event.domain)} (query string removed)</p>

    <button class="btn btn-danger btn-block btn-sm" type="button" id="log-delete" data-ocid="logs.detail.delete" style="margin-top:12px">
      <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-trash"/></svg>
      Delete this log
    </button>
  `;

  $('log-back').addEventListener('click', () => {
    view.hidden = true;
    $('logs-list-view').hidden = false;
  });
  $('log-delete').addEventListener('click', async () => {
    state.events = await deleteEvent(event.id);
    view.hidden = true;
    $('logs-list-view').hidden = false;
    renderLogs();
    renderStats();
    toast('Log entry deleted');
  });
}

async function exportLogs() {
  const events = filteredEvents().map((event) => ({
    date: event.date,
    time: event.time,
    domain: event.domain,
    level: event.level,
    label: event.label,
    score: event.score,
    action: event.action,
    reason: event.reason,
    eventType: event.eventType,
    detectionSource: event.detectionSource,
    modelVersion: event.modelVersion,
    engineVersion: event.engineVersion,
    redactedUrl: event.redactedUrl,
    reasons: (event.reasons || []).map((reason) => reason.label),
  }));
  const payload = {
    exportedAt: new Date().toISOString(),
    note: 'Sanitised SecureBrowse export. Query strings, fragments and page content are not included.',
    count: events.length,
    events,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const stamp = new Date().toISOString().slice(0, 10);
  await chrome.downloads.download({ url, filename: `securebrowse-logs-${stamp}.json`, saveAs: true });
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  toast('Sanitised export prepared');
}

/* ---------------------------------------------------------------- protection */

function openLockPrompt() {
  return new Promise((resolve) => {
    const overlay = $('lock-overlay');
    const errorNode = $('lock-error');
    $('lock-username').value = '';
    $('lock-password').value = '';
    errorNode.hidden = true;
    overlay.hidden = false;
    $('lock-username').focus();

    const cleanup = (value) => {
      overlay.hidden = true;
      $('lock-confirm').removeEventListener('click', onConfirm);
      $('lock-cancel').removeEventListener('click', onCancel);
      overlay.removeEventListener('keydown', onKey);
      resolve(value);
    };
    const onConfirm = () => {
      if (!overlay.hidden) cleanup({ confirmed: true });
    };
    const onCancel = () => cleanup({ confirmed: false });
    const onKey = (event) => {
      if (event.key === 'Escape') cleanup({ confirmed: false });
      if (event.key === 'Enter') onConfirm();
    };
    $('lock-confirm').addEventListener('click', onConfirm);
    $('lock-cancel').addEventListener('click', onCancel);
    overlay.addEventListener('keydown', onKey);
  });
}

async function toggleProtection(enabled) {
  const lockConfigured = await isLockConfigured();
  if (lockConfigured) {
    const prompt = await openLockPrompt();
    if (!prompt.confirmed) {
      renderHome();
      return;
    }
    const username = $('lock-username').value;
    const password = $('lock-password').value;
    const verdict = await verifyPassword(username, password);
    if (!verdict.ok) {
      const errorNode = $('lock-error');
      errorNode.hidden = false;
      errorNode.textContent = verdict.message || 'Could not unlock.';
      // Re-open so the user can retry without losing context.
      setTimeout(openLockPrompt, 900);
      renderHome();
      return;
    }
  }
  const response = await send({ type: 'sb:setProtection', enabled });
  if (response?.ok) {
    state.settings = response.settings;
    await refreshState();
    toast(enabled ? 'Protection is back on' : 'Protection turned off');
  } else {
    toast('Could not change protection');
  }
}

/* ------------------------------------------------------------------- state */

async function refreshHealth() {
  const response = await send({ type: 'sb:health' });
  if (response?.ok) {
    state.health = {
      online: response.online,
      modelAvailable: response.info?.model?.available ?? response.modelAvailable ?? null,
      info: response.info,
    };
  } else {
    state.health = { online: false, modelAvailable: false };
  }
}

async function refreshState() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  state.tabId = tab?.id ?? null;
  const response = await send({ type: 'sb:getState', tabId: state.tabId });
  if (response?.ok) {
    state.settings = response.settings;
    state.result = response.state?.result || null;
    if (response.health) {
      state.health = {
        online: Boolean(response.health.online),
        modelAvailable: response.health.modelAvailable ?? null,
      };
    }
  }
  await refreshHealth();
  await renderHome();
}

/* --------------------------------------------------------------------- tabs */

function switchTab(name) {
  state.activeTab = name;
  for (const id of ['home', 'scan', 'logs']) {
    $(`view-${id}`).hidden = id !== name;
    $(`tab-${id}`).setAttribute('aria-selected', String(id === name));
  }
  if (name === 'logs') {
    renderLogs();
  }
}

/* -------------------------------------------------------------------- wiring */

function wire() {
  document.querySelectorAll('.tab-btn').forEach((button) => {
    button.addEventListener('click', () => switchTab(button.dataset.tab));
  });

  $('protection-switch').addEventListener('click', () => {
    toggleProtection(!state.settings?.protectionEnabled);
  });

  $('open-details').addEventListener('click', () => {
    // Details opens in its own tab, so the tab being inspected has to travel
    // with the URL; otherwise the page would describe itself.
    const query = state.tabId != null ? `?tab=${state.tabId}` : '';
    chrome.tabs.create({ url: chrome.runtime.getURL(`details/details.html${query}`) });
  });
  $('open-settings').addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('details/details.html#lock') });
  });

  $('scan-form').addEventListener('submit', (event) => {
    event.preventDefault();
    runScan($('scan-url').value);
  });
  document.querySelectorAll('[data-preset]').forEach((button) => {
    button.addEventListener('click', () => {
      $('scan-url').value = button.dataset.preset;
      runScan(button.dataset.preset);
    });
  });
  $('batch-button').addEventListener('click', runBatch);

  $('logs-search').addEventListener('input', (event) => {
    state.filters.query = event.target.value;
    renderLogs();
  });
  $('logs-risk-filters').addEventListener('click', (event) => {
    const button = event.target.closest('[data-level]');
    if (!button) return;
    state.filters.level = button.dataset.level;
    document.querySelectorAll('#logs-risk-filters .chip').forEach((chip) => {
      chip.setAttribute('aria-pressed', String(chip === button));
    });
    renderLogs();
  });
  $('logs-from').addEventListener('change', (event) => {
    state.filters.from = event.target.value;
    renderLogs();
  });
  $('logs-to').addEventListener('change', (event) => {
    state.filters.to = event.target.value;
    renderLogs();
  });
  $('logs-sort').addEventListener('change', (event) => {
    state.filters.sort = event.target.value;
    renderLogs();
  });
  $('logs-reset').addEventListener('click', () => {
    state.filters = { query: '', level: 'all', from: '', to: '', sort: 'newest' };
    $('logs-search').value = '';
    $('logs-from').value = '';
    $('logs-to').value = '';
    $('logs-sort').value = 'newest';
    document.querySelectorAll('#logs-risk-filters .chip').forEach((chip) => {
      chip.setAttribute('aria-pressed', String(chip.dataset.level === 'all'));
    });
    renderLogs();
  });
  $('logs-clear-all').addEventListener('click', async () => {
    state.events = await clearEvents();
    renderLogs();
    renderStats();
    toast('All local logs cleared');
  });
  $('logs-list').addEventListener('click', (event) => {
    const button = event.target.closest('[data-event-id]');
    if (!button) return;
    const record = state.events.find((entry) => entry.id === button.dataset.eventId);
    if (record) renderLogDetail(record);
  });
  $('logs-export').addEventListener('click', exportLogs);

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.channel === 'sb:tab' && message.tabId === state.tabId) {
      if (message.result) {
        state.result = message.result;
        renderHome();
      }
    }
    if (message?.channel === 'sb:engine') {
      refreshHealth().then(renderHome);
    }
  });
}

async function main() {
  wire();
  state.settings = await getSettings();
  await loadEvents();
  renderStats();
  await refreshState();
  await loadEvents();
  renderStats();
  renderLogs();
  renderHome();
}

main().catch((error) => {
  // Never leave the popup blank: surface the failure in the UI.
  console.error('[SecureBrowse] popup init failed', error);
  const main = document.querySelector('.app-main');
  if (main) {
    main.innerHTML = `<div class="banner banner-danger" style="margin:16px">SecureBrowse could not start: ${esc(error?.message || 'unknown error')}</div>`;
  }
});
