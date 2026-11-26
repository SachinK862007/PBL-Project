/**
 * SecureBrowse — popup controller.
 *
 * A compact view of the real state: protection toggle, three counters from the
 * local event store, the current tab result and navigation into the dashboard.
 * Nothing here fabricates a scan result or a connection state.
 */

import { EVENT_TYPE, LEVEL } from '../lib/constants.js';
import { getEvents, getSettings } from '../lib/storage.js';
import { initTheme } from '../lib/theme.js';

const $ = (id) => document.getElementById(id);

const state = {
  settings: null,
  events: [],
  tab: null,
  tabState: null,
  blockState: { status: 'idle', host: '', kind: 'none', message: '' },
};

const LEVEL_TONE = {
  low: 'tone-success',
  caution: 'tone-warning',
  high: 'tone-danger',
  blocked: 'tone-danger',
  unavailable: 'tone-neutral',
};

const LEVEL_META = {
  low: { label: 'LOW RISK', color: 'oklch(var(--success))' },
  caution: { label: 'MEDIUM RISK', color: 'oklch(var(--warning))' },
  high: { label: 'HIGH RISK', color: 'oklch(var(--destructive))' },
  blocked: { label: 'BLOCKED', color: 'oklch(var(--destructive))' },
};
const GAUGE_ARC = 0.78;
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 92;
let scoreFrame = 0;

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
  }, 3000);
}

function openDetailsPage(section) {
  chrome.tabs.create({
    url: chrome.runtime.getURL(`details/details.html?section=${encodeURIComponent(section)}`),
  });
  window.close();
}

/* ------------------------------------------------------------------- state */

function renderProtection() {
  const enabled = Boolean(state.settings?.protectionEnabled);
  $('protection-pill').className = `pill ${enabled ? 'on' : 'off'}`;
  $('protection-pill-text').textContent = enabled ? 'Protection ON' : 'Protection OFF';
  $('protection-switch').setAttribute('aria-checked', String(enabled));
  $('toggle-card').className = `toggle-card ${enabled ? 'on' : 'off'}`;
  $('toggle-title').textContent = enabled ? 'Protection ON' : 'Protection OFF';
  $('toggle-sub').textContent = enabled
    ? 'Scanning every page you open'
    : 'No pages are being assessed';
}

function computeStats() {
  const events = state.events;
  return {
    scanned: events.filter((event) => event.level !== 'info' && event.eventType !== EVENT_TYPE.FAILED).length,
    cautions: events.filter((event) => event.level === LEVEL.CAUTION).length,
    blocked: events.filter(
      (event) => event.eventType === EVENT_TYPE.BLOCKED || event.action === 'Blocked',
    ).length,
  };
}

function renderStats() {
  const stats = computeStats();
  $('stat-scans').textContent = String(stats.scanned);
  $('stat-cautions').textContent = String(stats.cautions);
  $('stat-blocked-value').textContent = String(stats.blocked);
}

function animateScore(target, node) {
  cancelAnimationFrame(scoreFrame);
  if (target == null) {
    node.textContent = '—';
    node.dataset.value = '';
    return;
  }
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    node.textContent = String(target);
    node.dataset.value = String(target);
    return;
  }
  const from = Number(node.dataset.value || 0);
  const start = performance.now();
  const tick = (now) => {
    const t = Math.min(1, (now - start) / 900);
    const eased = 1 - (1 - t) ** 3;
    node.textContent = String(Math.round(from + (target - from) * eased));
    if (t < 1) scoreFrame = requestAnimationFrame(tick);
    else node.dataset.value = String(target);
  };
  scoreFrame = requestAnimationFrame(tick);
}

function renderScore(score, level) {
  const gauge = $('site-gauge');
  const meta = level ? LEVEL_META[level] : null;
  const paused = !state.settings?.protectionEnabled;
  const target = score == null ? null : Math.max(0, Math.min(100, Math.round(score)));

  gauge.classList.toggle('is-muted', paused || !meta);
  gauge.dataset.level = level || 'unavailable';
  gauge.setAttribute(
    'aria-label',
    target == null
      ? 'No indicator score: this page has not been analysed.'
      : `Local indicator score ${target} out of 100, ${meta.label.toLowerCase()}. Not a probability.`,
  );

  $('gauge-end').style.stopColor = meta ? meta.color : 'oklch(var(--muted-foreground))';
  const labelNode = $('site-level-label');
  labelNode.textContent = paused ? 'PAUSED' : meta ? meta.label : 'NOT ANALYSED';
  labelNode.style.color = meta && !paused ? meta.color : '';

  const progress = target == null ? 0 : (target / 100) * GAUGE_ARC;
  $('site-arc').style.strokeDasharray =
    `${(GAUGE_CIRCUMFERENCE * progress).toFixed(2)} ${GAUGE_CIRCUMFERENCE.toFixed(2)}`;
  animateScore(target, $('site-score'));
}

/**
 * One block control, five honest states. "Blocked" is only shown after the
 * service worker has read the rule back from Chrome's dynamic rule set.
 */
function renderBlock() {
  const scannable = Boolean(state.tab?.url && /^https?:/i.test(state.tab.url));
  const row = $('block-actions');
  row.hidden = !(scannable && state.tabState?.result);
  if (row.hidden) return;

  const host = (() => {
    try {
      return new URL(state.tab.url).hostname.replace(/^www\./, '');
    } catch {
      return '';
    }
  })();
  const enabled = Boolean(state.settings?.protectionEnabled);
  const block = state.blockState || { status: 'idle' };
  const blocked = block.status === 'blocked';
  const loading = block.status === 'loading';
  const failed = block.status === 'error';
  const confirmedThreat = blocked && block.kind === 'threat';

  const titleNode = $('block-title');
  const scopeNode = $('block-scope');
  const blockButton = $('block-site');
  const unblockButton = $('unblock-site');
  const labelNode = $('block-site-label');
  const spinner = $('block-spinner');

  row.classList.toggle('is-danger', blocked || failed);
  blockButton.classList.toggle('is-error', failed);
  blockButton.classList.toggle('is-loading', loading);
  spinner.hidden = !loading;

  blockButton.hidden = blocked;
  unblockButton.hidden = !blocked || confirmedThreat;
  blockButton.disabled = !enabled || loading;
  unblockButton.disabled = !enabled || loading;

  if (loading) {
    titleNode.textContent = 'Updating Protection…';
    labelNode.textContent = 'Updating Protection…';
    scopeNode.textContent = 'Waiting for Chrome to confirm the blocking rule.';
    return;
  }

  if (failed) {
    titleNode.textContent = 'Could Not Block';
    labelNode.textContent = 'Could Not Block';
    scopeNode.textContent = block.message || 'Chrome did not install the blocking rule, so nothing was blocked.';
    return;
  }

  if (blocked) {
    titleNode.textContent = 'Blocked';
    labelNode.textContent = 'Blocked';
    scopeNode.innerHTML = confirmedThreat
      ? `Confirmed threat indicator for <strong>${esc(block.host || host)}</strong>. Chrome stops this domain and its subdomains, and the rule cannot be removed here.`
      : `Chrome blocks <strong>${esc(block.host || host)}</strong> and all of its subdomains before the page loads.`;
    return;
  }

  if (!enabled) {
    titleNode.textContent = 'Block Website';
    labelNode.textContent = 'Block Website';
    scopeNode.textContent = 'Protection is OFF, so Chrome is not enforcing blocking rules. Turn protection on to block or unblock.';
    return;
  }

  titleNode.textContent = 'Block Website';
  labelNode.textContent = 'Block Website';
  scopeNode.innerHTML = `Blocks <strong>${esc(host)}</strong> and all of its subdomains in Chrome, not just this page.`;
}

function renderConnection(result) {
  const node = $('site-connection');
  if (!result || !result.scheme) {
    node.hidden = true;
    node.textContent = '';
    return;
  }
  const secure = result.scheme === 'https';
  node.hidden = false;
  node.classList.toggle('is-warning', !secure);
  node.textContent = secure
    ? 'Connection: encrypted (HTTPS) — TLS is not independently verified'
    : 'Connection: not encrypted (HTTP)';
}

function renderSite() {
  renderBlock();
  const result = state.tabState?.result || null;
  const domainNode = $('site-domain');
  const levelNode = $('site-level');
  const summaryNode = $('site-summary');
  const reasonsNode = $('home-reasons');
  const scanButton = $('scan-site');

  const scannable = Boolean(state.tab?.url && /^https?:/i.test(state.tab.url));
  scanButton.disabled = !scannable;

  if (!scannable) {
    domainNode.textContent = state.tab?.url ? 'Internal browser page' : 'No active website';
    levelNode.textContent = 'Not analysed';
    levelNode.className = 'badge tone-neutral';
    renderConnection(null);
    renderScore(null, null);
    summaryNode.textContent = 'Open an ordinary website to scan it.';
    reasonsNode.innerHTML = '';
    return;
  }

  if (!result) {
    domainNode.textContent = (() => {
      try {
        return new URL(state.tab.url).hostname;
      } catch {
        return 'Current tab';
      }
    })();
    levelNode.textContent = state.tabState?.status === 'analyzing' ? 'Analysing…' : 'Not analysed';
    levelNode.className = 'badge tone-neutral';
    renderConnection(null);
    renderScore(null, null);
    summaryNode.textContent = state.tabState?.status === 'analyzing'
      ? 'The local engine is analysing this page.'
      : 'Scan this page to run a local assessment.';
    reasonsNode.innerHTML = '';
    return;
  }

  const unavailable = result.analysis_complete === false;
  domainNode.textContent = result.display_host || result.domain || state.tab.url;
  levelNode.textContent = unavailable
    ? 'Analysis Unavailable'
    : result.blocked
      ? 'Blocked'
      : result.label || '—';
  levelNode.className = `badge ${unavailable ? 'tone-neutral' : result.blocked ? 'tone-danger' : LEVEL_TONE[result.level] || 'tone-neutral'}`;
  renderConnection(result);
  renderScore(unavailable ? null : Math.round(Number(result.score) || 0), unavailable ? null : result.level);
  summaryNode.textContent = result.explanation?.summary
    || (unavailable ? 'The engine did not answer. No safety claim is made.' : '');

  // Informational notes (for example "HTTPS in address") describe the
  // connection, not a warning. Connection state has its own line above.
  const reasons = (result.explanation?.reasons || []).filter((reason) => reason.tone !== 'info');
  reasonsNode.innerHTML = reasons.slice(0, 3).map((reason) => `
    <p class="reason">
      <svg width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><use href="#i-alert"/></svg>
      <span><strong style="color: oklch(var(--foreground))">${esc(reason.label)}</strong> — ${esc(reason.detail)}</span>
    </p>`).join('');
}

/* ------------------------------------------------------------------ actions */

async function loadBlockState() {
  if (!state.tab?.id || !/^https?:/i.test(state.tab.url || '')) {
    state.blockState = { status: 'idle', host: '', kind: 'none' };
    return;
  }
  const response = await send({ type: 'sb:isBlocked', url: state.tab.url });
  if (response?.ok && response.blocked) {
    state.blockState = {
      status: 'blocked',
      host: response.entry?.host || '',
      kind: response.kind || 'block',
      removable: Boolean(response.removable),
    };
  } else {
    state.blockState = { status: 'idle', host: '', kind: 'none' };
  }
}

async function blockCurrentSite() {
  if (!state.tab?.url) return;
  const previous = state.blockState;
  state.blockState = { status: 'loading', host: previous.host || '', kind: 'none' };
  renderBlock();

  const response = await send({ type: 'sb:blockSite', url: state.tab.url, tabId: state.tab.id });
  if (!response?.ok) {
    state.blockState = {
      status: 'error',
      host: previous.host || '',
      kind: 'none',
      message: response?.message || 'Chrome did not install the blocking rule.',
    };
    renderBlock();
    toast(response?.message || 'The blocking rule was not installed.');
    return;
  }

  await loadBlockState();
  renderBlock();
  toast(
    response.already
      ? `${response.host} is already blocked`
      : `${response.host} blocked — domain and subdomains`,
  );
  state.events = await getEvents();
  renderStats();
}

async function unblockCurrentSite() {
  const host = state.blockState?.host;
  if (!host) return;
  const previous = state.blockState;
  state.blockState = { status: 'loading', host, kind: previous.kind };
  renderBlock();

  const response = await send({ type: 'sb:unblockSite', host });
  if (!response?.ok) {
    state.blockState = {
      status: 'error',
      host,
      kind: 'none',
      message: response?.message || 'Chrome still reports the rule as active.',
    };
    renderBlock();
    toast(response?.message || 'The blocking rule could not be removed.');
    return;
  }
  await loadBlockState();
  renderBlock();
  toast(`${response.host} unblocked`);
}

async function toggleProtection() {
  const enabled = !state.settings?.protectionEnabled;
  const response = await send({ type: 'sb:setProtection', enabled });
  if (!response?.ok) {
    toast('The setting could not be changed.');
    return;
  }
  state.settings = response.settings;
  renderProtection();
  renderSite();
  state.events = await getEvents();
  renderStats();
  toast(enabled ? 'Protection enabled' : 'Protection disabled — account and history kept');
}

async function scanCurrentPage() {
  if (!state.tab?.id || !/^https?:/i.test(state.tab.url || '')) {
    toast('This tab is not a scannable page.');
    return;
  }
  const button = $('scan-site');
  const label = $('scan-site-label');
  button.disabled = true;
  label.textContent = 'Scanning…';
  const response = await send({ type: 'sb:scan', url: state.tab.url });
  label.textContent = 'Scan this page';
  button.disabled = false;
  if (!response?.ok) {
    toast(response?.message || 'The local engine did not answer.');
    return;
  }
  const result = response.result || null;
  if (result) state.tabState = { ...(state.tabState || {}), result, status: 'ready' };
  const refreshed = await send({ type: 'sb:getState', tabId: state.tab.id });
  if (refreshed?.ok && refreshed.state) {
    state.tabState = refreshed.state.result || !result
      ? refreshed.state
      : { ...refreshed.state, result };
  }
  state.events = await getEvents();
  renderSite();
  renderStats();
  const scored = state.tabState?.result;
  if (!scored || scored.analysis_complete === false) {
    toast('Analysis unavailable — no safety score was produced.');
  } else {
    toast(`Scan complete — score ${Math.round(Number(scored.score) || 0)}/100`);
  }
}

/* --------------------------------------------------------------------- main */

async function loadActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  state.tab = tab || null;
  if (!tab?.id || !/^https?:/i.test(tab.url || '')) {
    state.tabState = null;
    return;
  }
  const response = await send({ type: 'sb:getState', tabId: tab.id });
  state.tabState = response?.ok ? response.state : null;
}

function wire() {
  $('open-details').addEventListener('click', () => openDetailsPage('overview'));
  $('open-scanner').addEventListener('click', () => openDetailsPage('scanner'));
  $('open-activity').addEventListener('click', () => openDetailsPage('activity'));
  $('open-account').addEventListener('click', () => openDetailsPage('account'));
  $('header-settings').addEventListener('click', () => openDetailsPage('settings'));
  $('stat-blocked').addEventListener('click', () => openDetailsPage('blocked'));
  $('protection-switch').addEventListener('click', toggleProtection);
  $('scan-site').addEventListener('click', scanCurrentPage);
  $('block-site').addEventListener('click', blockCurrentSite);
  $('unblock-site').addEventListener('click', unblockCurrentSite);
}

async function main() {
  await initTheme();
  wire();

  state.settings = await getSettings();
  state.events = await getEvents();
  renderProtection();
  renderStats();

  await loadActiveTab();
  await loadBlockState();
  renderSite();
}

main().catch((error) => {
  console.error('[SecureBrowse] popup init failed', error);
  toast('SecureBrowse could not read its local state.');
});
