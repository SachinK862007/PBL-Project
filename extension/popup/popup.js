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
};

const LEVEL_TONE = {
  low: 'tone-success',
  caution: 'tone-warning',
  high: 'tone-danger',
  unavailable: 'tone-neutral',
};

const LEVEL_META = {
  low: { label: 'SAFE', color: 'oklch(var(--success))' },
  caution: { label: 'CAUTION', color: 'oklch(var(--warning))' },
  high: { label: 'HIGH RISK', color: 'oklch(var(--destructive))' },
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

function renderSite() {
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
    renderScore(null, null);
    summaryNode.textContent = state.tabState?.status === 'analyzing'
      ? 'The local engine is analysing this page.'
      : 'Scan this page to run a local assessment.';
    reasonsNode.innerHTML = '';
    return;
  }

  const unavailable = result.analysis_complete === false;
  domainNode.textContent = result.display_host || result.domain || state.tab.url;
  levelNode.textContent = unavailable ? 'Analysis Unavailable' : result.label || '—';
  levelNode.className = `badge ${unavailable ? 'tone-neutral' : LEVEL_TONE[result.level] || 'tone-neutral'}`;
  renderScore(unavailable ? null : Math.round(Number(result.score) || 0), unavailable ? null : result.level);
  summaryNode.textContent = result.explanation?.summary
    || (unavailable ? 'The engine did not answer. No safety claim is made.' : '');

  const reasons = result.explanation?.reasons || [];
  reasonsNode.innerHTML = reasons.slice(0, 3).map((reason) => `
    <p class="reason">
      <svg width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><use href="#i-alert"/></svg>
      <span><strong style="color: oklch(var(--foreground))">${esc(reason.label)}</strong> — ${esc(reason.detail)}</span>
    </p>`).join('');
}

/* ------------------------------------------------------------------ actions */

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
}

async function main() {
  await initTheme();
  wire();

  state.settings = await getSettings();
  state.events = await getEvents();
  renderProtection();
  renderStats();

  await loadActiveTab();
  renderSite();
}

main().catch((error) => {
  console.error('[SecureBrowse] popup init failed', error);
  toast('SecureBrowse could not read its local state.');
});
