/**
 * SecureBrowse — MV3 service worker.
 *
 * Responsibilities
 * ----------------
 *  1. Score every navigation with the local Python engine and update the badge.
 *  2. Redirect high-risk navigations to the extension-hosted warning page.
 *  3. Keep declarativeNetRequest block rules in sync with the local blocklist.
 *  4. Own the one-time override grants issued by the warning page.
 *  5. Log security events (domain + redacted path only) to chrome.storage.local.
 *
 * Timing model
 * ------------
 *  - Blocklist matches are stopped *before the request* by declarativeNetRequest.
 *  - Everything else is assessed *after* the navigation starts, because Chrome
 *    offers no pre-request hook for arbitrary navigations. Unknown pages are
 *    therefore not guaranteed to be blocked before they load; that limitation is
 *    stated in the UI and documentation.
 */

import {
  DEFAULT_SETTINGS,
  ENGINE_VERSION,
  EVENT_TYPE,
  KEYS,
  LEVEL,
  LEVEL_BADGE,
  LIMITS,
  MESSAGE,
} from '../lib/constants.js';
import { analyzeBatch, analyzeUrl, closePort, engineInfo, engineStatus, onEngineState, ping } from '../lib/native.js';
import {
  addEvent,
  clearCache,
  consumeOverride,
  getCache,
  getEvents,
  getHealth,
  getSettings,
  grantOverride,
  pruneEvents,
  putCache,
  setHealth,
  updateSettings,
} from '../lib/storage.js';
import { isHttpUrl, isRestrictedUrl, redactForStorage } from '../lib/url.js';

const warningPayloads = new Map(); // token -> pending warning
const tabStates = new Map(); // tabId -> { url, status, result, engineOnline }
const inflight = new Map(); // tabId -> Promise
let rulesReady = false;
let cachedBlocklist = [];

/* ------------------------------------------------------------------ badge */

function setBadge(level, tabId, tooltip) {
  const spec = LEVEL_BADGE[level] || LEVEL_BADGE[LEVEL.UNAVAILABLE];
  const target = tabId != null ? { tabId } : {};
  chrome.action.setBadgeText({ text: spec.text, ...target }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ color: spec.color, ...target }).catch(() => {});
  if (tooltip) chrome.action.setTitle({ title: tooltip, ...target }).catch(() => {});
}

function clearBadge(tabId) {
  const target = tabId != null ? { tabId } : {};
  chrome.action.setBadgeText({ text: '', ...target }).catch(() => {});
}

function badgeForLevel(level) {
  if (level === LEVEL.LOW) return 'OK';
  if (level === LEVEL.CAUTION) return '!';
  if (level === LEVEL.HIGH) return '!!';
  return '?';
}

/* ------------------------------------------------------- declarativeNetRequest */

function normalizeHost(host) {
  return String(host || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].replace(/\.$/, '');
}

async function loadLocalList(path) {
  try {
    const response = await fetch(chrome.runtime.getURL(path));
    if (!response.ok) return [];
    const data = await response.json();
    const entries = Array.isArray(data?.blocklist) ? data.blocklist : [];
    return entries
      .map((entry) => (typeof entry === 'string' ? { host: entry } : entry))
      .map((entry) => ({ ...entry, host: normalizeHost(entry.host) }))
      .filter((entry) => entry.host && entry.host.includes('.'));
  } catch {
    return [];
  }
}

async function syncBlockRules() {
  try {
    cachedBlocklist = await loadLocalList('data/local_blocklist.json');
    const settings = await getSettings();
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((rule) => rule.id);

    if (!settings.protectionEnabled || cachedBlocklist.length === 0) {
      if (removeRuleIds.length) {
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds });
      }
      rulesReady = true;
      return { rules: 0, blocklist: cachedBlocklist.length, enabled: settings.protectionEnabled };
    }

    const addRules = cachedBlocklist.map((entry, index) => ({
      id: 1000 + index,
      priority: 1,
      action: { type: 'block' },
      condition: {
        requestDomains: [entry.host],
        resourceTypes: ['main_frame', 'sub_frame'],
      },
    }));

    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
    rulesReady = true;
    await setHealth({ ...(await safeHealth()), rules: addRules.length, blocklistSize: cachedBlocklist.length });
    return { rules: addRules.length, blocklist: cachedBlocklist.length, enabled: true };
  } catch (error) {
    rulesReady = false;
    return { rules: 0, error: error?.message || 'rule sync failed' };
  }
}

async function safeHealth() {
  return (await getHealth()) || {};
}

async function clearBlockRules() {
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    if (existing.length) {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: existing.map((rule) => rule.id),
      });
    }
  } catch {
    /* nothing to clear */
  }
}

/* ------------------------------------------------------------ event logging */

function timeParts(date = new Date()) {
  const pad = (value) => String(value).padStart(2, '0');
  return {
    date: `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`,
    time: `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`,
    iso: date.toISOString(),
  };
}

async function logSystemEvent({ eventType, action, note }) {
  const settings = await getSettings();
  if (!settings.storeHistory) return null;
  const stamp = timeParts();
  const event = {
    id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: stamp.iso,
    date: stamp.date,
    time: stamp.time,
    domain: 'SecureBrowse',
    displayHost: 'SecureBrowse',
    redactedUrl: '',
    level: 'info',
    label: 'System',
    score: null,
    action,
    reason: note || '',
    primaryReason: null,
    reasons: [],
    source: 'automatic',
    eventType,
    modelVersion: null,
    engineVersion: ENGINE_VERSION,
    detectionSource: 'settings',
    blocklistMatched: false,
    note: note || null,
    featureSnapshot: null,
    detectionTimingMs: null,
  };
  await addEvent(event);
  return event;
}

async function logEvent({ result, eventType, action, note }) {
  const settings = await getSettings();
  if (!settings.storeHistory) return;
  const stamp = timeParts();
  const risk = result?.risk || {};
  const event = {
    id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: stamp.iso,
    date: stamp.date,
    time: stamp.time,
    domain: result?.domain || 'unknown',
    displayHost: result?.display_host || result?.domain || 'unknown',
    redactedUrl: result?.redacted_url || '',
    level: result?.level || LEVEL.UNAVAILABLE,
    label: result?.label || 'Analysis Unavailable',
    score: Number(result?.score ?? 0),
    action: action || 'Allowed',
    reason:
      result?.explanation?.summary ||
      result?.validation?.message ||
      'No explanation was produced.',
    primaryReason: result?.explanation?.reasons?.[0]?.label || null,
    reasons: (result?.explanation?.reasons || []).slice(0, 8).map((reason) => ({
      label: reason.label,
      detail: reason.detail,
      tone: reason.tone,
      weight: reason.weight,
    })),
    source: eventType === EVENT_TYPE.SCANNED ? 'manual' : 'automatic',
    eventType,
    modelVersion: result?.engine?.model_version || 'heuristic-only',
    engineVersion: result?.engine?.version || ENGINE_VERSION,
    detectionSource: result?.ml?.available ? 'heuristic+ml' : 'heuristic',
    blocklistMatched: Boolean(result?.blocklist?.matched && result?.blocklist?.kind === 'block'),
    note: note || null,
    featureSnapshot: result?.features || null,
    detectionTimingMs: result?.engine?.timing_ms ?? null,
  };
  await addEvent(event);
  return event;
}

/* ------------------------------------------------------------ tab analysis */

function cacheKeyFor(url) {
  try {
    const parsed = new URL(url);
    return `${parsed.protocol}//${parsed.hostname.toLowerCase()}`;
  } catch {
    return String(url || '').slice(0, 200);
  }
}

async function readCached(url) {
  const cache = await getCache();
  const entry = cache[cacheKeyFor(url)];
  if (!entry) return null;
  if (Date.now() - entry.at > LIMITS.cacheTtlMs) return null;
  return entry.result;
}

function broadcast(payload) {
  chrome.runtime.sendMessage(payload).catch(() => {
    /* no popup open — expected */
  });
}

function pendingWarningToken() {
  return `w-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

async function issueWarning(tabId, url, result) {
  const token = pendingWarningToken();
  warningPayloads.set(token, { tabId, url, result, at: Date.now() });
  // Bound the in-memory store; a stale warning must not leak memory.
  for (const [key, value] of warningPayloads) {
    if (Date.now() - value.at > 5 * 60 * 1000) warningPayloads.delete(key);
  }
  const target = `${chrome.runtime.getURL('warning/warning.html')}?t=${token}`;
  try {
    await chrome.tabs.update(tabId, { url: target });
    return true;
  } catch {
    return false;
  }
}

async function analyzeTab(tabId, url, { manual = false, force = false } = {}) {
  if (!isHttpUrl(url)) {
    tabStates.set(tabId, { url, status: 'skipped', result: null, reason: 'restricted' });
    clearBadge(tabId);
    broadcast({ channel: 'sb:tab', tabId, status: 'skipped', url });
    return null;
  }

  const settings = await getSettings();
  if (!settings.protectionEnabled && !manual) {
    tabStates.set(tabId, { url, status: 'paused', result: null });
    clearBadge(tabId);
    broadcast({ channel: 'sb:tab', tabId, status: 'paused', url });
    return null;
  }

  if (!force) {
    const cached = await readCached(url);
    if (cached) {
      tabStates.set(tabId, { url, status: 'ready', result: cached, engineOnline: true, cached: true });
      setBadge(cached.level, tabId, `SecureBrowse — ${cached.label} (${cached.score}/100)`);
      broadcast({ channel: 'sb:tab', tabId, status: 'ready', result: cached, cached: true });
      return cached;
    }
  }

  tabStates.set(tabId, { url, status: 'analyzing', result: null });
  broadcast({ channel: 'sb:tab', tabId, status: 'analyzing', url });

  const response = await analyzeUrl(url);
  let result;
  if (response.ok && response.payload) {
    result = response.payload;
  } else {
    // Transport failure: report ANALYSIS UNAVAILABLE. A failed analysis is never
    // treated as safe, and never silently upgraded to a low-risk verdict.
    result = {
      url,
      domain: (() => {
        try {
          return new URL(url).hostname.toLowerCase();
        } catch {
          return null;
        }
      })(),
      level: LEVEL.UNAVAILABLE,
      label: 'Analysis Unavailable',
      score: 0,
      risk: { score: 0, level: LEVEL.UNAVAILABLE, notes: [response.error?.message || 'Engine unavailable'] },
      explanation: {
        summary:
          'The local Python engine did not answer, so this page was not analysed. No safety claim is made.',
        reasons: [],
        signals: [],
        recommendation:
          'Check that the SecureBrowse native host is installed, then run the scan again.',
        limitations: ['Analysis did not complete. Failure is never treated as safe.'],
      },
      ml: { available: false, label: 'unavailable' },
      blocklist: { matched: false, kind: 'none' },
      engine: { version: ENGINE_VERSION, model_version: null, timing_ms: null },
      analysis_complete: false,
      transportError: response.error?.code || 'unknown',
    };
    await setHealth({ online: false, reason: response.error?.message || 'No response' });
  }

  tabStates.set(tabId, {
    url,
    status: result.analysis_complete === false ? 'unavailable' : 'ready',
    result,
    engineOnline: result.analysis_complete !== false,
  });

  setBadge(
    result.level,
    tabId,
    `SecureBrowse — ${result.label}${result.analysis_complete === false ? '' : ` (${result.score}/100)`}`,
  );

  if (result.analysis_complete !== false) {
    await putCache(cacheKeyFor(url), result);
  }

  broadcast({ channel: 'sb:tab', tabId, status: 'ready', result });

  // Automatic (non-manual) navigations feed the security log and the warning page.
  if (!manual && result.analysis_complete !== false) {
    await handlePolicy(tabId, url, result, settings);
  }

  if (manual) {
    await logEvent({
      result,
      eventType: result.analysis_complete === false ? EVENT_TYPE.FAILED : EVENT_TYPE.SCANNED,
      action: result.analysis_complete === false ? 'Not analysed' : 'Scanned',
    });
  } else if (result.analysis_complete === false) {
    await logEvent({ result, eventType: EVENT_TYPE.FAILED, action: 'Not analysed' });
  }

  return result;
}

async function handlePolicy(tabId, url, result, settings) {
  const blockMatch = result.blocklist?.matched && result.blocklist?.kind === 'block';

  if (blockMatch) {
    await logEvent({
      result,
      eventType: EVENT_TYPE.BLOCKED,
      action: 'Blocked',
      note: `Local blocklist: ${result.blocklist.entry}`,
    });
    if (settings.blockHighRisk) await issueWarning(tabId, url, result);
    return;
  }

  if (result.level === LEVEL.HIGH) {
    await logEvent({ result, eventType: EVENT_TYPE.WARNING, action: 'Warned' });
    if (settings.blockHighRisk) await issueWarning(tabId, url, result);
    return;
  }

  if (result.level === LEVEL.CAUTION) {
    await logEvent({ result, eventType: EVENT_TYPE.WARNING, action: 'Warned' });
  }
}

function schedule(tabId, url, options = {}) {
  const existing = inflight.get(tabId);
  if (existing && !options.force) return existing;
  const task = analyzeTab(tabId, url, options).finally(() => inflight.delete(tabId));
  inflight.set(tabId, task);
  return task;
}

/* --------------------------------------------------------- message handling */

async function refreshRealtimeState() {
  const settings = await getSettings();
  if (!settings.protectionEnabled) return { online: false, paused: true };
  const response = await ping();
  const online = Boolean(response.ok);
  await setHealth({
    online,
    hostVersion: response.payload?.host_version || null,
    modelAvailable: response.payload?.model_available ?? null,
    reason: online ? null : response.error?.message || 'No response',
  });
  return { online, paused: false, modelAvailable: response.payload?.model_available ?? null };
}

async function handleMessage(message, sender) {
  if (!message || typeof message !== 'object' || typeof message.type !== 'string') {
    return { ok: false, error: 'bad_message' };
  }

  switch (message.type) {
    case 'sb:getState': {
      const settings = await getSettings();
      let tabId = message.tabId;
      if (tabId == null && sender?.tab?.id != null) tabId = sender.tab.id;
      const state = tabId != null ? tabStates.get(tabId) || null : null;
      const health = await getHealth();
      return {
        ok: true,
        tabId,
        state,
        settings,
        health,
        engineVersion: ENGINE_VERSION,
        blocklistSize: cachedBlocklist.length,
      };
    }

    case 'sb:scan': {
      const url = message.url;
      if (!isHttpUrl(url)) {
        return {
          ok: false,
          error: 'invalid_url',
          message: 'Only http and https addresses can be scanned.',
        };
      }
      const response = await analyzeUrl(url, message.pageSignals);
      if (!response.ok) {
        const failed = {
          url,
          domain: null,
          level: LEVEL.UNAVAILABLE,
          label: 'Analysis Unavailable',
          score: 0,
          risk: { score: 0, level: LEVEL.UNAVAILABLE },
          explanation: {
            summary: 'The local engine did not answer for this scan.',
            reasons: [],
            signals: [],
            recommendation: 'Check the native host installation and try again.',
            limitations: ['Analysis did not complete.'],
          },
          ml: { available: false, label: 'unavailable' },
          blocklist: { matched: false, kind: 'none' },
          engine: { version: ENGINE_VERSION, model_version: null, timing_ms: null },
          analysis_complete: false,
        };
        await logEvent({ result: failed, eventType: EVENT_TYPE.FAILED, action: 'Not analysed' });
        return { ok: true, result: failed, engineOnline: false };
      }
      const result = response.payload;
      await putCache(cacheKeyFor(url), result);
      await logEvent({
        result,
        eventType: EVENT_TYPE.SCANNED,
        action: result.level === LEVEL.HIGH ? 'High risk' : 'Scanned',
      });
      return { ok: true, result, engineOnline: true };
    }

    case 'sb:scanBatch': {
      const urls = Array.isArray(message.urls) ? message.urls.slice(0, LIMITS.maxBatch) : [];
      const clean = urls.filter((entry) => isHttpUrl(entry));
      if (!clean.length) return { ok: true, results: [] };
      const response = await analyzeBatch(clean);
      if (!response.ok) return { ok: false, error: response.error?.code || 'batch_failed' };
      return { ok: true, results: response.payload?.results || [] };
    }

    case 'sb:analyzeLink': {
      const url = message.url;
      if (!isHttpUrl(url)) return { ok: false, error: 'invalid_url' };
      const cached = await readCached(url);
      if (cached) return { ok: true, result: cached, cached: true };
      const response = await analyzeUrl(url);
      if (!response.ok) return { ok: false, error: response.error?.code || 'engine_unavailable' };
      const result = response.payload;
      await putCache(cacheKeyFor(url), result);
      return { ok: true, result };
    }

    case 'sb:searchResults': {
      const urls = Array.isArray(message.urls) ? message.urls.slice(0, LIMITS.maxBatch) : [];
      const clean = [...new Set(urls.filter((entry) => isHttpUrl(entry)))];
      const pageHost = sender?.tab?.url ? (() => {
        try {
          return new URL(sender.tab.url).hostname;
        } catch {
          return null;
        }
      })() : null;
      const filtered = clean.filter((entry) => {
        try {
          const host = new URL(entry).hostname;
          if (pageHost && host === pageHost) return false;
          return true;
        } catch {
          return false;
        }
      });
      if (!filtered.length) return { ok: true, results: [] };
      const response = await analyzeBatch(filtered);
      if (!response.ok) return { ok: false, error: response.error?.code || 'engine_unavailable' };
      return { ok: true, results: response.payload?.results || [] };
    }

    case 'sb:setProtection': {
      const enabled = Boolean(message.enabled);
      const settings = await getSettings();
      const next = await updateSettings({ protectionEnabled: enabled });
      if (settings.protectionEnabled !== enabled) {
        await logSystemEvent({
          eventType: enabled ? EVENT_TYPE.PROTECTION_ON : EVENT_TYPE.PROTECTION_OFF,
          action: enabled ? 'Protection enabled' : 'Protection disabled',
          note: enabled
            ? 'Real-time protection was turned on. Local scanning resumed.'
            : 'Real-time protection was turned off. Nothing is being blocked.',
        });
      }
      if (enabled) {
        await syncBlockRules();
        clearCache();
      } else {
        await clearBlockRules();
      }
      const tabs = await chrome.tabs.query({});
      for (const tab of tabs) {
        if (enabled) {
          if (isHttpUrl(tab.url)) schedule(tab.id, tab.url, { force: true });
        } else {
          clearBadge(tab.id);
        }
      }
      broadcast({ channel: 'sb:settings', settings: next });
      return { ok: true, settings: next, previously: settings.protectionEnabled };
    }

    case 'sb:setSettings': {
      const next = await updateSettings(message.patch || {});
      if (next.protectionEnabled === false) await clearBlockRules();
      else await syncBlockRules();
      broadcast({ channel: 'sb:settings', settings: next });
      return { ok: true, settings: next };
    }

    case 'sb:health': {
      const state = await refreshRealtimeState();
      const info = state.online ? await engineInfo() : null;
      return {
        ok: true,
        ...state,
        reason: state.reason || null,
        info: info?.ok ? info.payload : null,
        blocklistSize: cachedBlocklist.length,
        rules: cachedBlocklist.length,
        rulesReady,
      };
    }

    case 'sb:openDashboard': {
      const section = typeof message.section === 'string' ? message.section : 'overview';
      const target = `${chrome.runtime.getURL('details/details.html')}?section=${encodeURIComponent(section)}`;
      // Reuse the tab that asked (the warning page) so the dangerous address
      // is replaced rather than left open behind a new tab.
      if (sender?.tab?.id != null) {
        await chrome.tabs.update(sender.tab.id, { url: target });
        return { ok: true, tabId: sender.tab.id };
      }
      const tab = await chrome.tabs.create({ url: target });
      return { ok: true, tabId: tab?.id ?? null };
    }

    case 'sb:overrideDenied': {
      const payload = warningPayloads.get(message.token);
      if (!payload) return { ok: true, logged: false };
      await logEvent({
        result: payload.result,
        eventType: EVENT_TYPE.OVERRIDE_DENIED,
        action: 'Override denied',
        note: 'Local credentials were not accepted. The warning stayed in place.',
      });
      return { ok: true, logged: true };
    }

    case 'sb:getWarning': {
      const payload = warningPayloads.get(message.token);
      if (!payload) return { ok: false, error: 'expired' };
      return { ok: true, payload: { url: payload.url, result: payload.result, tabId: payload.tabId } };
    }

    case 'sb:grantOverride': {
      const token = message.token;
      const payload = warningPayloads.get(token);
      if (!payload) return { ok: false, error: 'expired' };
      if (payload.result?.blocklist?.matched && payload.result?.blocklist?.kind === 'block') {
        return { ok: false, error: 'blocklisted', message: 'Confirmed blocklist threats cannot be overridden.' };
      }
      await grantOverride({
        key: cacheKeyFor(payload.url),
        url: payload.url,
        expiresAt: Date.now() + 90 * 1000,
        createdAt: Date.now(),
      });
      warningPayloads.delete(token);
      await logEvent({
        result: payload.result,
        eventType: EVENT_TYPE.OVERRIDE,
        action: 'User override',
        note: 'Local protection lock verified; one-time override granted.',
      });
      try {
        await chrome.tabs.update(payload.tabId, { url: payload.url });
      } catch {
        return { ok: false, error: 'navigation_failed' };
      }
      return { ok: true };
    }

    case 'sb:backToSafety': {
      const token = message.token;
      const payload = warningPayloads.get(token);
      warningPayloads.delete(token);
      try {
        if (payload?.tabId != null) {
          const tab = await chrome.tabs.get(payload.tabId).catch(() => null);
          if (tab && tab.id != null && !isRestrictedUrl(tab.url)) {
            try {
              await chrome.tabs.goBack(payload.tabId);
              return { ok: true, navigated: true };
            } catch {
              /* no previous entry — fall through to the dashboard fallback */
            }
          }
        }
        await chrome.tabs.create({ url: chrome.runtime.getURL('details/details.html') });
        return { ok: true, navigated: true };
      } catch {
        return { ok: true, navigated: false };
      }
    }

    case 'sb:pageSignals': {
      // The content script reports structure only (booleans and counts).
      const tabId = sender?.tab?.id;
      const url = message.url;
      if (tabId == null || !isHttpUrl(url)) return { ok: true, ignored: true };
      const current = tabStates.get(tabId);
      if (!current || current.url !== url) return { ok: true, ignored: true };
      if (current.pageSignalsApplied) return { ok: true, ignored: true };
      current.pageSignalsApplied = true;
      const response = await analyzeUrl(url, message.signals);
      if (!response.ok || !response.payload) return { ok: false };
      const result = response.payload;
      tabStates.set(tabId, { url, status: 'ready', result, engineOnline: true, pageSignalsApplied: true });
      setBadge(result.level, tabId, `SecureBrowse — ${result.label} (${result.score}/100)`);
      broadcast({ channel: 'sb:tab', tabId, status: 'ready', result });
      // Re-analysis never re-triggers a warning: the navigation already happened.
      return { ok: true, level: result.level };
    }

    case 'sb:linkBlocked': {
      const tabId = sender?.tab?.id;
      const url = message.url;
      if (tabId == null || !isHttpUrl(url)) return { ok: false, error: 'invalid_request' };
      const cached = await readCached(url);
      let result = cached;
      if (!result) {
        const response = await analyzeUrl(url);
        if (!response.ok || !response.payload) return { ok: false, error: 'engine_unavailable' };
        result = response.payload;
        await putCache(cacheKeyFor(url), result);
      }
      const issued = await issueWarning(tabId, url, result);
      await logEvent({
        result,
        eventType: EVENT_TYPE.BLOCKED,
        action: 'Blocked',
        note: 'Link intercepted before navigation',
      });
      return { ok: issued };
    }

    case 'sb:clearCache': {
      await clearCache();
      return { ok: true };
    }

    case 'sb:reloadRules': {
      const summary = await syncBlockRules();
      return { ok: true, ...summary };
    }

    case 'sb:engineReload': {
      closePort();
      const state = await refreshRealtimeState();
      return { ok: true, ...state };
    }

    case 'sb:events': {
      return { ok: true, events: await getEvents() };
    }

    case 'sb:prune': {
      return { ok: true, events: await pruneEvents() };
    }

    default:
      return { ok: false, error: 'unknown_message_type' };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then((response) => sendResponse(response))
    .catch((error) => sendResponse({ ok: false, error: error?.message || 'internal_error' }));
  return true; // async response
});

/* --------------------------------------------------------------- lifecycle */

async function bootstrap() {
  const settings = await getSettings();
  if (settings.protectionEnabled) await syncBlockRules();
  await pruneEvents();
  await setHealth({ ...(await safeHealth()), online: false, engineVersion: ENGINE_VERSION });
  await refreshRealtimeState();
}

chrome.runtime.onInstalled.addListener(() => {
  bootstrap().then(() => {
    // Score any tab that is already open so the badge is never stale after install.
    chrome.tabs.query({}).then((tabs) => {
      for (const tab of tabs) {
        if (tab.id != null && isHttpUrl(tab.url)) schedule(tab.id, tab.url);
      }
    });
  });
});

chrome.runtime.onStartup.addListener(() => {
  bootstrap();
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    const state = tabStates.get(tabId);
    if (state?.result) {
      setBadge(state.result.level, tabId, `SecureBrowse — ${state.result.label}`);
    } else if (isHttpUrl(tab.url)) {
      schedule(tabId, tab.url);
    } else {
      clearBadge(tabId);
    }
  } catch {
    /* tab vanished */
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'loading' && changeInfo.url) {
    tabStates.delete(tabId);
  }
  if (!tab.url) return;
  if (tab.url.startsWith(chrome.runtime.getURL('warning/'))) {
    setBadge(LEVEL.HIGH, tabId, 'SecureBrowse — Security warning');
    return;
  }
  if (changeInfo.status === 'complete' || changeInfo.url) {
    schedule(tabId, tab.url);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabStates.delete(tabId);
  inflight.delete(tabId);
});

// declarativeNetRequest stops a blocklisted navigation before any page loads,
// so no analysis ever runs for it. Record the real block from the navigation
// error instead of leaving it out of the local history.
chrome.webNavigation.onErrorOccurred.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (details.error !== 'net::ERR_BLOCKED_BY_CLIENT') return;
  if (!isHttpUrl(details.url)) return;
  const host = (() => {
    try {
      return new URL(details.url).hostname.toLowerCase();
    } catch {
      return '';
    }
  })();
  const entry = cachedBlocklist.find(
    (item) => host === item.host || host.endsWith(`.${item.host}`),
  );
  if (!entry) return;
  tabStates.set(details.tabId, { url: details.url, status: 'blocked', result: null });
  await logEvent({
    result: {
      url: details.url,
      domain: host,
      display_host: host,
      redacted_url: redactForStorage(details.url),
      level: LEVEL.HIGH,
      label: 'High Risk',
      score: 0,
      blocklist: { matched: true, kind: 'block', entry: entry.host },
      ml: { available: false, label: 'unavailable' },
      engine: { version: ENGINE_VERSION, model_version: null, timing_ms: null },
      explanation: {
        summary: `Blocked before loading by the local blocklist entry “${entry.host}”.`,
        reasons: [{ label: 'Local blocklist', detail: entry.reason || entry.host, tone: 'destructive' }],
        signals: [],
      },
    },
    eventType: EVENT_TYPE.BLOCKED,
    action: 'Blocked',
    note: `Local blocklist: ${entry.host}`,
  });
});

// A one-time override grant is consumed as soon as the user actually lands on
// the page, so it can never be reused for a later visit.
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!isHttpUrl(details.url)) return;
  const consumed = await consumeOverride(cacheKeyFor(details.url));
  if (consumed) {
    tabStates.set(details.tabId, {
      url: details.url,
      status: 'overridden',
      result: { level: LEVEL.HIGH, label: 'High Risk — override used', score: 0 },
    });
  }
});

onEngineState((state) => {
  setHealth({ online: Boolean(state.online), reason: state.reason || null });
  broadcast({ channel: 'sb:engine', state });
});

// Keep the native port warm while the browser is open so scans stay fast.
chrome.alarms?.create?.('sb:keepalive', { periodInMinutes: 1 });
chrome.alarms?.onAlarm?.addListener((alarm) => {
  if (alarm.name === 'sb:keepalive') refreshRealtimeState();
});

bootstrap();
