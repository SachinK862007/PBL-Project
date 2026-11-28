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
  TEST_MODE,
} from '../lib/constants.js';
import {
  analyzeBatch,
  analyzeUrl,
  closePort,
  engineInfo,
  engineStatus,
  isConnected,
  onEngineState,
  ping,
  threatCheck,
  threatRefresh,
  testModeDisable,
  testModeEnable,
  testModeStatus,
  threatStatus,
  threatUpdate,
} from '../lib/native.js';
import {
  addEvent,
  addThreatRule,
  addUserBlock,
  clearCache,
  consumeOverride,
  getCache,
  clearEvents,
  getEvents,
  getHealth,
  getSettings,
  getThreatMarker,
  getThreatRules,
  getUserBlocklist,
  grantOverride,
  pruneEvents,
  putCache,
  removeThreatRule,
  removeUserBlock,
  setHealth,
  setThreatMarker,
  updateSettings,
  addTestResult,
  clearTestData,
  clearTestResults,
  getTestMode,
  getTestResults,
  setTestMode,
} from '../lib/storage.js';
import {
  buildTestRule,
  classifyNavigation,
  installTestRule,
  isTestHost,
  isTestRuleId,
  readBackTestRule,
  removeTestRules,
  TEST_HOST,
} from '../lib/test_mode.js';
import {
  cacheEntryIsCurrent,
  needsCacheInvalidation,
} from '../lib/threat_health.js';
import { isHttpUrl, isRestrictedUrl, redactForStorage } from '../lib/url.js';

const warningPayloads = new Map(); // token -> pending warning
const tabStates = new Map(); // tabId -> { url, status, result, engineOnline }
const inflight = new Map(); // tabId -> Promise
let rulesReady = false;
let cachedBlocklist = [];
let cachedThreatHosts = [];
let threatUpdatePromise = null;
// Security Test Lab: one run at a time, and one navigation observation waiting
// for the temporary rule to be exercised.
let activeTestRun = null;
let pendingTestNavigation = null;

// Dynamic rule ids are partitioned: bundled/user blocks start at 1000, and
// confirmed-threat rules live far above them so the two sets never collide.
const BLOCK_RULE_BASE = 1000;
const THREAT_RULE_BASE = 20000;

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

/**
 * The blocking decisions this browser actually enforces: the bundled JSON list
 * plus the domains the user blocked from the popup or dashboard. Both feed the
 * same declarativeNetRequest rules, so the UI and Chrome cannot disagree.
 */
async function loadMergedBlocklist() {
  const bundled = await loadLocalList('data/local_blocklist.json');
  const manual = await getUserBlocklist();
  const merged = new Map();

  for (const entry of manual) {
    const host = normalizeHost(entry.host);
    if (!host || !host.includes('.')) continue;
    merged.set(host, { ...entry, host, origin: 'manual' });
  }
  for (const entry of bundled) {
    const host = normalizeHost(entry.host);
    if (!host || !host.includes('.')) continue;
    if (!merged.has(host)) merged.set(host, { ...entry, host, origin: 'bundled' });
  }
  return [...merged.values()];
}

/**
 * Install the real blocking rules: the merged user/bundled list (priority 1)
 * and the confirmed-threat rules (priority 2, so a confirmed threat always
 * outranks a user block). Nothing here is reported as active until Chrome has
 * accepted the rule set.
 */
async function syncBlockRules() {
  try {
    cachedBlocklist = await loadMergedBlocklist();
    const settings = await getSettings();
    const threatRules = (await getThreatRules()).slice(0, LIMITS.maxThreatRules);
    cachedThreatHosts = threatRules.map((entry) => entry.host);

    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((rule) => rule.id);

    if (!settings.protectionEnabled) {
      if (removeRuleIds.length) {
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds });
      }
      rulesReady = true;
      await setHealth({
        ...(await safeHealth()),
        rules: 0,
        blockRules: 0,
        threatRules: 0,
        blocklistSize: cachedBlocklist.length,
      });
      return {
        rules: 0,
        blockRules: 0,
        threatRules: 0,
        blocklist: cachedBlocklist.length,
        enabled: false,
      };
    }

    const blockRules = cachedBlocklist.map((entry, index) => ({
      id: BLOCK_RULE_BASE + index,
      priority: 1,
      action: { type: 'block' },
      condition: {
        requestDomains: [entry.host],
        resourceTypes: ['main_frame', 'sub_frame'],
      },
    }));
    const confirmedRules = threatRules.map((entry, index) => ({
      id: THREAT_RULE_BASE + index,
      priority: 2,
      action: { type: 'block' },
      condition: {
        requestDomains: [entry.host],
        resourceTypes: ['main_frame', 'sub_frame'],
      },
    }));
    const addRules = [...blockRules, ...confirmedRules];

    if (!addRules.length && !removeRuleIds.length) {
      rulesReady = true;
      return { rules: 0, blockRules: 0, threatRules: 0, blocklist: 0, enabled: true };
    }

    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });

    // Read back: a rule set Chrome silently trimmed must not be reported as
    // protection. Only rules actually present count.
    const installed = await chrome.declarativeNetRequest.getDynamicRules();
    const installedIds = new Set(installed.map((rule) => rule.id));
    const missing = addRules.filter((rule) => !installedIds.has(rule.id));
    if (missing.length) {
      rulesReady = false;
      await setHealth({
        ...(await safeHealth()),
        rules: installed.length,
        blocklistSize: cachedBlocklist.length,
        ruleError: `${missing.length} rule(s) were not installed by Chrome`,
      });
      return {
        rules: installed.length,
        blockRules: blockRules.length,
        threatRules: confirmedRules.length,
        blocklist: cachedBlocklist.length,
        enabled: true,
        error: 'rules_not_installed',
        message: `${missing.length} blocking rule(s) were not installed by Chrome.`,
      };
    }

    rulesReady = true;
    await setHealth({
      ...(await safeHealth()),
      rules: installed.length,
      blockRules: blockRules.length,
      threatRules: confirmedRules.length,
      blocklistSize: cachedBlocklist.length,
      ruleError: null,
    });
    return {
      rules: installed.length,
      blockRules: blockRules.length,
      threatRules: confirmedRules.length,
      blocklist: cachedBlocklist.length,
      enabled: true,
    };
  } catch (error) {
    rulesReady = false;
    await setHealth({
      ...(await safeHealth()),
      rules: 0,
      ruleError: error?.message || 'rule sync failed',
    }).catch(() => {});
    return {
      rules: 0,
      error: 'rule_sync_failed',
      message: error?.message || 'Chrome rejected the blocking rule update.',
    };
  }
}

/**
 * Install one rule for a domain a feed has confirmed as a threat. The rule is
 * only reported as installed after Chrome returns it from getDynamicRules.
 */
async function ensureThreatRule(host, meta = {}) {
  const value = normalizeHost(host);
  if (!value || !value.includes('.')) {
    return { installed: false, error: 'invalid_host', message: 'That indicator cannot be blocked.' };
  }

  // Safety net: the reserved test namespace can never become a production
  // threat rule, even if a test verdict reaches this function by mistake.
  if (isTestHost(value)) {
    return {
      installed: false,
      error: 'test_indicator',
      message: 'Reserved test indicators are never installed as production blocking rules.',
    };
  }

  const stored = await getThreatRules();
  const known = stored.find((entry) => entry.host === value);
  if (known) {
    const rules = await chrome.declarativeNetRequest.getDynamicRules().catch(() => []);
    if (rules.some((rule) => (rule.condition?.requestDomains || []).includes(value))) {
      return { installed: true, host: value, already: true };
    }
  }

  const settings = await getSettings();
  if (!settings.protectionEnabled) {
    return {
      installed: false,
      error: 'protection_paused',
      message: 'Protection is OFF, so no blocking rule was installed.',
    };
  }

  if (stored.length >= LIMITS.maxThreatRules) {
    return {
      installed: false,
      error: 'rule_limit',
      message: `Chrome's confirmed-threat rule limit (${LIMITS.maxThreatRules}) has been reached, so this domain was not added.`,
    };
  }

  if (!known) {
    await addThreatRule({
      host: value,
      indicator: meta.indicator || value,
      source: meta.source || 'threat_intel',
      feed_updated_at: meta.updated_at || null,
      added_at: new Date().toISOString(),
    });
  }

  const summary = await syncBlockRules();
  const rules = await chrome.declarativeNetRequest.getDynamicRules().catch(() => []);
  const installed = rules.some((rule) =>
    (rule.condition?.requestDomains || []).includes(value),
  );
  if (!installed) {
    // Roll back so the UI never claims a rule that Chrome did not install.
    if (!known) await removeThreatRule(value);
    await syncBlockRules();
    return {
      installed: false,
      error: summary.error || 'rule_not_installed',
      message:
        summary.message ||
        'Chrome did not accept the blocking rule, so the threat is not being enforced.',
    };
  }
  return { installed: true, host: value, already: Boolean(known) };
}

/** Drop stored threat rules whose domain is no longer in the local dataset. */
async function pruneThreatRules() {
  const stored = await getThreatRules();
  if (!stored.length) return { removed: 0 };
  const response = await threatCheck(stored.map((entry) => entry.host));
  if (!response.ok || !response.payload?.hosts) return { removed: 0, skipped: 'engine_unavailable' };

  const matches = response.payload.hosts;
  let removed = 0;
  for (const entry of stored) {
    if (!matches[entry.host]?.matched) {
      await removeThreatRule(entry.host);
      removed += 1;
    }
  }
  if (removed) await syncBlockRules();
  return { removed };
}

function decorateThreatStatus(status, settings) {
  if (!status) return null;
  return {
    ...status,
    enabled: settings?.threatFeedEnabled !== false,
    display_status:
      settings?.threatFeedEnabled === false
        ? 'disabled'
        : status.status === 'active'
          ? 'active'
          : status.status === 'stale'
            ? 'stale'
            : 'unavailable',
  };
}

async function readThreatStatus() {
  const settings = await getSettings();
  const response = await threatStatus();
  if (!response.ok) {
    return {
      ok: false,
      settings,
      error: response.error?.code || 'engine_unavailable',
      message:
        'The local engine did not answer, so threat-intelligence status is unknown.',
      status: null,
    };
  }
  const status = decorateThreatStatus(response.payload, settings);
  await syncThreatMarker(status);
  return { ok: true, settings, status };
}

/**
 * Remember which dataset the scan cache belongs to, and drop cached verdicts
 * when the feeds have produced a different dataset since they were stored.
 */
async function syncThreatMarker(status) {
  if (!status) return null;
  const marker = await getThreatMarker();
  if (needsCacheInvalidation(marker, status)) {
    await clearCache();
  }
  const updatedAt = status.updated_at || null;
  const indicators = Number(status.indicators) || 0;
  if (marker && marker.updatedAt === updatedAt && Number(marker.indicators) === indicators) {
    return marker;
  }
  return setThreatMarker({
    updatedAt,
    indicators,
    lastSuccessAt: status.last_success_at || null,
  });
}

async function updateThreats({ manual = false } = {}) {
  if (threatUpdatePromise) return threatUpdatePromise;
  const settings = await getSettings();
  if (settings.threatFeedEnabled === false) {
    return {
      ok: false,
      error: 'disabled',
      message: 'Threat-intelligence updates are disabled in Settings.',
    };
  }

  threatUpdatePromise = (async () => {
    const response = await threatUpdate();
    if (!response.ok || !response.payload) {
      const message = response.error?.message || 'The threat-intelligence update failed.';
      broadcast({ channel: 'sb:threat', state: { ok: false, message } });
      return { ok: false, error: response.error?.code || 'update_failed', message };
    }

    const payload = response.payload;
    if (!payload.ok) {
      // A failed download keeps the last valid dataset; say so explicitly.
      await setThreatMarker({
        lastAttemptAt: Date.now(),
        lastAttemptError: payload.message || 'Update failed',
      });
      broadcast({ channel: 'sb:threat', state: { ok: false, message: payload.message, status: payload.status || null } });
      if (manual) {
        await logSystemEvent({
          eventType: EVENT_TYPE.THREAT_UPDATE,
          action: 'Threat update failed',
          note: payload.message || 'No source could be updated.',
        });
      }
      return {
        ok: false,
        error: payload.error || 'update_failed',
        message: payload.message || 'No threat-intelligence source could be updated.',
        preserved: Boolean(payload.preserved),
        status: payload.status || null,
      };
    }

    // Verdicts change when the dataset changes, so stale cached results must go.
    await clearCache();
    await setThreatMarker({
      updatedAt: payload.updated_at || null,
      indicators: Number(payload.indicators) || 0,
      lastAttemptAt: Date.now(),
      lastAttemptError: null,
      lastSuccessAt: payload.updated_at || null,
    });
    await pruneThreatRules();
    broadcast({ channel: 'sb:threat', state: { ok: true, status: payload.status || null } });
    if (manual) {
      await logSystemEvent({
        eventType: EVENT_TYPE.THREAT_UPDATE,
        action: 'Threat intelligence updated',
        note: `${payload.indicators} indicators stored from ${(payload.sources || []).filter((s) => s.ok).length} source(s).`,
      });
    }
    return { ok: true, ...payload };
  })().finally(() => {
    threatUpdatePromise = null;
  });

  return threatUpdatePromise;
}

/**
 * Auto-refresh only when the dataset is old enough, and never on every page.
 * The download runs off the host's message thread, so a browse-in-progress is
 * not made to wait behind it.
 */
async function maybeUpdateThreats() {
  const settings = await getSettings();
  if (settings.threatFeedEnabled === false) return { skipped: 'disabled' };

  let status = await readThreatStatus();
  if (!status.ok) {
    // The packaged one-file host needs ~10 s for its first reply. A 3 s status
    // read on a freshly woken service worker therefore always lost the race, so
    // no download was ever requested and every lookup reported "no dataset".
    // Warm the host with a cold-start budget, then ask once more.
    await ping(LIMITS.threatWarmTimeoutMs);
    status = await readThreatStatus();
  }

  if (status.ok && status.status) {
    if (!status.status.needs_refresh) return { skipped: 'fresh' };
  } else {
    // Status is unknown: still allow a bounded attempt, but never one per alarm.
    const marker = await getThreatMarker();
    const lastAttempt = Number(marker?.lastAttemptAt) || 0;
    if (lastAttempt && Date.now() - lastAttempt < LIMITS.threatRefreshIntervalMs) {
      return { skipped: 'engine_unavailable' };
    }
  }

  const response = await threatRefresh(LIMITS.threatWarmTimeoutMs);
  if (!response.ok) {
    await setThreatMarker({
      lastAttemptAt: Date.now(),
      lastAttemptError: response.error?.message || 'Engine unavailable',
    });
    return { skipped: 'engine_unavailable' };
  }
  if (!response.payload?.started) return { skipped: 'already_running' };

  await setThreatMarker({ lastAttemptAt: Date.now(), lastAttemptError: null });
  broadcast({ channel: 'sb:threat', state: { ok: true, status: status.status || null } });
  // Best-effort follow-up so an open panel shows the finished result. The
  // 30-minute alarm and every panel open re-read the status anyway.
  setTimeout(async () => {
    const refreshed = await readThreatStatus();
    if (refreshed.ok) {
      broadcast({ channel: 'sb:threat', state: { ok: true, status: refreshed.status } });
    }
  }, 30_000);
  return { started: true };
}

/** Exact host or a subdomain of an entry — identical to requestDomains semantics. */
function blockEntryFor(host) {
  const value = normalizeHost(host);
  if (!value) return null;
  return cachedBlocklist.find((entry) => value === entry.host || value.endsWith(`.${entry.host}`)) || null;
}

/**
 * Apply the local block policy to an engine result so the popup, the search
 * labels and the enforced rules give the same verdict. The assessment itself
 * still comes from the Python engine; only the block decision is added here.
 */
function applyBlockPolicy(result, url) {
  if (!result) return result;
  let host = '';
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    host = '';
  }

  const explanation = result?.explanation || {};
  const reasons = Array.isArray(explanation.reasons) ? explanation.reasons : [];
  const intel = result?.threat_intel || {};

  // A confirmed feed match is the strongest decision the extension can make:
  // it outranks the model, the heuristic total and any allowlist entry.
  if (intel.matched) {
    const indicator = intel.indicator || host;
    const sourceName = intel.source_name || intel.source || 'a public feed';
    const isTestIndicator = Boolean(intel.test_mode);
    return {
      ...result,
      level: LEVEL.BLOCKED,
      label: 'Blocked',
      score: 0,
      blocked: true,
      confirmed_threat: true,
      threat: {
        matched: true,
        indicator,
        source: intel.source || null,
        source_name: sourceName,
        updated_at: intel.updated_at || null,
        stale: Boolean(intel.stale),
        test_mode: isTestIndicator,
      },
      explanation: {
        ...explanation,
        summary: isTestIndicator
          ? `This address matches the reserved test indicator “${indicator}” in the temporary Security Test Lab store. Test Mode is active; the host is not part of any public feed or the production dataset.`
          : `This address matches the confirmed threat indicator “${indicator}” in the local threat-intelligence dataset (${sourceName}). SecureBrowse blocks it before the page loads.`,
        why_blocked: isTestIndicator
          ? `Reserved test indicator: “${indicator}” exists only in the temporary test store and is removed when test mode is disabled.`
          : `Confirmed threat intelligence: “${indicator}” is listed by ${sourceName}${intel.stale ? ' in a stale local dataset' : ''}. Confirmed threats cannot be overridden.`,
        reasons: [
          {
            label: isTestIndicator ? 'Reserved test indicator (Test Mode)' : 'Confirmed threat intelligence',
            detail: `${indicator} — ${sourceName}${intel.stale ? ' (dataset is stale)' : ''}`,
            tone: 'destructive',
          },
          ...reasons,
        ].slice(0, 8),
      },
    };
  }

  const entry = blockEntryFor(host);
  if (!entry) return result;

  return {
    ...result,
    level: LEVEL.BLOCKED,
    label: 'Blocked',
    score: Math.min(Number(result?.score ?? 0), 8),
    blocked: true,
    blocklist: {
      ...(result?.blocklist || {}),
      matched: true,
      kind: 'block',
      entry: entry.host,
      reason: entry.reason || 'Blocked locally',
    },
    explanation: {
      ...explanation,
      summary: `This address matches your local blocklist entry “${entry.host}”. SecureBrowse stops it before the page loads.`,
      reasons: [
        { label: 'Local blocklist', detail: entry.reason || entry.host, tone: 'destructive' },
        ...reasons,
      ].slice(0, 8),
    },
  };
}

async function notifyContentScripts(settings) {
  const tabs = await chrome.tabs.query({}).catch(() => []);
  for (const tab of tabs) {
    if (tab.id == null) continue;
    chrome.tabs.sendMessage(tab.id, { channel: 'sb:settings', settings }).catch(() => {
      /* no content script on this tab */
    });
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
    // Nothing is installed while protection is off, and the dashboard must not
    // keep showing the previous count.
    await setHealth({
      ...(await safeHealth()),
      rules: 0,
      blockRules: 0,
      threatRules: 0,
      ruleError: null,
    });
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
    createdAt: Date.now(),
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
    threatIntelMatched: false,
    threatIntel: null,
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
    createdAt: Date.now(),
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
    detectionSource: result?.threat_intel?.matched
      ? 'threat-intel'
      : result?.ml?.available
        ? 'heuristic+ml'
        : 'heuristic',
    blocklistMatched: Boolean(result?.blocklist?.matched && result?.blocklist?.kind === 'block'),
    threatIntelMatched: Boolean(result?.threat_intel?.matched),
    threatIntel: result?.threat_intel?.matched
      ? {
          indicator: result.threat_intel.indicator,
          source: result.threat_intel.source_name || result.threat_intel.source || null,
          updated_at: result.threat_intel.updated_at || null,
          stale: Boolean(result.threat_intel.stale),
        }
      : null,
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
  // A cached verdict was decided against the dataset that existed at the time.
  // Once a feed update changes the dataset, the old answer must not survive.
  if (!cacheEntryIsCurrent(entry, await getThreatMarker())) return null;
  // Freshness travels with the result so labels and the popup can say how old
  // an assessment is instead of presenting a cached verdict as new.
  return { ...entry.result, cached: true, cached_at: entry.at };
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
    const cached = applyBlockPolicy(await readCached(url), url);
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

  const rawResult = result;
  result = applyBlockPolicy(rawResult, url);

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
    await putCacheSafely(url, rawResult);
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
  // Test-mode verdicts are temporary: no production rule, no security event and
  // no warning page. The Security Test Lab reports that outcome instead.
  if (result.threat_intel?.test_mode) return;

  const blockMatch = result.blocklist?.matched && result.blocklist?.kind === 'block';
  const threatMatch = result.threat_intel?.matched;

  if (threatMatch) {
    // Install and verify the Chrome rule first: the warning page is not the
    // protection, the declarativeNetRequest rule is.
    const rule = await ensureThreatRule(result.threat_intel.indicator || result.domain, {
      indicator: result.threat_intel.indicator,
      source: result.threat_intel.source,
      updated_at: result.threat_intel.updated_at,
    });
    await logEvent({
      result,
      eventType: EVENT_TYPE.BLOCKED,
      action: 'Blocked',
      note: `Confirmed threat intelligence: ${result.threat_intel.indicator} (${result.threat_intel.source_name || result.threat_intel.source || 'public feed'}). ${
        rule.installed ? 'Chrome rule verified installed.' : `Rule not installed: ${rule.message || rule.error}`
      }`,
    });
    if (settings.blockHighRisk) await issueWarning(tabId, url, result);
    return;
  }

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

/* ------------------------------------------------------------ Security Test Lab
 *
 * Test mode proves two real paths with a reserved, non-routable host:
 *   1. the normal local detection pipeline, with the reserved host added to a
 *      separate temporary indicator store (never the feed dataset);
 *   2. Chrome's declarativeNetRequest engine, with a temporary rule in its own
 *      id range that is read back and then exercised by a real navigation.
 *
 * Nothing here reports a pass without evidence, and nothing here edits the
 * production blocklist, allowlist, logs, settings or threat dataset.
 */

const TEST_CHECK_LABELS = Object.freeze({
  detection: 'Detection pipeline',
  classification: 'Threat classification',
  install: 'DNR rule installation',
  readback: 'DNR rule read-back',
  navigation: 'Actual browser navigation blocking',
  cleanup: 'Cleanup',
});

function testRunId(kind) {
  return `test-${kind}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

function testCheck(id, passed, detail) {
  return { id, label: TEST_CHECK_LABELS[id], passed: passed === true, detail: String(detail || '') };
}

function testRun(kind, checks, extra = {}) {
  return {
    id: testRunId(kind),
    kind,
    at: new Date().toISOString(),
    checks,
    passed: checks.length > 0 && checks.every((item) => item.passed),
    ...extra,
  };
}

function hostnameOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * Temporary verdicts are never cached: a cache entry outlives a test run and
 * would keep presenting a blocked result after test mode is switched off.
 */
async function putCacheSafely(url, result) {
  if (result?.threat_intel?.source === TEST_MODE.SOURCE) return;
  await putCache(cacheKeyFor(url), result, {
    threatUpdatedAt: result?.threat_intel?.updated_at || null,
  });
}

async function installedTestRules() {
  const rules = await chrome.declarativeNetRequest.getDynamicRules().catch(() => []);
  return rules.filter((rule) => isTestRuleId(rule.id));
}

async function captureRuleIds() {
  const rules = await chrome.declarativeNetRequest.getDynamicRules().catch(() => null);
  if (!Array.isArray(rules)) return null;
  return rules.map((rule) => Number(rule.id)).sort((a, b) => a - b);
}

/** A stable description of a production rule, independent of its id. */
function ruleFingerprint(rule) {
  const domains = (rule?.condition?.requestDomains || []).join('|');
  return `${domains}>${rule?.action?.type || 'none'}>${Number(rule?.priority) || 0}`;
}

async function captureProductionRules() {
  const rules = await chrome.declarativeNetRequest.getDynamicRules().catch(() => null);
  if (!Array.isArray(rules)) return null;
  return rules
    .filter((rule) => !isTestRuleId(rule.id))
    .map(ruleFingerprint)
    .sort();
}

/**
 * Remove every temporary test rule and restore the production rule set. Only
 * the test id range is touched, so a cleanup can never delete a real block.
 */
async function cleanupTemporaryRules() {
  const removed = await removeTestRules(chrome.declarativeNetRequest);
  const synced = await syncBlockRules();
  const remaining = await installedTestRules();
  return { ...removed, remaining: remaining.length, production: synced };
}

/**
 * Restart recovery: an interrupted run must not leave the reserved host
 * blocked. Production rules are left for syncBlockRules to reinstall.
 */
async function clearLeftoverTestRules() {
  const leftovers = await installedTestRules();
  if (leftovers.length) {
    await removeTestRules(chrome.declarativeNetRequest).catch(() => {});
  }
  const mode = await getTestMode();
  if (mode.status === 'running') {
    await setTestMode({ ...mode, status: 'aborted', ruleId: null, sessionId: null });
  }
  return leftovers.length;
}

/** The Python host owns the temporary store; this reports its real state. */
async function readTestStore() {
  const response = await testModeStatus();
  return {
    ok: Boolean(response.ok),
    state: response.ok ? response.payload : null,
    error: response.ok
      ? null
      : response.error?.message || 'The local engine did not answer.',
  };
}

/**
 * Facts the dashboard needs to explain a failure without the user opening
 * devtools: which extension instance answered, whether the manifest permission
 * for the navigation observer is really held, and what Chrome currently lists.
 */
async function collectTestLabDiagnostics() {
  const [permission, rules] = await Promise.all([
    chrome.permissions?.contains?.({ permissions: ['webNavigation'] }).catch(() => null) ?? null,
    chrome.declarativeNetRequest.getDynamicRules().catch(() => null),
  ]);
  return {
    extensionId: chrome.runtime.id,
    navigationPermission: permission,
    dynamicRules: Array.isArray(rules) ? rules.length : null,
    testRules: Array.isArray(rules)
      ? rules.filter((rule) => isTestRuleId(rule?.id)).length
      : null,
    nativePortOpen: isConnected(),
  };
}

async function collectTestLabState() {
  const [local, results, engine, testRules, diagnostics] = await Promise.all([
    getTestMode(),
    getTestResults(),
    readTestStore(),
    installedTestRules(),
    collectTestLabDiagnostics(),
  ]);

  let enabled = Boolean(local.enabled);
  let drift = false;
  // If the temporary store disappeared (cleared data, host reset), test mode
  // is genuinely off — the UI must not keep claiming otherwise.
  if (enabled && engine.state && engine.state.enabled !== true) {
    enabled = false;
    drift = true;
    await setTestMode({
      enabled: false,
      host: TEST_HOST,
      status: 'idle',
      disabledAt: new Date().toISOString(),
      reason: 'engine-store-missing',
    });
  }

  const runs = results.runs;
  return {
    ok: true,
    enabled,
    drift,
    host: TEST_HOST,
    engine: engine.state,
    engineOk: engine.ok,
    engineError: engine.error,
    indicators: Number(engine.state?.count) || 0,
    testRules: testRules.length,
    results: runs,
    running: activeTestRun ? activeTestRun.kind : null,
    lastRun: runs[0] || null,
    diagnostics,
  };
}

/** Turn a native transport failure into a message that names the real cause. */
function nativeFailureMessage(response, fallback) {
  const code = response?.error?.code || response?.payload?.error || null;
  const text = response?.error?.message || response?.payload?.message || null;
  if (code === 'timeout') {
    return 'The local Python host did not answer within 30 s. The packaged host can take that long on its very first start; wait a moment and try again.';
  }
  if (code === 'host_unavailable' || code === 'disconnected') {
    return `${text || 'The local Python host is not connected.'} If this persists, re-register the host with scripts/register_native_host.ps1 and restart Chrome.`;
  }
  return text || fallback;
}

/** Report state after clearing the in-flight flag so the UI cannot stay busy. */
async function finishedTestState() {
  activeTestRun = null;
  return collectTestLabState();
}

/**
 * Check 1 + 2: the real pipeline must return BLOCKED at score 0 from the
 * temporary store. Every value read here comes from the engine's own result.
 */
async function runDetectionTest() {
  if (activeTestRun) {
    return { ok: false, error: 'test_running', message: 'A Security Test Lab run is already in progress.' };
  }
  const mode = await getTestMode();
  if (!mode.enabled) {
    return { ok: false, error: 'test_mode_disabled', message: 'Enable Test Mode before running a detection test.' };
  }

  activeTestRun = { kind: 'detection', startedAt: Date.now() };
  try {
    const url = `${TEST_MODE.URL}detection-test`;
    const before = await threatStatus();
    // The first analysis after a browser start can wait on the packaged host's
    // cold start, so the test gets a wider budget than an interactive scan.
    const response = await analyzeUrl(url, undefined, LIMITS.testAnalysisTimeoutMs);
    const after = await threatStatus();
    // A temporary verdict must not survive the run in the scan cache.
    await clearCache();

    if (!response.ok || !response.payload) {
      const detail = response.error?.code === 'timeout'
        ? 'The local Python host did not answer within 30 s. On a cold start the packaged host has to unpack and load first; run the test again.'
        : response.error?.message || 'The local engine did not return a result.';
      const run = testRun('detection', [
        testCheck('detection', false, detail),
        testCheck('classification', false, 'Not evaluated: the detection pipeline produced no result.'),
      ], { url, reason: null, classification: null, productionUnchanged: null });
      await addTestResult(run);
      return { ok: true, run, state: await finishedTestState() };
    }

    const result = response.payload;
    const intel = result.threat_intel || {};
    const pipelinePassed = result.analysis_complete === true
      && typeof result.level === 'string'
      && Number.isFinite(Number(result.score));
    const classificationPassed = result.level === LEVEL.BLOCKED
      && Number(result.score) === 0
      && result.label === 'Blocked'
      && intel.matched === true
      && intel.source === TEST_MODE.SOURCE
      && intel.test_mode === true
      && result.risk?.confirmed_threat === true;

    const checks = [
      testCheck(
        'detection',
        pipelinePassed,
        pipelinePassed
          ? `The native host analysed the reserved host through the normal pipeline (engine ${result.engine?.version || ENGINE_VERSION}, ${Number(result.engine?.timing_ms) || 0} ms).`
          : 'The engine returned an incomplete result, so the pipeline cannot be counted as working.',
      ),
      testCheck(
        'classification',
        classificationPassed,
        classificationPassed
          ? `Classified ${result.label} at score 0 from the temporary test indicator “${intel.indicator}”.`
          : `Expected Blocked at score 0 from the temporary store; the engine returned ${result.label || 'no label'} at score ${result.score} (matched: ${Boolean(intel.matched)}, source: ${intel.source || 'none'}).`,
      ),
    ];

    const productionBefore = Number(before.payload?.indicators);
    const productionAfter = Number(after.payload?.indicators);
    const productionUnchanged = Number.isFinite(productionBefore) && Number.isFinite(productionAfter)
      ? productionBefore === productionAfter
      : null;

    const run = testRun('detection', checks, {
      url,
      reason: result.explanation?.summary || null,
      classification: `${result.label} (${result.level}) — score ${Number(result.score)}`,
      indicator: intel.indicator || null,
      source: intel.source_name || intel.source || null,
      productionIndicatorsBefore: Number.isFinite(productionBefore) ? productionBefore : null,
      productionIndicatorsAfter: Number.isFinite(productionAfter) ? productionAfter : null,
      productionUnchanged,
      engineVersion: result.engine?.version || ENGINE_VERSION,
    });
    await addTestResult(run);
    return { ok: true, run, state: await finishedTestState() };
  } finally {
    activeTestRun = null;
  }
}

/**
 * Navigate a background tab to the reserved host while the temporary rule is
 * installed, and report what Chrome actually did. The tab is opened blank and
 * the waiter is registered before the navigation starts, so the observation
 * cannot miss the event.
 */
async function attemptTestNavigation(rule) {
  let tab = null;
  try {
    tab = await chrome.tabs.create({ url: 'about:blank', active: false });
  } catch (error) {
    return {
      blocked: false,
      outcome: 'tab_failed',
      errorCode: null,
      detail: `Chrome could not open a test tab: ${error?.message || 'unknown error'}.`,
    };
  }
  if (!tab?.id) {
    return {
      blocked: false,
      outcome: 'tab_failed',
      errorCode: null,
      detail: 'Chrome did not return a tab id, so the navigation could not be observed.',
    };
  }

  const url = `${TEST_MODE.URL}blocking-test`;
  const outcome = await new Promise((resolve) => {
    let finish = () => {};
    const timer = setTimeout(() => finish({ timedOut: true }), LIMITS.testNavigationTimeoutMs);
    finish = (payload) => {
      clearTimeout(timer);
      if (pendingTestNavigation?.finish === finish) pendingTestNavigation = null;
      resolve(payload);
    };
    pendingTestNavigation = { tabId: tab.id, host: TEST_HOST, finish };
    chrome.tabs
      .update(tab.id, { url })
      .catch((error) => finish({ error: error?.message || 'navigation_failed' }));
  });

  await chrome.tabs.remove(tab.id).catch(() => {});
  return { ...classifyNavigation(outcome), errorCode: outcome.error || null };
}

/**
 * Checks 3–6: install, read back, actually block, then restore the production
 * rule set. A submitted rule is never treated as a blocked navigation.
 */
async function runBlockingTest() {
  if (activeTestRun) {
    return { ok: false, error: 'test_running', message: 'A Security Test Lab run is already in progress.' };
  }
  const mode = await getTestMode();
  if (!mode.enabled) {
    return { ok: false, error: 'test_mode_disabled', message: 'Enable Test Mode before running a blocking test.' };
  }

  activeTestRun = { kind: 'blocking', startedAt: Date.now() };
  const sessionId = testRunId('session');
  let cleaned = false;
  try {
    const rule = buildTestRule();
    const before = await captureRuleIds();
    if (before === null) {
      const run = testRun('blocking', [
        testCheck('install', false, 'Chrome did not return its dynamic rule list.'),
        testCheck('readback', false, 'Not evaluated: the rule list was unavailable.'),
        testCheck('navigation', false, 'Not evaluated: no temporary rule was installed.'),
        testCheck('cleanup', false, 'Not evaluated: nothing could be cleaned up safely.'),
      ], { ruleId: rule.id });
      await addTestResult(run);
      return { ok: true, run, state: await finishedTestState() };
    }

    // Start from a known state: a leftover rule from an interrupted run is
    // removed before this run installs its own.
    await removeTestRules(chrome.declarativeNetRequest).catch(() => {});
    const productionBefore = await captureProductionRules();
    const productionIds = productionBefore || [];

    // Persisted so a restart can recognise and clean an interrupted session.
    await setTestMode({
      ...mode,
      enabled: true,
      host: TEST_HOST,
      status: 'running',
      ruleId: rule.id,
      sessionId,
      startedAt: new Date().toISOString(),
    });

    const install = await installTestRule(chrome.declarativeNetRequest, rule);
    const readBack = install.ok
      ? await readBackTestRule(chrome.declarativeNetRequest, rule)
      : { present: false, matches: false, rule: null, error: null };

    const navigation = install.ok && readBack.matches
      ? await attemptTestNavigation(rule)
      : {
          blocked: false,
          outcome: 'skipped',
          errorCode: null,
          detail: 'Not attempted: no verified rule was installed, so a block could not be attributed to it.',
        };

    const removed = await cleanupTemporaryRules();
    cleaned = true;
    const productionAfter = await captureProductionRules();
    // Compare rule content, not ids: syncBlockRules() renumbers production
    // rules when the merged lists change, and a test must not fail because a
    // concurrent update legitimately rebuilt the same protection.
    const missing = productionBefore === null || productionAfter === null
      ? null
      : productionBefore.filter((print) => !productionAfter.includes(print));
    const addedCount = productionBefore !== null && productionAfter !== null
      ? productionAfter.filter((print) => !productionBefore.includes(print)).length
      : 0;
    const restored = missing !== null && removed.remaining === 0 && missing.length === 0;

    const checks = [
      testCheck(
        'install',
        install.ok,
        install.ok
          ? `Chrome accepted temporary rule ${rule.id} (priority ${rule.priority}, main_frame only).`
          : `Chrome rejected the temporary rule: ${install.error}`,
      ),
      testCheck(
        'readback',
        readBack.matches === true,
        readBack.matches
          ? 'getDynamicRules() returned the rule with the expected id, block action and main-frame-only condition.'
          : install.ok
            ? readBack.present
              ? 'Chrome returned the rule with a different condition, so it is not the rule that was requested.'
              : 'Chrome did not return the temporary rule after accepting the update.'
            : 'Not evaluated: the rule was not installed.',
      ),
      testCheck('navigation', navigation.blocked === true, navigation.detail),
      testCheck(
        'cleanup',
        restored,
        restored
          ? `Removed temporary rule ${rule.id}; the ${productionIds.length} production rule(s) from before the test are intact${addedCount ? ` (${addedCount} added by a concurrent protection update)` : ''}.`
          : missing === null
            ? `Cleanup could not be confirmed${removed.error ? `: ${removed.error}` : ''}: Chrome did not return its rule list. Check Blocked Websites for the active rule set.`
            : `Cleanup could not be confirmed${removed.error ? `: ${removed.error}` : ''}: ${missing.length} production rule(s) are missing and ${removed.remaining} temporary rule(s) remain.`,
      ),
    ];

    const run = testRun('blocking', checks, {
      ruleId: rule.id,
      ruleRange: `${TEST_MODE.RULE_BASE}–${TEST_MODE.RULE_BASE + TEST_MODE.RULE_SPAN - 1}`,
      url: `${TEST_MODE.URL}blocking-test`,
      navigationOutcome: navigation.outcome,
      errorCode: navigation.errorCode || null,
      productionRulesBefore: productionBefore ? productionBefore.length : null,
      productionRulesAfter: productionAfter ? productionAfter.length : null,
    });
    await addTestResult(run);
    return { ok: true, run, state: await finishedTestState() };
  } finally {
    // Even an unexpected exception must not leave the reserved host blocked.
    if (!cleaned) {
      await cleanupTemporaryRules().catch(() => {});
    }
    activeTestRun = null;
    const current = await getTestMode();
    if (current.status === 'running') {
      await setTestMode({ ...current, status: 'idle', ruleId: null, sessionId: null });
    }
  }
}

/**
 * A browser restart (or a fresh install) starts with test mode off and no
 * temporary rules. Service-worker restarts only clear an unfinished session.
 */
async function startupTestReset() {
  if (activeTestRun) return;
  await clearLeftoverTestRules();
  await testModeDisable(true);
  await clearTestData();
  await clearCache();
}

function observeTestNavigation(details) {
  const pending = pendingTestNavigation;
  if (!pending) return;
  if (details.tabId !== pending.tabId) return;
  if (hostnameOf(details.url) !== pending.host) return;
  pending.finish({ error: details.error || null, completed: Boolean(details.completed) });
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
      const raw = response.payload;
      await putCacheSafely(url, raw);
      const result = applyBlockPolicy(raw, url);
      if (result.threat_intel?.matched && !result.threat_intel?.test_mode) {
        await ensureThreatRule(result.threat_intel.indicator || result.domain, {
          indicator: result.threat_intel.indicator,
          source: result.threat_intel.source,
          updated_at: result.threat_intel.updated_at,
        });
      }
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
      const analyzed = response.payload?.results || [];
      const results = analyzed.map((result, index) => {
        const slot = Number.isInteger(result?.request_index) ? result.request_index : index;
        const url = clean[slot] || clean[index];
        return url ? { ...applyBlockPolicy(result, url), request_url: url } : result;
      });
      for (const result of results) {
        if (result?.threat_intel?.matched && !result?.threat_intel?.test_mode) {
          await ensureThreatRule(result.threat_intel.indicator || result.domain, {
            indicator: result.threat_intel.indicator,
            source: result.threat_intel.source,
            updated_at: result.threat_intel.updated_at,
          });
        }
      }
      return { ok: true, results };
    }

    case 'sb:analyzeLink': {
      const url = message.url;
      if (!isHttpUrl(url)) return { ok: false, error: 'invalid_url' };
      const cached = await readCached(url);
      if (cached) return { ok: true, result: applyBlockPolicy(cached, url), cached: true };
      const response = await analyzeUrl(url);
      if (!response.ok) return { ok: false, error: response.error?.code || 'engine_unavailable' };
      const raw = response.payload;
      await putCacheSafely(url, raw);
      const result = applyBlockPolicy(raw, url);
      if (result.threat_intel?.matched && !result.threat_intel?.test_mode) {
        await ensureThreatRule(result.threat_intel.indicator || result.domain, {
          indicator: result.threat_intel.indicator,
          source: result.threat_intel.source,
          updated_at: result.threat_intel.updated_at,
        });
      }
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

      // Labels are an assessment, not a protection action: once protection is
      // off nothing is scanned and the page is told why.
      const settings = await getSettings();
      if (!settings.protectionEnabled) return { ok: true, paused: true, results: [] };

      const results = [];
      const missing = [];
      for (const url of filtered) {
        const cached = await readCached(url);
        if (cached) results.push({ ...applyBlockPolicy(cached, url), request_url: url });
        else missing.push(url);
      }

      if (missing.length) {
        const response = await analyzeBatch(missing);
        if (!response.ok) {
          return { ok: false, error: response.error?.code || 'engine_unavailable', results };
        }
        const analyzed = response.payload?.results || [];
        for (let index = 0; index < analyzed.length; index += 1) {
          const result = analyzed[index];
          // The host sorts batch results by risk, so every item carries the
          // input position that produced it. Matching on the URL itself would
          // fail because the engine deliberately strips query strings.
          const slot = Number.isInteger(result?.request_index) ? result.request_index : index;
          const url = missing[slot] || missing[index];
          if (!url) continue;
          await putCacheSafely(url, result);
          results.push({ ...applyBlockPolicy(result, url), request_url: url });
        }
      }

      for (const result of results) {
        if (result?.threat_intel?.matched && !result?.threat_intel?.test_mode) {
          await ensureThreatRule(result.threat_intel.indicator || result.domain, {
            indicator: result.threat_intel.indicator,
            source: result.threat_intel.source,
            updated_at: result.threat_intel.updated_at,
          });
        }
      }

      return { ok: true, results };
    }

    case 'sb:blockSite': {
      const rawUrl = typeof message.url === 'string' ? message.url : '';
      if (rawUrl && !isHttpUrl(rawUrl)) {
        return { ok: false, error: 'invalid_url', message: 'Only http and https addresses can be blocked.' };
      }
      let host = normalizeHost(message.host || '');
      if (!host && rawUrl) {
        try {
          host = new URL(rawUrl).hostname.toLowerCase();
        } catch {
          host = '';
        }
      }
      host = host.replace(/^www\./, '');
      if (!host || !host.includes('.') || host.length > 253 || !/^[a-z0-9.-]+$/.test(host)) {
        return { ok: false, error: 'invalid_host', message: 'That address cannot be added to the blocklist.' };
      }

      const currentSettings = await getSettings();
      if (!currentSettings.protectionEnabled) {
        return {
          ok: false,
          error: 'protection_paused',
          message: 'Protection is OFF, so Chrome is not enforcing blocking rules. Turn protection on first.',
        };
      }

      const threatRules = await getThreatRules();
      if (threatRules.some((entry) => host === entry.host || host.endsWith(`.${entry.host}`))) {
        return {
          ok: true,
          host,
          already: true,
          confirmed_threat: true,
          scope: 'domain',
          scope_note: `${host} and all of its subdomains`,
          message: `${host} is already blocked as a confirmed threat.`,
        };
      }

      const bundled = await loadLocalList('data/local_blocklist.json');
      const hasBundled = bundled.some((entry) => host === entry.host || host.endsWith(`.${entry.host}`));
      if (hasBundled) {
        return {
          ok: true,
          host,
          already: true,
          scope: 'domain',
          scope_note: `${host} and all of its subdomains`,
          message: `${host} is already blocked by the bundled list.`,
        };
      }

      const already = (await getUserBlocklist()).some((entry) => entry.host === host);
      if (!already) {
        await addUserBlock({
          host,
          reason: 'Blocked by you in SecureBrowse',
          added_at: new Date().toISOString(),
        });
      }

      const summary = await syncBlockRules();
      const rules = await chrome.declarativeNetRequest.getDynamicRules().catch(() => []);
      const installed = rules.some((rule) => (rule.condition?.requestDomains || []).includes(host));

      if (!installed) {
        // Never report success for a rule Chrome did not accept.
        if (!already) await removeUserBlock(host);
        await syncBlockRules();
        return {
          ok: false,
          error: 'rule_not_installed',
          message: 'Chrome did not install the blocking rule, so the blocklist was left unchanged.',
        };
      }

      if (!already) {
        await logSystemEvent({
          eventType: EVENT_TYPE.BLOCKLIST_ADD,
          action: 'Blocklist updated',
          note: `Added ${host} — the whole domain and its subdomains are blocked.`,
        });
        broadcast({ channel: 'sb:blocklist', host, blocked: true });
      }

      await clearCache();

      // Reload the requesting tab so the rule takes effect on this visit too.
      const requestedTab = Number(message.tabId);
      const tabId = sender?.tab?.id ?? (Number.isInteger(requestedTab) && requestedTab > 0 ? requestedTab : null);
      if (tabId != null) {
        const tab = await chrome.tabs.get(tabId).catch(() => null);
        let tabHost = '';
        try {
          tabHost = tab?.url ? new URL(tab.url).hostname.toLowerCase() : '';
        } catch {
          tabHost = '';
        }
        if (tabHost && (tabHost === host || tabHost.endsWith(`.${host}`))) {
          chrome.tabs.reload(tabId).catch(() => {});
        }
      }

      return {
        ok: true,
        host,
        already,
        scope: 'domain',
        scope_note: `${host} and all of its subdomains`,
        rules: summary.rules,
        message: `${host} added to the blocklist.`,
      };
    }

    case 'sb:unblockSite': {
      let host = normalizeHost(message.host || '');
      if (!host && message.url) {
        try {
          host = new URL(message.url).hostname.toLowerCase();
        } catch {
          host = '';
        }
      }
      host = host.replace(/^www\./, '');
      if (!host) return { ok: false, error: 'invalid_host', message: 'No domain was supplied.' };

      const threatRules = await getThreatRules();
      if (threatRules.some((entry) => host === entry.host || host.endsWith(`.${entry.host}`))) {
        return {
          ok: false,
          error: 'confirmed_threat',
          message: `${host} is blocked because the local threat dataset confirms it. A confirmed threat rule cannot be removed from the interface; an allowlist entry never overrides it either.`,
        };
      }

      const bundled = await loadLocalList('data/local_blocklist.json');
      if (bundled.some((entry) => host === entry.host || host.endsWith(`.${entry.host}`))) {
        return {
          ok: false,
          error: 'bundled_entry',
          message: `${host} comes from the bundled list. Edit extension/data/local_blocklist.json and reload the extension to remove it.`,
        };
      }

      await removeUserBlock(host);
      const summary = await syncBlockRules();
      const rules = await chrome.declarativeNetRequest.getDynamicRules().catch(() => []);
      if (rules.some((rule) => (rule.condition?.requestDomains || []).includes(host))) {
        return {
          ok: false,
          error: 'rule_still_active',
          message: 'Chrome still reports this rule as active. Reload the extension and try again.',
        };
      }

      await logSystemEvent({
        eventType: EVENT_TYPE.BLOCKLIST_REMOVE,
        action: 'Blocklist updated',
        note: `Removed the local block on ${host}.`,
      });
      broadcast({ channel: 'sb:blocklist', host, blocked: false });
      await clearCache();
      return { ok: true, host, rules: summary.rules, message: `${host} removed from the blocklist.` };
    }

    case 'sb:getBlocklist': {
      if (!cachedBlocklist.length) cachedBlocklist = await loadMergedBlocklist();
      const settings = await getSettings();
      const threatRules = await getThreatRules();
      const entries = [
        ...cachedBlocklist.map((entry) => ({
          host: entry.host,
          reason: entry.reason || '',
          source: entry.origin === 'manual' ? 'manual' : 'bundled',
          added_at: entry.added_at || null,
          removable: entry.origin === 'manual',
        })),
        ...threatRules.map((entry) => ({
          host: entry.host,
          reason: 'Confirmed threat intelligence',
          source: 'threat',
          added_at: entry.added_at || null,
          removable: false,
        })),
      ];
      return {
        ok: true,
        entries,
        rules: settings.protectionEnabled ? entries.length : 0,
        threatRules: threatRules.length,
        protectionEnabled: settings.protectionEnabled,
      };
    }

    case 'sb:isBlocked': {
      let host = normalizeHost(message.host || '');
      if (!host && message.url) {
        try {
          host = new URL(message.url).hostname.toLowerCase();
        } catch {
          host = '';
        }
      }
      if (!cachedBlocklist.length) cachedBlocklist = await loadMergedBlocklist();

      const threatRules = await getThreatRules();
      const threat = threatRules.find(
        (item) => host === item.host || host.endsWith(`.${item.host}`),
      );
      if (threat) {
        return {
          ok: true,
          blocked: true,
          kind: 'threat',
          removable: false,
          entry: {
            host: threat.host,
            reason: 'Confirmed threat intelligence',
            source: 'threat',
          },
        };
      }

      const entry = blockEntryFor(host);
      return {
        ok: true,
        blocked: Boolean(entry),
        kind: entry ? 'block' : 'none',
        removable: Boolean(entry && entry.origin === 'manual'),
        entry: entry
          ? {
              host: entry.host,
              reason: entry.reason || '',
              source: entry.origin === 'manual' ? 'manual' : 'bundled',
            }
          : null,
      };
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
      await notifyContentScripts(next);
      return { ok: true, settings: next, previously: settings.protectionEnabled };
    }

    case 'sb:setSettings': {
      const next = await updateSettings(message.patch || {});
      if (next.protectionEnabled === false) await clearBlockRules();
      else await syncBlockRules();
      if (message.patch && 'threatFeedEnabled' in message.patch) {
        broadcast({ channel: 'sb:threat', state: { ok: true, status: null } });
        if (next.threatFeedEnabled) maybeUpdateThreats().catch(() => {});
      }
      broadcast({ channel: 'sb:settings', settings: next });
      await notifyContentScripts(next);
      return { ok: true, settings: next };
    }

    case 'sb:health': {
      const state = await refreshRealtimeState();
      const info = state.online ? await engineInfo() : null;
      const health = await safeHealth();
      return {
        ok: true,
        ...state,
        reason: state.reason || null,
        info: info?.ok ? info.payload : null,
        threat: info?.ok ? info.payload?.threat_intel || null : null,
        blocklistSize: cachedBlocklist.length,
        // Counted from the rule set Chrome actually accepted, not from the
        // size of the lists the extension would like to install.
        rules: Number(health?.rules) || 0,
        blockRules: Number(health?.blockRules) || 0,
        threatRules: Number(health?.threatRules) || 0,
        rulesReady: Boolean(rulesReady),
        ruleError: health?.ruleError || null,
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
      if (payload.result?.threat_intel?.matched) {
        return {
          ok: false,
          error: 'confirmed_threat',
          message: 'Confirmed threat-intelligence matches cannot be overridden.',
        };
      }
      if (payload.result?.blocklist?.matched && payload.result?.blocklist?.kind === 'block') {
        return { ok: false, error: 'blocklisted', message: 'Confirmed blocklist threats cannot be overridden.' };
      }
      await grantOverride({
        key: cacheKeyFor(payload.url),
        url: payload.url,
        tabId: payload.tabId,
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
        await putCacheSafely(url, result);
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

    case 'sb:threatStatus': {
      const first = await readThreatStatus();
      if (first.ok) return first;
      // The dashboard would otherwise show "unknown" for the whole first open
      // after a browser restart, because the packaged host is still starting.
      await ping(LIMITS.threatDashboardTimeoutMs);
      return readThreatStatus();
    }

    case 'sb:threatUpdate': {
      const result = await updateThreats({ manual: true });
      const refreshed = await readThreatStatus();
      return {
        ...result,
        status: refreshed.status || result.status || null,
        sources: result.sources || refreshed.status?.sources || null,
      };
    }

    case 'sb:threatRules': {
      const rules = await getThreatRules();
      const installed = await chrome.declarativeNetRequest.getDynamicRules().catch(() => []);
      const active = rules.filter((entry) =>
        installed.some((rule) => (rule.condition?.requestDomains || []).includes(entry.host)),
      );
      return { ok: true, rules, installed: active.length, total: rules.length };
    }

    case 'sb:testStatus': {
      return collectTestLabState();
    }

    case 'sb:testEnable': {
      if (activeTestRun) {
        return { ok: false, error: 'test_running', message: 'A Security Test Lab run is in progress.' };
      }
      const response = await testModeEnable(TEST_HOST);
      if (!response.ok || !response.payload?.ok) {
        return {
          ok: false,
          error: response.error?.code || response.payload?.error || 'test_mode_failed',
          message: nativeFailureMessage(response, 'The local engine did not enable test mode.'),
        };
      }
      await setTestMode({
        enabled: true,
        host: TEST_HOST,
        status: 'idle',
        enabledAt: new Date().toISOString(),
      });
      await clearCache();
      return collectTestLabState();
    }

    case 'sb:testDisable': {
      if (activeTestRun) {
        return { ok: false, error: 'test_running', message: 'A Security Test Lab run is in progress.' };
      }
      const response = await testModeDisable(false);
      // Removing the temporary rules happens locally even when the host is
      // unreachable: the browser must never be left blocking the test host.
      await cleanupTemporaryRules();
      await setTestMode({
        enabled: false,
        host: TEST_HOST,
        status: 'idle',
        disabledAt: new Date().toISOString(),
      });
      await clearCache();
      const state = await collectTestLabState();
      const storeOk = Boolean(response.ok && response.payload?.ok);
      return {
        ...state,
        storeOk,
        storeError: storeOk
          ? null
          : nativeFailureMessage(response, 'The temporary test store could not be cleared.'),
      };
    }

    case 'sb:testRemoveData': {
      if (activeTestRun) {
        return { ok: false, error: 'test_running', message: 'A Security Test Lab run is in progress.' };
      }
      // Order matters: stop matching, remove every temporary rule, then delete
      // the test keys. No production store is referenced anywhere in here.
      const response = await testModeDisable(true);
      const cleanup = await cleanupTemporaryRules();
      const cleared = await clearTestData();
      await clearCache();
      const state = await collectTestLabState();
      const storeOk = Boolean(response.ok && response.payload?.ok && cleared.ok);
      return {
        ...state,
        removed: true,
        rulesRemoved: cleanup.removed,
        storeOk,
        storeError: storeOk
          ? null
          : nativeFailureMessage(response, 'The temporary test store could not be fully deleted.'),
      };
    }

    case 'sb:testClearResults': {
      const cleared = await clearTestResults();
      const state = await collectTestLabState();
      return {
        ...state,
        ok: cleared.ok,
        message: cleared.ok ? null : 'The stored test results could not be cleared.',
      };
    }

    case 'sb:testRunDetection': {
      return runDetectionTest();
    }

    case 'sb:testRunBlocking': {
      return runBlockingTest();
    }

    case 'sb:resetEvents': {
      const before = (await getEvents()).length;
      const cleared = await clearEvents();
      if (!cleared.ok) {
        return {
          ok: false,
          error: cleared.error || 'storage_failed',
          message: 'The security log could not be cleared. Nothing was deleted.',
        };
      }
      broadcast({ channel: 'sb:events', reset: true, remaining: cleared.count });
      return { ok: true, cleared: before, remaining: cleared.count };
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
    .catch((error) => {
      // A dashboard control must never fail silently: log the real error and
      // answer with it so the page can display the reason.
      console.error('[SecureBrowse] message failed', message?.type, error);
      sendResponse({
        ok: false,
        error: 'internal_error',
        message: `The background task failed: ${error?.message || 'unknown error'}`,
      });
    });
  return true; // async response
});

/* --------------------------------------------------------------- lifecycle */

async function bootstrap() {
  // An interrupted Security Test Lab run must not survive a worker restart.
  await clearLeftoverTestRules();
  // Always load the merged list so the dashboard can show the rules even when
  // protection is paused; syncBlockRules removes the DNR rules in that case.
  await syncBlockRules();
  await pruneEvents();
  await setHealth({ ...(await safeHealth()), online: false, engineVersion: ENGINE_VERSION });
  await refreshRealtimeState();
  // Threat intelligence refreshes on its own schedule; the first check runs a
  // minute after startup so a cold native host never delays a page analysis.
  // An existing alarm is left alone, otherwise every service-worker restart
  // would postpone the first refresh forever.
  let threatAlarm = null;
  try {
    threatAlarm = await chrome.alarms.get('sb:threat');
  } catch {
    threatAlarm = null;
  }
  if (!threatAlarm) {
    chrome.alarms?.create?.('sb:threat', { delayInMinutes: 1, periodInMinutes: 30 });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  // A fresh install or reload starts with test mode off and no test rules.
  startupTestReset().finally(() => {
    bootstrap().then(() => {
      // Score any tab that is already open so the badge is never stale after install.
      chrome.tabs.query({}).then((tabs) => {
        for (const tab of tabs) {
          if (tab.id != null && isHttpUrl(tab.url)) schedule(tab.id, tab.url);
        }
      });
    });
  });
});

chrome.runtime.onStartup.addListener(() => {
  // Test mode is temporary and disabled by default: a browser restart clears it.
  startupTestReset().finally(() => bootstrap());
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
  // The Security Test Lab observes its own navigation before normal logging, so
  // a temporary rule can never be recorded as a real block.
  observeTestNavigation(details);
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
  const threatHost = cachedThreatHosts.find(
    (item) => host === item.host || host.endsWith(`.${item.host}`),
  );
  if (!entry && !threatHost) return;
  tabStates.set(details.tabId, { url: details.url, status: 'blocked', result: null });
  await logEvent({
    result: {
      url: details.url,
      domain: host,
      display_host: host,
      redacted_url: redactForStorage(details.url),
      level: LEVEL.BLOCKED,
      label: 'Blocked',
      score: 0,
      blocklist: entry
        ? { matched: true, kind: 'block', entry: entry.host }
        : { matched: false, kind: 'none' },
      threat_intel: threatHost
        ? {
            matched: true,
            indicator: threatHost,
            source: 'threat_intel',
            source_name: 'the local threat-intelligence dataset',
            updated_at: null,
            stale: null,
          }
        : { matched: false },
      ml: { available: false, label: 'unavailable' },
      engine: { version: ENGINE_VERSION, model_version: null, timing_ms: null },
      explanation: {
        summary: threatHost
          ? `Blocked before loading: “${threatHost}” is a confirmed threat indicator in the local dataset.`
          : `Blocked before loading by the local blocklist entry “${entry.host}”.`,
        reasons: [
          threatHost
            ? {
                label: 'Confirmed threat intelligence',
                detail: `${threatHost} — local threat dataset`,
                tone: 'destructive',
              }
            : { label: 'Local blocklist', detail: entry.reason || entry.host, tone: 'destructive' },
        ],
        signals: [],
      },
    },
    eventType: EVENT_TYPE.BLOCKED,
    action: 'Blocked',
    note: threatHost
      ? `Confirmed threat intelligence: ${threatHost}`
      : `Local blocklist: ${entry.host}`,
  });
});

// A completed navigation is the negative evidence for the blocking test: on a
// reserved host it means the temporary rule did not apply.
chrome.webNavigation.onCompleted.addListener((details) => {
  if (details.frameId !== 0) return;
  observeTestNavigation({ ...details, completed: true, error: null });
});

// A one-time override grant is consumed as soon as the user actually lands on
// the page, so it can never be reused for a later visit.
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!isHttpUrl(details.url)) return;
  const consumed = await consumeOverride(cacheKeyFor(details.url), details.tabId);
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
  if (alarm.name === 'sb:threat') maybeUpdateThreats().catch(() => {});
});

bootstrap();
