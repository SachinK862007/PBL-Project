/**
 * SecureBrowse — local storage layer.
 *
 * Everything lives in chrome.storage.local. chrome.storage.sync is never used,
 * so nothing can be copied to a Google account by the browser.
 */

import { DEFAULT_SETTINGS, KEYS, LIMITS } from './constants.js';

const hasChrome = typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local;

function getRaw(key) {
  return new Promise((resolve) => {
    if (!hasChrome) {
      resolve(undefined);
      return;
    }
    chrome.storage.local.get(key, (result) => {
      if (chrome.runtime?.lastError) resolve(undefined);
      else resolve(result?.[key]);
    });
  });
}

function setRaw(key, value) {
  return new Promise((resolve) => {
    if (!hasChrome) {
      resolve(false);
      return;
    }
    chrome.storage.local.set({ [key]: value }, () => resolve(!chrome.runtime?.lastError));
  });
}

function removeRaw(keys) {
  return new Promise((resolve) => {
    if (!hasChrome || typeof chrome.storage.local.remove !== 'function') {
      resolve(false);
      return;
    }
    chrome.storage.local.remove(keys, () => resolve(!chrome.runtime?.lastError));
  });
}

export async function getSettings() {
  const stored = await getRaw(KEYS.SETTINGS);
  return { ...DEFAULT_SETTINGS, ...(stored && typeof stored === 'object' ? stored : {}) };
}

export async function updateSettings(patch) {
  const current = await getSettings();
  const next = { ...current, ...(patch || {}) };
  await setRaw(KEYS.SETTINGS, next);
  return next;
}

/** ---- Lock configuration ------------------------------------------------ */
export async function getLockRecord() {
  const record = await getRaw(KEYS.LOCK);
  return record && typeof record === 'object' ? record : null;
}

export async function saveLockRecord(record) {
  return setRaw(KEYS.LOCK, record);
}

export async function clearLockRecord() {
  return setRaw(KEYS.LOCK, null);
}

/** ---- Serialised writes ------------------------------------------------
 * chrome.storage.local has no compare-and-swap. Two overlapping
 * read-modify-write cycles (a scan finishing while the user resets the log)
 * would otherwise resurrect entries the user just deleted. Every mutation of
 * the event store therefore runs through one in-context queue.
 */
let writeChain = Promise.resolve();

function enqueue(task) {
  const run = writeChain.then(task, task);
  writeChain = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

/** ---- Security events --------------------------------------------------- */
export async function getEvents() {
  const raw = await getRaw(KEYS.EVENTS);
  return Array.isArray(raw) ? raw : [];
}

/**
 * Store one event. Events created before the last log reset are dropped, so a
 * scan that was already in flight cannot repopulate a cleared log.
 */
export async function addEvent(event) {
  return enqueue(async () => {
    const settings = await getSettings();
    if (!settings.storeHistory) return { stored: false, reason: 'history-disabled' };

    const resetAt = Number(await getRaw(KEYS.EVENTS_RESET_AT)) || 0;
    const createdAt = Number(event?.createdAt);
    if (resetAt && Number.isFinite(createdAt) && createdAt > 0 && createdAt < resetAt) {
      return { stored: false, reason: 'cleared-by-reset' };
    }

    const events = await getEvents();
    const next = [event, ...events].slice(0, LIMITS.maxEvents);
    const ok = await setRaw(KEYS.EVENTS, next);
    if (!ok) return { stored: false, reason: 'storage-error' };
    return { stored: true, count: next.length };
  });
}

export async function deleteEvent(id) {
  return enqueue(async () => {
    const events = await getEvents();
    const next = events.filter((event) => event.id !== id);
    await setRaw(KEYS.EVENTS, next);
    return next;
  });
}

/**
 * Delete the security log only. Account, settings, blocklists, allowlist and
 * the threat-intelligence dataset are separate keys and are untouched.
 * Returns the real outcome after reading the store back.
 */
export async function clearEvents() {
  return enqueue(async () => {
    const stamped = await setRaw(KEYS.EVENTS_RESET_AT, Date.now());
    if (!stamped) return { ok: false, error: 'storage-error', count: null };

    const written = await setRaw(KEYS.EVENTS, []);
    if (!written) return { ok: false, error: 'storage-error', count: null };

    const remaining = await getEvents();
    return {
      ok: remaining.length === 0,
      error: remaining.length ? 'not-cleared' : null,
      count: remaining.length,
    };
  });
}

/** Remove events older than the configured retention window. */
export async function pruneEvents() {
  return enqueue(async () => {
    const settings = await getSettings();
    const days = Number(settings.retentionDays) || 30;
    const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
    const events = await getEvents();
    const next = events.filter((event) => {
      const stamp = Date.parse(event?.timestamp);
      return Number.isFinite(stamp) && stamp >= cutoff;
    });
    if (next.length !== events.length) await setRaw(KEYS.EVENTS, next);
    return next;
  });
}

/** ---- User blocking decisions ------------------------------------------ */

/**
 * Domains the user chose to block. These entries are merged with the bundled
 * JSON list when the background builds its declarativeNetRequest rules, so a
 * block is one local decision stored in one place — not a second list.
 */
export async function getUserBlocklist() {
  const raw = await getRaw(KEYS.USER_BLOCKLIST);
  if (!Array.isArray(raw)) return [];
  return raw.filter((entry) => entry && typeof entry.host === 'string' && entry.host);
}

export async function addUserBlock(entry) {
  const host = String(entry?.host || '').trim().toLowerCase().replace(/\.$/, '');
  const list = await getUserBlocklist();
  if (!host) return list;
  const next = [
    {
      host,
      reason: String(entry?.reason || 'Blocked by you in SecureBrowse').slice(0, 200),
      source: 'manual',
      added_at: entry?.added_at || new Date().toISOString(),
    },
    ...list.filter((item) => item.host !== host),
  ].slice(0, LIMITS.maxBlockEntries);
  await setRaw(KEYS.USER_BLOCKLIST, next);
  return next;
}

export async function removeUserBlock(host) {
  const value = String(host || '').trim().toLowerCase();
  const list = await getUserBlocklist();
  const next = list.filter((item) => item.host !== value);
  await setRaw(KEYS.USER_BLOCKLIST, next);
  return next;
}

/** ---- Confirmed-threat blocking rules ---------------------------------- */

/**
 * Domains Chrome is currently blocking because the local threat dataset
 * confirmed them. Stored separately from the user blocklist: these are
 * protection decisions, not user preferences, and they cannot be unblocked
 * from the UI.
 */
export async function getThreatRules() {
  const raw = await getRaw(KEYS.THREAT_RULES);
  if (!Array.isArray(raw)) return [];
  return raw.filter((entry) => entry && typeof entry.host === 'string' && entry.host);
}

export async function addThreatRule(entry) {
  const host = String(entry?.host || '').trim().toLowerCase().replace(/\.$/, '');
  if (!host) return getThreatRules();
  const list = await getThreatRules();
  const next = [
    {
      host,
      indicator: String(entry?.indicator || host).slice(0, 253),
      source: String(entry?.source || 'threat_intel').slice(0, 60),
      feed_updated_at: entry?.feed_updated_at || null,
      added_at: entry?.added_at || new Date().toISOString(),
    },
    ...list.filter((item) => item.host !== host),
  ].slice(0, LIMITS.maxThreatRules);
  await setRaw(KEYS.THREAT_RULES, next);
  return next;
}

export async function removeThreatRule(host) {
  const value = String(host || '').trim().toLowerCase();
  const list = await getThreatRules();
  const next = list.filter((item) => item.host !== value);
  await setRaw(KEYS.THREAT_RULES, next);
  return next;
}

export async function clearThreatRules() {
  await setRaw(KEYS.THREAT_RULES, []);
  return [];
}

/** ---- Security Test Lab (separate keys, never merged with protection) ---
 * Test mode is off unless a record explicitly says otherwise, so a fresh
 * profile — or a cleared store — can never start with test indicators active.
 */
export async function getTestMode() {
  const raw = await getRaw(KEYS.TEST_MODE);
  if (!raw || typeof raw !== 'object' || raw.enabled !== true) {
    return { enabled: false, host: null, status: 'idle' };
  }
  return raw;
}

export async function setTestMode(record) {
  const ok = await setRaw(KEYS.TEST_MODE, record || { enabled: false });
  return { ok, record: record || { enabled: false } };
}

/**
 * Test runs live in their own bounded history. They are not security events,
 * so they never appear in the activity log or its counters.
 */
export async function getTestResults() {
  const raw = await getRaw(KEYS.TEST_RESULTS);
  const runs = raw && Array.isArray(raw.runs) ? raw.runs : [];
  return { runs: runs.filter((run) => run && typeof run === 'object'), updatedAt: raw?.updatedAt || null };
}

export async function addTestResult(run) {
  return enqueue(async () => {
    const current = await getTestResults();
    const next = [run, ...current.runs].slice(0, LIMITS.maxTestResults);
    const ok = await setRaw(KEYS.TEST_RESULTS, { runs: next, updatedAt: new Date().toISOString() });
    return { ok, runs: next };
  });
}

export async function clearTestResults() {
  return enqueue(async () => {
    const ok = await setRaw(KEYS.TEST_RESULTS, { runs: [], updatedAt: new Date().toISOString() });
    return { ok, runs: [] };
  });
}

/**
 * Remove every test key. Account, settings, events, blocklists, allowlist and
 * the threat-intelligence dataset are different keys and are never touched.
 */
export async function clearTestData() {
  return enqueue(async () => {
    // Remove the keys outright rather than writing null, so "removed" means the
    // store no longer holds a test record at all.
    const removed = await removeRaw([KEYS.TEST_MODE, KEYS.TEST_RESULTS]);
    const modeAfter = await getRaw(KEYS.TEST_MODE);
    const resultsAfter = await getRaw(KEYS.TEST_RESULTS);
    const ok = Boolean(removed && modeAfter == null && resultsAfter == null);
    return { ok, error: ok ? null : 'storage-error' };
  });
}

/** ---- Scan cache (per-tab, in-memory-ish, bounded and expiring) --------- */
export async function getCache() {
  const raw = await getRaw(KEYS.CACHE);
  return raw && typeof raw === 'object' ? raw : {};
}

export async function putCache(entryKey, result, meta = {}) {
  const cache = await getCache();
  const now = Date.now();
  const pruned = {};
  let count = 0;
  for (const [key, value] of Object.entries(cache)) {
    if (value && now - (value.at || 0) < LIMITS.cacheTtlMs && count < LIMITS.maxCacheEntries) {
      pruned[key] = value;
      count += 1;
    }
  }
  pruned[entryKey] = { at: now, result, ...(meta && typeof meta === 'object' ? meta : {}) };
  await setRaw(KEYS.CACHE, pruned);
}

export async function clearCache() {
  await setRaw(KEYS.CACHE, {});
}

/** ---- Threat dataset marker -------------------------------------------
 * Records which dataset the scan cache was last synchronised with, so a feed
 * update invalidates verdicts that were decided against an older dataset.
 */
export async function getThreatMarker() {
  const raw = await getRaw(KEYS.THREAT_MARKER);
  return raw && typeof raw === 'object' ? raw : null;
}

export async function setThreatMarker(patch) {
  const current = (await getThreatMarker()) || {};
  const next = { ...current, ...(patch && typeof patch === 'object' ? patch : {}) };
  await setRaw(KEYS.THREAT_MARKER, next);
  return next;
}

/** ---- Engine health ---------------------------------------------------- */
export async function setHealth(health) {
  return setRaw(KEYS.HEALTH, { ...health, checkedAt: Date.now() });
}

export async function getHealth() {
  return (await getRaw(KEYS.HEALTH)) || null;
}

/** ---- One-time override grants ----------------------------------------- */
export async function grantOverride(grant) {
  const existing = (await getRaw(KEYS.OVERRIDE)) || {};
  const now = Date.now();
  const pruned = {};
  for (const [key, value] of Object.entries(existing)) {
    if (value && value.expiresAt > now) pruned[key] = value;
  }
  pruned[grant.key] = grant;
  await setRaw(KEYS.OVERRIDE, pruned);
}

export async function consumeOverride(key, tabId) {
  const existing = (await getRaw(KEYS.OVERRIDE)) || {};
  const grant = existing[key];
  if (!grant) return false;
  if (grant.expiresAt <= Date.now()) {
    delete existing[key];
    await setRaw(KEYS.OVERRIDE, existing);
    return false;
  }
  // An override belongs to the tab that earned it and to that visit only.
  if (grant.tabId != null && tabId != null && grant.tabId !== tabId) return false;
  delete existing[key];
  // Single use: the grant is deleted the moment it is redeemed.
  await setRaw(KEYS.OVERRIDE, existing);
  return true;
}

export async function clearOverrides() {
  await setRaw(KEYS.OVERRIDE, {});
}

/** ---- Bulk data controls ---------------------------------------------- */
export async function wipeAllLocalData() {
  await new Promise((resolve) => {
    if (!hasChrome) {
      resolve();
      return;
    }
    chrome.storage.local.clear(() => resolve());
  });
}
