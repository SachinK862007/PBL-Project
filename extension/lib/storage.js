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

/** ---- Security events --------------------------------------------------- */
export async function getEvents() {
  const raw = await getRaw(KEYS.EVENTS);
  return Array.isArray(raw) ? raw : [];
}

export async function addEvent(event) {
  const settings = await getSettings();
  if (!settings.storeHistory) return { stored: false, reason: 'history-disabled' };

  const events = await getEvents();
  const next = [event, ...events].slice(0, LIMITS.maxEvents);
  await setRaw(KEYS.EVENTS, next);
  return { stored: true, count: next.length };
}

export async function deleteEvent(id) {
  const events = await getEvents();
  const next = events.filter((event) => event.id !== id);
  await setRaw(KEYS.EVENTS, next);
  return next;
}

export async function clearEvents() {
  await setRaw(KEYS.EVENTS, []);
  return [];
}

/** Remove events older than the configured retention window. */
export async function pruneEvents() {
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
}

/** ---- Scan cache (per-tab, in-memory-ish, bounded and expiring) --------- */
export async function getCache() {
  const raw = await getRaw(KEYS.CACHE);
  return raw && typeof raw === 'object' ? raw : {};
}

export async function putCache(entryKey, result) {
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
  pruned[entryKey] = { at: now, result };
  await setRaw(KEYS.CACHE, pruned);
}

export async function clearCache() {
  await setRaw(KEYS.CACHE, {});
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

export async function consumeOverride(key) {
  const existing = (await getRaw(KEYS.OVERRIDE)) || {};
  const grant = existing[key];
  if (!grant || grant.expiresAt <= Date.now()) return false;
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
