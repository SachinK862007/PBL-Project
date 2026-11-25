/**
 * SecureBrowse — shared constants.
 *
 * Single source of truth for levels, thresholds, storage keys and message
 * names across the service worker, popup, warning page and details page.
 * Loaded as an ES module; nothing here touches the DOM or extension APIs.
 */

export const ENGINE_VERSION = '1.0.0';

export const LEVEL = Object.freeze({
  LOW: 'low',
  CAUTION: 'caution',
  HIGH: 'high',
  UNAVAILABLE: 'unavailable',
});

export const LEVEL_LABEL = Object.freeze({
  low: 'Low Risk',
  caution: 'Caution',
  high: 'High Risk',
  unavailable: 'Analysis Unavailable',
});

/** Badge text/colour per level. Grey is reserved for "no verdict". */
export const LEVEL_BADGE = Object.freeze({
  low: { text: 'OK', color: '#1f9d63' },
  caution: { text: '!', color: '#c98a12' },
  high: { text: '!!', color: '#c8382b' },
  unavailable: { text: '?', color: '#6b7280' },
});

export const THRESHOLDS = Object.freeze({ low: 70, caution: 40 });

/** Storage keys — all chrome.storage.local, never sync. */
export const KEYS = Object.freeze({
  SETTINGS: 'sb.settings',
  EVENTS: 'sb.events',
  LOCK: 'sb.lock',
  CACHE: 'sb.scanCache',
  STATS: 'sb.stats',
  OVERRIDE: 'sb.override',
  HEALTH: 'sb.engineHealth',
});

export const EVENT_TYPE = Object.freeze({
  BLOCKED: 'BLOCKED',
  WARNING: 'WARNING_DISPLAYED',
  SCANNED: 'MANUALLY_SCANNED',
  OVERRIDE: 'USER_OVERRIDE',
  OVERRIDE_DENIED: 'OVERRIDE_DENIED',
  PROTECTION_ON: 'PROTECTION_ENABLED',
  PROTECTION_OFF: 'PROTECTION_DISABLED',
  FAILED: 'ANALYSIS_FAILED',
});

export const DEFAULT_SETTINGS = Object.freeze({
  theme: 'light',
  protectionEnabled: true,
  blockHighRisk: true,
  warnCaution: true,
  storeHistory: true,
  retentionDays: 30,
  analyzeSearchResults: true,
  interceptLinks: true,
  realtimeBadge: true,
});

export const LIMITS = Object.freeze({
  maxEvents: 500,
  maxCacheEntries: 300,
  cacheTtlMs: 10 * 60 * 1000,
  scanTimeoutMs: 2500,
  nativeTimeoutMs: 1800,
  maxBatch: 25,
});

/** Native messaging host name — must match the installed manifest. */
export const NATIVE_HOST = 'com.securebrowse.host';

export const MESSAGE = Object.freeze({
  PING: 'ping',
  STATUS: 'status',
  ANALYZE_URL: 'analyze_url',
  ANALYZE_BATCH: 'analyze_batch',
  ENGINE_INFO: 'engine_info',
  RELOAD: 'reload',
});

/** Restricted schemes Chrome will not let an extension touch. */
export const RESTRICTED_SCHEME_RE =
  /^(chrome|chrome-extension|edge|about|devtools|view-source|chrome-untrusted|brave|file|data|blob):/i;

export const SEARCH_ENGINE_HOSTS = Object.freeze([
  'www.google.com', 'google.com', 'www.bing.com', 'bing.com',
  'duckduckgo.com', 'html.duckduckgo.com', 'search.brave.com',
  'www.startpage.com', 'www.ecosia.org',
]);
