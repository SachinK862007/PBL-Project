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
  BLOCKED: 'blocked',
  UNAVAILABLE: 'unavailable',
});

export const LEVEL_LABEL = Object.freeze({
  low: 'Low Risk',
  caution: 'Medium Risk',
  high: 'High Risk',
  blocked: 'Blocked',
  unavailable: 'Analysis Unavailable',
});

/** Badge text/colour per level. Grey is reserved for "no verdict". */
export const LEVEL_BADGE = Object.freeze({
  low: { text: 'OK', color: '#1f9d63' },
  caution: { text: '!', color: '#c98a12' },
  high: { text: '!!', color: '#c8382b' },
  blocked: { text: '!!', color: '#b3261e' },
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
  USER_BLOCKLIST: 'sb.userBlocklist',
  THREAT_RULES: 'sb.threatRules',
  // Last dataset timestamp the scan cache was synchronised with, so a feed
  // update invalidates verdicts decided against the previous dataset.
  THREAT_MARKER: 'sb.threatMarker',
  EVENTS_RESET_AT: 'sb.eventsResetAt',
  // Security Test Lab: deliberately separate stores. Nothing here is merged
  // into the blocklist, the event log or the threat-intelligence dataset.
  TEST_MODE: 'sb.testMode',
  TEST_RESULTS: 'sb.testResults',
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
  BLOCKLIST_ADD: 'BLOCKLIST_ADDED',
  BLOCKLIST_REMOVE: 'BLOCKLIST_REMOVED',
  THREAT_UPDATE: 'THREAT_INTEL_UPDATED',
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
  threatFeedEnabled: true,
});

export const LIMITS = Object.freeze({
  maxEvents: 500,
  maxCacheEntries: 300,
  cacheTtlMs: 10 * 60 * 1000,
  scanTimeoutMs: 2500,
  nativeTimeoutMs: 1800,
  maxBatch: 25,
  maxBlockEntries: 500,
  maxThreatRules: 400,
  threatStatusTimeoutMs: 3000,
  // The packaged one-file host answers its very first message in ~10 s on this
  // machine (measured), so anything that must work on a cold service worker
  // gets a cold-start budget instead of the short warm-host timeout.
  threatWarmTimeoutMs: 40000,
  threatDashboardTimeoutMs: 20000,
  // A cold or unreachable host must not turn every alarm into a download.
  threatRefreshIntervalMs: 60 * 60 * 1000,
  threatUpdateTimeoutMs: 45000,
  threatCheckBatch: 200,
  maxTestResults: 20,
  testNavigationTimeoutMs: 15000,
  // The packaged one-file host can take ~30 s to answer its very first message
  // while it extracts and loads the model. The Security Test Lab must wait for
  // that instead of reporting a timeout on the first click.
  testModeTimeoutMs: 30000,
  testAnalysisTimeoutMs: 30000,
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
  THREAT_STATUS: 'threat_status',
  THREAT_UPDATE: 'threat_update',
  THREAT_REFRESH: 'threat_refresh',
  THREAT_CHECK: 'threat_check',
  TEST_MODE_STATUS: 'test_mode_status',
  TEST_MODE_ENABLE: 'test_mode_enable',
  TEST_MODE_DISABLE: 'test_mode_disable',
});

/**
 * Security Test Lab.
 *
 * ``securebrowse-test.invalid`` is reserved by RFC 2606 and cannot resolve, so
 * nothing real is ever contacted. Temporary DNR rules use an id range far above
 * every production range (user/bundled 1000+, confirmed threats 20000+), which
 * makes a collision with real protection rules impossible.
 */
export const TEST_MODE = Object.freeze({
  HOST: 'securebrowse-test.invalid',
  URL: 'https://securebrowse-test.invalid/',
  SOURCE: 'test_mode',
  RULE_ID: 900001,
  RULE_BASE: 900000,
  RULE_SPAN: 1000,
});

/** Restricted schemes Chrome will not let an extension touch. */
export const RESTRICTED_SCHEME_RE =
  /^(chrome|chrome-extension|edge|about|devtools|view-source|chrome-untrusted|brave|file|data|blob):/i;

export const SEARCH_ENGINE_HOSTS = Object.freeze([
  'www.google.com', 'google.com', 'www.bing.com', 'bing.com',
  'duckduckgo.com', 'html.duckduckgo.com', 'search.brave.com',
  'www.startpage.com', 'www.ecosia.org',
]);
