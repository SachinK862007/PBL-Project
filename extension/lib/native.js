/**
 * SecureBrowse — Chrome Native Messaging transport.
 *
 * Talks to the local Python host over chrome.runtime.connectNative. The port is
 * kept open so the host process stays warm and per-scan latency stays in the
 * low milliseconds; it is re-opened automatically after a disconnect.
 *
 * Guarantees
 * ----------
 *  - every request is correlated by id and resolves exactly once
 *  - every request has a hard timeout, so the popup never hangs
 *  - a failed or timed-out analysis is reported as unavailable, never as safe
 *  - diagnostics from the host arrive on stderr and are not read here
 */

import { LIMITS, MESSAGE, NATIVE_HOST } from './constants.js';

let port = null;
let connectAttemptedAt = 0;
let seq = 0;
const pending = new Map();
const listeners = new Set();

function nextId() {
  seq += 1;
  return `req-${Date.now().toString(36)}-${seq}`;
}

function emit(state) {
  for (const listener of listeners) {
    try {
      listener(state);
    } catch {
      /* a broken listener must not break the transport */
    }
  }
}

export function onEngineState(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function rejectAll(reason) {
  for (const [id, entry] of pending) {
    clearTimeout(entry.timer);
    entry.resolve({ ok: false, error: { code: 'disconnected', message: reason }, id });
    pending.delete(id);
  }
}

function ensurePort() {
  if (port) return port;
  if (typeof chrome === 'undefined' || !chrome.runtime?.connectNative) return null;

  connectAttemptedAt = Date.now();
  try {
    port = chrome.runtime.connectNative(NATIVE_HOST);
  } catch (error) {
    port = null;
    emit({ online: false, reason: error?.message || 'connectNative failed' });
    return null;
  }

  port.onMessage.addListener((message) => {
    if (!message || typeof message !== 'object') return;
    const id = message.id;
    const entry = id ? pending.get(id) : null;
    if (!entry) return;
    clearTimeout(entry.timer);
    pending.delete(id);
    entry.resolve(message);
  });

  port.onDisconnect.addListener(() => {
    const reason = chrome.runtime?.lastError?.message || 'Native host disconnected';
    port = null;
    rejectAll(reason);
    emit({ online: false, reason });
  });

  emit({ online: true, connectedAt: Date.now() });
  return port;
}

/**
 * Send one request to the host. Always resolves — never throws — so callers can
 * treat a transport failure as a normal "analysis unavailable" outcome.
 */
export function request(type, payload = {}, timeoutMs = LIMITS.nativeTimeoutMs) {
  return new Promise((resolve) => {
    const id = nextId();
    const active = ensurePort();
    if (!active) {
      resolve({
        ok: false,
        id,
        error: { code: 'host_unavailable', message: 'The Python engine is not connected.' },
      });
      return;
    }

    const timer = setTimeout(() => {
      pending.delete(id);
      resolve({
        ok: false,
        id,
        error: { code: 'timeout', message: 'The Python engine did not respond in time.' },
      });
    }, timeoutMs);

    pending.set(id, { resolve, timer });

    try {
      active.postMessage({ type, id, ...payload });
    } catch (error) {
      clearTimeout(timer);
      pending.delete(id);
      port = null;
      resolve({
        ok: false,
        id,
        error: { code: 'post_failed', message: error?.message || 'Could not reach the Python engine.' },
      });
    }
  });
}

export function analyzeUrl(url, pageSignals, timeoutMs = LIMITS.scanTimeoutMs) {
  const payload = { url };
  if (pageSignals && typeof pageSignals === 'object') payload.page_signals = pageSignals;
  return request(MESSAGE.ANALYZE_URL, payload, timeoutMs);
}

/** Whether the native port is currently open (diagnostics, not a health claim). */
export function isConnected() {
  return port !== null;
}

export function analyzeBatch(urls) {
  return request(MESSAGE.ANALYZE_BATCH, { urls }, LIMITS.scanTimeoutMs);
}

export function ping(timeoutMs = 5000) {
  // The packaged one-file host can take ten seconds or more to answer its
  // first message on a cold profile, so callers that depend on it may pass a
  // cold-start budget instead of the warm-host default.
  return request(MESSAGE.PING, {}, timeoutMs);
}

export function engineStatus() {
  return request(MESSAGE.STATUS, {}, 1500);
}

export function engineInfo() {
  return request(MESSAGE.ENGINE_INFO, {}, 1500);
}

export function reloadEngine() {
  return request(MESSAGE.RELOAD, {}, 2000);
}

/** Current local threat dataset status — a local file read, no network. */
export function threatStatus(timeoutMs = LIMITS.threatStatusTimeoutMs) {
  return request(MESSAGE.THREAT_STATUS, {}, timeoutMs);
}

/**
 * Download and store the public threat feeds. The host owns the timeouts and
 * validation; this call is allowed to take noticeably longer than a scan.
 */
export function threatUpdate() {
  return request(MESSAGE.THREAT_UPDATE, {}, LIMITS.threatUpdateTimeoutMs);
}

/** Ask the host to refresh the feeds off the message thread. */
export function threatRefresh(timeoutMs = LIMITS.threatStatusTimeoutMs) {
  return request(MESSAGE.THREAT_REFRESH, {}, timeoutMs);
}

/** Confirm whether stored rule hosts are still listed in the local dataset. */
export function threatCheck(hosts) {
  return request(MESSAGE.THREAT_CHECK, { hosts: hosts.slice(0, LIMITS.threatCheckBatch) }, 4000);
}

/** Read the temporary Security Test Lab store — a local file read, no network. */
export function testModeStatus() {
  return request(MESSAGE.TEST_MODE_STATUS, {}, LIMITS.testModeTimeoutMs);
}

/**
 * Add the reserved test host to the temporary store. The host cannot be a real
 * domain: the Python side rejects anything outside the reserved namespace.
 */
export function testModeEnable(host) {
  return request(MESSAGE.TEST_MODE_ENABLE, host ? { host } : {}, LIMITS.testModeTimeoutMs);
}

/** Switch test mode off, optionally deleting the temporary store entirely. */
export function testModeDisable(remove = false) {
  return request(MESSAGE.TEST_MODE_DISABLE, { remove: Boolean(remove) }, LIMITS.testModeTimeoutMs);
}

export function closePort() {
  if (port) {
    try {
      port.disconnect();
    } catch {
      /* already gone */
    }
    port = null;
  }
  rejectAll('Transport closed');
}

export function lastConnectAttempt() {
  return connectAttemptedAt;
}
