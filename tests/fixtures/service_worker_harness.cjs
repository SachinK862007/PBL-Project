/**
 * Drives the real extension/background/service_worker.js with fake Chrome APIs.
 *
 * This exists because the Security Test Lab previously shipped with handlers
 * that were only checked as source text. Here the actual module is imported and
 * the actual onMessage handler is called with the same message names the
 * dashboard sends, so a dead button, a wrong payload shape or a wrong check
 * cannot pass unnoticed.
 *
 * What is real: the service worker, lib/storage.js, lib/test_mode.js, the DNR
 * rule shapes, the navigation-outcome handling.
 * What is faked: Chrome itself. `tabs.update` reports
 * `net::ERR_BLOCKED_BY_CLIENT` only when a rule in the test id range is present
 * (so the harness cannot "pass" without an installed rule), and a `.invalid`
 * host without the rule reports ERR_NAME_NOT_RESOLVED.
 *
 * Usage: node service_worker_harness.cjs <background/service_worker.js>
 */

const path = require('node:path');
const { pathToFileURL } = require('node:url');

const workerPath = path.resolve(process.argv[2]);
const TEST_HOST = 'securebrowse-test.invalid';
const PRODUCTION_HOST = 'bundled.example';

const store = new Map();
const listeners = { message: null, error: null, completed: null };

let hostEnabled = false;
let rules = [];
let rejectNextTestRule = false;
let productionCount = 144962;

globalThis.fetch = async () => ({
  ok: true,
  json: async () => ({ blocklist: [{ host: PRODUCTION_HOST }] }),
});

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function productionRule(id, host) {
  return {
    id,
    priority: id >= 20000 ? 2 : 1,
    action: { type: 'block' },
    condition: { requestDomains: [host], resourceTypes: ['main_frame', 'sub_frame'] },
  };
}

const dnr = {
  async getDynamicRules() {
    return rules.map(clone);
  },
  async updateDynamicRules({ addRules = [], removeRuleIds = [] } = {}) {
    if (rejectNextTestRule && addRules.some((rule) => Number(rule.id) >= 900000)) {
      rejectNextTestRule = false;
      throw new Error('Chrome rejected the temporary test rule');
    }
    const drop = new Set(removeRuleIds.map(Number));
    rules = rules.filter((rule) => !drop.has(Number(rule.id)));
    for (const rule of addRules) {
      rules = rules.filter((item) => Number(item.id) !== Number(rule.id));
      rules.push(clone(rule));
    }
  },
};

function blockedPayload(url) {
  return {
    url,
    redacted_url: url,
    domain: TEST_HOST,
    display_host: TEST_HOST,
    scheme: 'https',
    analysis_complete: true,
    level: 'blocked',
    label: 'Blocked',
    score: 0,
    blocked: true,
    risk: { score: 0, level: 'blocked', confirmed_threat: true, blocked: true },
    threat_intel: {
      matched: true,
      indicator: TEST_HOST,
      source: 'test_mode',
      source_name: 'SecureBrowse Test Mode (reserved test indicator)',
      test_mode: true,
      stale: false,
    },
    ml: { available: true, label: 'benign', probability_phishing: 0.01 },
    engine: { version: '1.0.0', timing_ms: 12 },
    explanation: {
      summary: `Blocked: “${TEST_HOST}” is a reserved test indicator in the temporary test store.`,
      reasons: [{ label: 'Temporary test indicator', detail: TEST_HOST, tone: 'destructive' }],
      signals: [],
    },
  };
}

function lowPayload(url) {
  return {
    url,
    redacted_url: url,
    domain: TEST_HOST,
    display_host: TEST_HOST,
    scheme: 'https',
    analysis_complete: true,
    level: 'low',
    label: 'Low Risk',
    score: 92,
    blocked: false,
    risk: { score: 92, level: 'low', confirmed_threat: false, blocked: false },
    threat_intel: { matched: false },
    ml: { available: true, label: 'benign', probability_phishing: 0.02 },
    engine: { version: '1.0.0', timing_ms: 9 },
    explanation: { summary: 'No blocking indicator matched.', reasons: [], signals: [] },
  };
}

function hostReply(message) {
  const base = { id: message.id };
  const type = message.type;
  if (type === 'ping') {
    return { ...base, ok: true, type: 'pong', payload: { host_version: '1.0.0', model_available: true } };
  }
  if (type === 'test_mode_status') {
    return {
      ...base,
      ok: true,
      type: 'test_mode_status',
      payload: {
        enabled: hostEnabled,
        host: TEST_HOST,
        indicators: hostEnabled ? [TEST_HOST] : [],
        count: hostEnabled ? 1 : 0,
      },
    };
  }
  if (type === 'test_mode_enable') {
    hostEnabled = true;
    return {
      ...base,
      ok: true,
      type: 'test_mode_enabled',
      payload: { ok: true, enabled: true, host: TEST_HOST, indicators: [TEST_HOST], count: 1 },
    };
  }
  if (type === 'test_mode_disable') {
    hostEnabled = false;
    return {
      ...base,
      ok: true,
      type: 'test_mode_disabled',
      payload: { ok: true, enabled: false, host: TEST_HOST, indicators: [], count: 0, removed: message.remove === true },
    };
  }
  if (type === 'threat_status') {
    return {
      ...base,
      ok: true,
      type: 'threat_status',
      payload: { status: 'active', display_status: 'active', indicators: productionCount, sources: [] },
    };
  }
  if (type === 'analyze_url') {
    const isTestUrl = String(message.url || '').includes(TEST_HOST);
    const payload = isTestUrl && hostEnabled ? blockedPayload(message.url) : lowPayload(message.url);
    return { ...base, ok: true, type: 'result', payload };
  }
  return { ...base, ok: false, error: { code: 'unsupported_message_type', message: `Unsupported ${type}` } };
}

function connectNative(name) {
  const messageListeners = [];
  return {
    name,
    onMessage: { addListener(fn) { messageListeners.push(fn); } },
    onDisconnect: { addListener() {} },
    disconnect() {},
    postMessage(message) {
      setTimeout(() => {
        const reply = hostReply(message);
        for (const fn of messageListeners) fn(reply);
      }, 0);
    },
  };
}

globalThis.chrome = {
  runtime: {
    id: 'cioanpehekgmicbdgcccbjhoglahbkah',
    lastError: null,
    onMessage: { addListener(fn) { listeners.message = fn; } },
    onInstalled: { addListener() {} },
    onStartup: { addListener() {} },
    getURL: (relative) => `chrome-extension://test/${relative}`,
    connectNative,
  },
  storage: {
    local: {
      get(key, cb) {
        const snapshot = store.get(key);
        setTimeout(() => cb({ [key]: snapshot }), 0);
      },
      set(items, cb) {
        setTimeout(() => {
          for (const [key, value] of Object.entries(items)) store.set(key, value);
          cb();
        }, 0);
      },
      remove(keys, cb) {
        setTimeout(() => {
          for (const key of [].concat(keys)) store.delete(key);
          cb();
        }, 0);
      },
    },
  },
  declarativeNetRequest: dnr,
  tabs: {
    async query() { return []; },
    async create() { return { id: 77 }; },
    async get(tabId) { return { id: tabId }; },
    async remove() {},
    async sendMessage() { throw new Error('no content script'); },
    async update(tabId, { url }) {
      // A browser-level observation, driven by the rules Chrome actually holds:
      // with a rule in the test range Chrome blocks before DNS; without it the
      // reserved host fails to resolve. This is exactly what the worker must
      // distinguish, and it cannot report a block when no rule is installed.
      setTimeout(() => {
        const testRule = rules.find((rule) => Number(rule.id) >= 900000);
        if (testRule) {
          listeners.error?.({ tabId, frameId: 0, url, error: 'net::ERR_BLOCKED_BY_CLIENT' });
        } else {
          listeners.error?.({ tabId, frameId: 0, url, error: 'net::ERR_NAME_NOT_RESOLVED' });
        }
      }, 0);
      return { id: tabId, url };
    },
    onUpdated: { addListener() {} },
    onRemoved: { addListener() {} },
    onActivated: { addListener() {} },
  },
  webNavigation: {
    onErrorOccurred: { addListener(fn) { listeners.error = fn; } },
    onCompleted: { addListener(fn) { listeners.completed = fn; } },
    onBeforeNavigate: { addListener() {} },
  },
  action: {
    async setBadgeText() {},
    async setBadgeBackgroundColor() {},
    async setTitle() {},
  },
  alarms: {
    async get(name) { return { name }; },
    create() {},
    onAlarm: { addListener() {} },
  },
  permissions: {
    async contains() { return true; },
  },
};

function waitFor(predicate, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const tick = () => {
      if (predicate()) return resolve();
      if (Date.now() - started > timeoutMs) return reject(new Error('timed out waiting for the worker'));
      setTimeout(tick, 10);
    };
    tick();
  });
}

function call(message, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    if (!listeners.message) {
      reject(new Error('the worker never registered onMessage'));
      return;
    }
    const timer = setTimeout(() => reject(new Error(`no response for ${message.type}`)), timeoutMs);
    const kept = listeners.message(message, {}, (response) => {
      clearTimeout(timer);
      resolve(response);
    });
    if (kept !== true) {
      clearTimeout(timer);
      reject(new Error(`${message.type} did not keep the message channel open`));
    }
  });
}

async function main() {
  // Seed the profile before the worker starts, the way a real browser has its
  // stores in place: bootstrap() then builds the production rule set from them.
  store.set('sb.settings', { protectionEnabled: true, storeHistory: true, theme: 'dark' });
  store.set('sb.events', [{
    id: 'evt-1',
    timestamp: new Date().toISOString(),
    eventType: 'MANUALLY_SCANNED',
    level: 'low',
    domain: 'keep.example',
  }]);
  store.set('sb.userBlocklist', [{ host: 'keep.example' }]);
  store.set('sb.threatRules', [{ host: 'threat.example' }]);

  await import(pathToFileURL(workerPath).href);
  await waitFor(() => Boolean(listeners.message));
  // Let bootstrap() finish syncing rules and warming the native port.
  await new Promise((resolve) => setTimeout(resolve, 120));

  const results = {};
  const checkIds = (run) => (run?.checks || []).map((check) => check.id);
  const allPassed = (run) => (run?.checks || []).every((check) => check.passed === true);

  results.initial = await call({ type: 'sb:testStatus' });

  results.enable = await call({ type: 'sb:testEnable' });
  results.statusAfterEnable = await call({ type: 'sb:testStatus' });
  results.rulesAfterEnable = rules.map((rule) => rule.id).sort((a, b) => a - b);

  results.detection = await call({ type: 'sb:testRunDetection' }, 10000);
  results.detectionPassed = results.detection.run?.passed === true;
  results.detectionChecks = checkIds(results.detection.run);
  results.detectionAllPassed = allPassed(results.detection.run);
  results.detectionClassification = results.detection.run?.classification || null;
  results.detectionSource = results.detection.run?.source || null;
  results.detectionProductionUnchanged = results.detection.run?.productionUnchanged;

  results.blocking = await call({ type: 'sb:testRunBlocking' }, 20000);
  results.blockingPassed = results.blocking.run?.passed === true;
  results.blockingChecks = checkIds(results.blocking.run);
  results.blockingAllPassed = allPassed(results.blocking.run);
  results.blockingDetails = (results.blocking.run?.checks || []).map((check) => ({
    id: check.id,
    passed: check.passed,
    detail: check.detail,
  }));
  results.errorCode = results.blocking.run?.errorCode || null;
  results.rulesAfterBlocking = rules.map((rule) => rule.id).sort((a, b) => a - b);
  results.testRulesAfterBlocking = results.blocking.state?.testRules ?? null;

  // Failure path: Chrome refuses the temporary rule. The run must fail, must not
  // navigate, and must still leave no test rule behind.
  rejectNextTestRule = true;
  results.rejected = await call({ type: 'sb:testRunBlocking' }, 20000);
  results.rejectedPassed = results.rejected.run?.passed === true;
  results.rejectedChecks = (results.rejected.run?.checks || []).map((check) => ({
    id: check.id,
    passed: check.passed,
    detail: check.detail,
  }));
  results.rulesAfterRejected = rules.map((rule) => rule.id).sort((a, b) => a - b);

  results.remove = await call({ type: 'sb:testRemoveData' });
  results.rulesAfterRemove = rules.map((rule) => rule.id).sort((a, b) => a - b);
  results.keysAfterRemove = [...store.keys()].sort();
  results.productionStores = {
    settings: store.get('sb.settings') || null,
    events: (store.get('sb.events') || []).length,
    blocklist: (store.get('sb.userBlocklist') || []).length,
    threatRules: (store.get('sb.threatRules') || []).length,
  };
  results.removedResults = results.remove.results?.length ?? null;

  process.stdout.write(JSON.stringify(results));
}

main().catch((error) => {
  process.stderr.write(String(error && error.stack ? error.stack : error));
  process.exit(1);
});
