/**
 * Exercises the Security Test Lab primitives against a fake Chrome.
 *
 * The real `extension/lib/test_mode.js` and `extension/lib/storage.js` are
 * imported as ESM, so rule construction, read-back, cleanup, restart recovery,
 * navigation classification and key isolation are executed rather than inferred
 * from source text. No browser is required and no network is used.
 *
 * Usage: node test_mode_harness.cjs <lib/test_mode.js> <lib/storage.js>
 */

const path = require('node:path');
const { pathToFileURL } = require('node:url');

const testModePath = process.argv[2];
const storagePath = process.argv[3];

const store = new Map();

globalThis.chrome = {
  runtime: {},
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
};

function productionRule(id, host) {
  return {
    id,
    priority: id >= 20000 ? 2 : 1,
    action: { type: 'block' },
    condition: { requestDomains: [host], resourceTypes: ['main_frame', 'sub_frame'] },
  };
}

function fakeDnr(seed = []) {
  let rules = seed.map((rule) => JSON.parse(JSON.stringify(rule)));
  let failNextUpdate = false;

  return {
    failNextUpdate() {
      failNextUpdate = true;
    },
    corrupt(id, patch) {
      rules = rules.map((rule) => (rule.id === id ? { ...rule, ...patch } : rule));
    },
    async updateDynamicRules({ addRules = [], removeRuleIds = [] } = {}) {
      if (failNextUpdate) {
        failNextUpdate = false;
        throw new Error('Chrome rejected the rule update');
      }
      const drop = new Set(removeRuleIds.map(Number));
      rules = rules.filter((rule) => !drop.has(Number(rule.id)));
      for (const rule of addRules) {
        rules = rules.filter((item) => Number(item.id) !== Number(rule.id));
        rules.push(JSON.parse(JSON.stringify(rule)));
      }
    },
    async getDynamicRules() {
      return rules.map((rule) => JSON.parse(JSON.stringify(rule)));
    },
  };
}

const ids = async (dnr) => (await dnr.getDynamicRules()).map((rule) => rule.id).sort((a, b) => a - b);

(async () => {
  const tm = await import(pathToFileURL(path.resolve(testModePath)).href);
  const storage = await import(pathToFileURL(path.resolve(storagePath)).href);
  const results = {};

  // ---------------------------------------------------------------- rule shape
  const rule = tm.buildTestRule();
  results.rule = rule;
  results.ruleInTestRange = tm.isTestRuleId(rule.id) && rule.id >= 900000;
  results.mainFrameOnly = rule.condition.resourceTypes.length === 1
    && rule.condition.resourceTypes[0] === 'main_frame';
  results.blocksReservedHost = rule.action.type === 'block'
    && rule.condition.requestDomains.length === 1
    && rule.condition.requestDomains[0] === tm.TEST_HOST;

  results.rejectsProductionHost = (() => {
    try {
      tm.buildTestRule({ host: 'example.com' });
      return false;
    } catch {
      return true;
    }
  })();

  results.rejectsProductionId = (() => {
    try {
      tm.buildTestRule({ id: 1000 });
      return false;
    } catch {
      return true;
    }
  })();

  results.subdomainsAreTestHosts = tm.isTestHost(`login.${tm.TEST_HOST}`)
    && !tm.isTestHost('example.com')
    && !tm.isTestHost('securebrowse-test.invalid.evil.com');

  // ------------------------------------------------- install → read-back → gap
  const dnr = fakeDnr([productionRule(1000, 'user-blocked.example')]);
  results.install = await tm.installTestRule(dnr, rule);
  results.readBack = await tm.readBackTestRule(dnr, rule);
  results.idsAfterInstall = await ids(dnr);

  const failing = fakeDnr();
  failing.failNextUpdate();
  results.installFailure = await tm.installTestRule(failing, rule);
  results.readBackAfterFailure = await tm.readBackTestRule(failing, rule);

  const mutated = fakeDnr();
  await tm.installTestRule(mutated, rule);
  mutated.corrupt(rule.id, {
    condition: { requestDomains: [tm.TEST_HOST], resourceTypes: ['main_frame', 'sub_frame'] },
  });
  results.mismatchedReadBack = await tm.readBackTestRule(mutated, rule);

  // -------------------------------------------------------------- remove rule
  results.remove = await tm.removeTestRule(dnr, rule.id);
  results.idsAfterRemove = await ids(dnr);

  // --------------------------------------------------- restart recovery only
  const recovery = fakeDnr([
    productionRule(1000, 'user-blocked.example'),
    productionRule(20000, 'threat.example'),
    { ...rule, id: 900001 },
    { ...rule, id: 900002 },
  ]);
  results.recovery = await tm.removeTestRules(recovery);
  results.recoveryIds = await ids(recovery);

  const emptyRecovery = fakeDnr([productionRule(1000, 'keep.example')]);
  results.emptyRecovery = await tm.removeTestRules(emptyRecovery);
  results.emptyRecoveryIds = await ids(emptyRecovery);

  // ------------------------------------------------- navigation verification
  results.classify = {
    blocked: tm.classifyNavigation({ error: 'net::ERR_BLOCKED_BY_CLIENT' }),
    resolved: tm.classifyNavigation({ error: 'net::ERR_NAME_NOT_RESOLVED' }),
    completed: tm.classifyNavigation({ completed: true }),
    timeout: tm.classifyNavigation({ timedOut: true }),
  };

  // --------------------------------------------------- storage key isolation
  store.set('sb.settings', { protectionEnabled: true, storeHistory: true, theme: 'dark' });
  store.set('sb.events', [{ id: 'evt-1' }]);
  store.set('sb.userBlocklist', [{ host: 'keep.example' }]);
  store.set('sb.threatRules', [{ host: 'threat.example' }]);
  store.set('sb.lock', { username: 'sachin' });

  results.defaultMode = await storage.getTestMode();
  await storage.setTestMode({ enabled: true, host: tm.TEST_HOST, status: 'idle' });
  await storage.addTestResult({ id: 'run-1', kind: 'detection', passed: true, checks: [] });
  results.storedMode = await storage.getTestMode();
  results.resultsAfterAdd = (await storage.getTestResults()).runs.map((run) => run.id);
  results.keysWithTestData = [...store.keys()].sort();

  results.cleared = await storage.clearTestData();
  results.keysAfterClear = [...store.keys()].sort();
  results.modeAfterClear = await storage.getTestMode();
  results.resultsAfterClear = (await storage.getTestResults()).runs;
  results.otherData = {
    settings: store.get('sb.settings'),
    events: (store.get('sb.events') || []).length,
    blocklist: (store.get('sb.userBlocklist') || []).length,
    threatRules: (store.get('sb.threatRules') || []).length,
    lock: Boolean(store.get('sb.lock')),
  };

  await storage.addTestResult({ id: 'run-2', kind: 'blocking', passed: false, checks: [] });
  results.clearResults = await storage.clearTestResults();
  results.resultsAfterClearOnly = (await storage.getTestResults()).runs;

  process.stdout.write(JSON.stringify(results));
})().catch((error) => {
  process.stderr.write(String(error && error.stack ? error.stack : error));
  process.exit(1);
});
