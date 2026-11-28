/**
 * Exercises extension/lib/storage.js against an in-memory chrome.storage.local.
 *
 * The module is imported as real ESM so the reset, queueing and failure paths
 * are tested as code rather than by reading the source. Prints one JSON object.
 *
 * Usage: node storage_events_harness.cjs <path to extension/lib/storage.js>
 */

const path = require('node:path');
const { pathToFileURL } = require('node:url');

const storagePath = process.argv[2];
const store = new Map();
let failNextSet = false;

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
          if (failNextSet) {
            failNextSet = false;
            chrome.runtime.lastError = { message: 'QUOTA_BYTES quota exceeded' };
            cb();
            chrome.runtime.lastError = null;
            return;
          }
          for (const [key, value] of Object.entries(items)) store.set(key, value);
          cb();
        }, 0);
      },
    },
  },
};

const KEYS = {
  SETTINGS: 'sb.settings',
  EVENTS: 'sb.events',
  LOCK: 'sb.lock',
  USER_BLOCKLIST: 'sb.userBlocklist',
  THREAT_RULES: 'sb.threatRules',
};

const event = (id, createdAt) => ({
  id,
  createdAt,
  timestamp: new Date(createdAt).toISOString(),
  domain: `${id}.example`,
});

(async () => {
  const storage = await import(pathToFileURL(path.resolve(storagePath)).href);

  // Unrelated local data that a log reset must never touch.
  store.set(KEYS.SETTINGS, { storeHistory: true, protectionEnabled: true, theme: 'dark' });
  store.set(KEYS.USER_BLOCKLIST, [{ host: 'keep-me.example', reason: 'user block' }]);
  store.set(KEYS.THREAT_RULES, [{ host: 'threat.example', source: 'threat_intel' }]);
  store.set(KEYS.LOCK, { username: 'sachin', verifier: 'stored' });

  const results = {};

  for (const id of ['e1', 'e2', 'e3']) {
    await storage.addEvent(event(id, Date.now() - 5000));
  }
  results.populated = (await storage.getEvents()).length;

  // 1. Reset with logs present.
  results.cleared = await storage.clearEvents();
  results.afterClear = (await storage.getEvents()).length;
  results.otherData = {
    blocklist: (store.get(KEYS.USER_BLOCKLIST) || []).length,
    threatRules: (store.get(KEYS.THREAT_RULES) || []).length,
    lock: Boolean(store.get(KEYS.LOCK)),
    settings: store.get(KEYS.SETTINGS),
  };

  // 2. Reset with no logs present.
  results.emptyReset = await storage.clearEvents();
  results.afterEmptyReset = (await storage.getEvents()).length;

  // 3. An event created before the reset must never reappear, even if it is
  //    written after the reset completed.
  results.staleWrite = await storage.addEvent(event('stale', Date.now() - 60_000));
  results.afterStale = (await storage.getEvents()).map((item) => item.id);

  // 4. A failure in the middle of a reset leaves the existing log intact.
  await storage.addEvent(event('fresh', Date.now()));
  const beforeFailure = (await storage.getEvents()).map((item) => item.id);
  failNextSet = true;
  results.failure = await storage.clearEvents();
  results.afterFailure = (await storage.getEvents()).map((item) => item.id);
  results.beforeFailure = beforeFailure;

  // 5. A reset racing an in-flight scan must not leave the old entries behind.
  await Promise.all([
    storage.clearEvents(),
    storage.addEvent(event('race-old', Date.now() - 5000)),
  ]);
  results.afterRace = (await storage.getEvents()).map((item) => item.id);

  // 6. Logging still works after a reset.
  await storage.addEvent(event('post-reset', Date.now()));
  results.afterPostReset = (await storage.getEvents()).map((item) => item.id);

  process.stdout.write(JSON.stringify(results));
})().catch((error) => {
  process.stderr.write(String(error && error.stack ? error.stack : error));
  process.exit(1);
});
