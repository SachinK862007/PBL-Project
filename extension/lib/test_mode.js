/**
 * SecureBrowse — Security Test Lab primitives.
 *
 * Everything here is deliberately small and dependency-injected so the real
 * behaviour can be tested without Chrome: the temporary rule is built from the
 * same shape the production block rules use, installed through the same
 * chrome.declarativeNetRequest calls, read back from Chrome, and removed again.
 *
 * What this module will not do
 * ---------------------------
 *  - Use a host outside the reserved ``securebrowse-test.invalid`` namespace.
 *  - Touch a production rule id (1000+ user blocks, 20000+ confirmed threats).
 *  - Report a test as passed: the callers may only mark a check passed when the
 *    value returned here says Chrome (or the navigation event) confirmed it.
 */

import { TEST_MODE } from './constants.js';

export const TEST_HOST = TEST_MODE.HOST;
export const TEST_RULE_ID = TEST_MODE.RULE_ID;

/** True for the reserved host and its subdomains only. */
export function isTestHost(host) {
  const value = String(host || '').trim().toLowerCase().replace(/\.$/, '');
  return value === TEST_HOST || value.endsWith(`.${TEST_HOST}`);
}

/** True when a dynamic rule id belongs to the temporary test range. */
export function isTestRuleId(id) {
  const value = Number(id);
  return Number.isInteger(value)
    && value >= TEST_MODE.RULE_BASE
    && value < TEST_MODE.RULE_BASE + TEST_MODE.RULE_SPAN;
}

/**
 * The temporary rule. Main-frame only, as required: the test proves that a
 * top-level navigation is stopped, not sub-resource filtering. Priority 3 sits
 * above the production priorities so the test is not shadowed.
 */
export function buildTestRule({ id = TEST_RULE_ID, host = TEST_HOST } = {}) {
  if (!isTestHost(host)) {
    throw new Error(`Refusing to build a test rule for ${host}: not a reserved test host.`);
  }
  if (!isTestRuleId(id)) {
    throw new Error(`Refusing to build a test rule with production id ${id}.`);
  }
  return {
    id,
    priority: 3,
    action: { type: 'block' },
    condition: {
      requestDomains: [host],
      resourceTypes: ['main_frame'],
    },
  };
}

/** Install the rule and report what Chrome did — nothing is assumed. */
export async function installTestRule(dnr, rule = buildTestRule()) {
  try {
    await dnr.updateDynamicRules({ addRules: [rule] });
    return { ok: true, error: null, rule };
  } catch (error) {
    return {
      ok: false,
      error: error?.message || 'Chrome rejected the temporary blocking rule.',
      rule,
    };
  }
}

/**
 * Read the rule back from Chrome and compare it with what was requested. A rule
 * that exists but has a different condition is not a pass.
 */
export async function readBackTestRule(dnr, rule = buildTestRule()) {
  let rules;
  try {
    rules = await dnr.getDynamicRules();
  } catch (error) {
    return {
      present: false,
      matches: false,
      rule: null,
      error: error?.message || 'Chrome did not return its dynamic rules.',
    };
  }

  if (!Array.isArray(rules)) {
    return { present: false, matches: false, rule: null, error: 'Chrome returned no rule list.' };
  }

  const found = rules.find((item) => Number(item?.id) === Number(rule.id)) || null;
  if (!found) {
    return { present: false, matches: false, rule: null, error: null };
  }

  const domains = Array.isArray(found.condition?.requestDomains) ? found.condition.requestDomains : [];
  const types = Array.isArray(found.condition?.resourceTypes) ? found.condition.resourceTypes : [];
  const matches = found.action?.type === 'block'
    && domains.length === 1
    && domains[0] === rule.condition.requestDomains[0]
    && types.length === 1
    && types[0] === 'main_frame';

  return { present: true, matches, rule: found, error: null };
}

/** Remove the temporary rule and confirm Chrome no longer lists it. */
export async function removeTestRule(dnr, id = TEST_RULE_ID) {
  try {
    await dnr.updateDynamicRules({ removeRuleIds: [id] });
  } catch (error) {
    return { ok: false, error: error?.message || 'Chrome rejected the rule removal.' };
  }

  let rules;
  try {
    rules = await dnr.getDynamicRules();
  } catch (error) {
    return { ok: false, error: error?.message || 'Chrome did not return its dynamic rules.' };
  }
  const present = Array.isArray(rules) && rules.some((item) => Number(item?.id) === Number(id));
  return { ok: !present, error: present ? 'The temporary rule is still installed.' : null };
}

/**
 * Remove every rule in the temporary id range only. Used by restart recovery:
 * an interrupted test session must not leave the reserved host blocked, and it
 * must never remove a production rule.
 */
export async function removeTestRules(dnr) {
  let rules;
  try {
    rules = await dnr.getDynamicRules();
  } catch (error) {
    return { removed: 0, remaining: null, error: error?.message || 'Chrome did not return its dynamic rules.' };
  }

  const ids = (Array.isArray(rules) ? rules : [])
    .map((item) => Number(item?.id))
    .filter((id) => isTestRuleId(id));

  if (!ids.length) return { removed: 0, remaining: 0, error: null };

  try {
    await dnr.updateDynamicRules({ removeRuleIds: ids });
  } catch (error) {
    return { removed: 0, remaining: ids.length, error: error?.message || 'Chrome rejected the cleanup.' };
  }

  let after;
  try {
    after = await dnr.getDynamicRules();
  } catch (error) {
    return { removed: ids.length, remaining: null, error: error?.message || 'Chrome did not confirm the cleanup.' };
  }
  const remaining = (Array.isArray(after) ? after : [])
    .filter((item) => isTestRuleId(item?.id)).length;
  return { removed: ids.length - remaining, remaining, error: null };
}

/**
 * Interpret what Chrome actually did with the test navigation.
 *
 * A DNR rule fires before DNS, so a blocked navigation reports
 * ``net::ERR_BLOCKED_BY_CLIENT``. Because ``.invalid`` never resolves, the
 * negative case is observable too: Chrome reports ``ERR_NAME_NOT_RESOLVED`` (or
 * the page completes), which means the temporary rule did not apply. A timeout
 * is inconclusive and is never treated as a pass.
 */
export function classifyNavigation(outcome = {}) {
  if (outcome.timedOut) {
    return {
      blocked: false,
      outcome: 'timeout',
      errorCode: null,
      detail: 'Chrome did not report a navigation result in time, so blocking could not be verified.',
    };
  }
  if (outcome.error === 'net::ERR_BLOCKED_BY_CLIENT') {
    return {
      blocked: true,
      outcome: 'blocked',
      errorCode: outcome.error,
      detail: 'Chrome reported net::ERR_BLOCKED_BY_CLIENT for the reserved host: the rule blocked the navigation.',
    };
  }
  if (outcome.completed) {
    return {
      blocked: false,
      outcome: 'completed',
      errorCode: null,
      detail: 'The navigation completed, so the temporary rule did not block it.',
    };
  }
  return {
    blocked: false,
    outcome: 'not_blocked',
    errorCode: outcome.error || null,
    detail: outcome.error === 'net::ERR_NAME_NOT_RESOLVED'
      ? 'Chrome tried to resolve the reserved host (ERR_NAME_NOT_RESOLVED), so the temporary rule did not apply.'
      : `Chrome reported ${outcome.error || 'no result'} instead of a blocked navigation.`,
  };
}
