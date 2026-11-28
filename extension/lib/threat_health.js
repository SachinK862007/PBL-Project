/**
 * SecureBrowse — threat-feed health helpers.
 *
 * Pure functions shared by the service worker and the dashboard: no network,
 * no storage and no DOM, so the same logic that is shown to the user is also
 * the logic a test can check. Nothing here invents a status: every value comes
 * from a real download attempt recorded by the Python host.
 */

export const FEED_STATES = Object.freeze(['fresh', 'stale', 'never', 'unknown']);

/** 'fresh' | 'stale' | 'never' | 'unknown' for one feed source. */
export function feedState(source) {
  if (!source || typeof source !== 'object') return 'unknown';
  const state = source.state || (source.fresh ? 'fresh' : source.stale ? 'stale' : 'never');
  return FEED_STATES.includes(state) ? state : 'unknown';
}

export function formatCount(value) {
  if (value == null || value === '') return '—';
  const number = Number(value);
  if (!Number.isFinite(number) || number < 0) return '—';
  return number.toLocaleString('en-GB');
}

/** One line of measured facts from the source's last successful download. */
export function feedHealthLine(source) {
  if (!source || typeof source !== 'object') return 'No source data.';
  const http =
    source.last_success_http_status ?? source.http_status;
  return (
    `${http == null ? 'no HTTP status recorded' : `HTTP ${http}`}` +
    ` · ${formatCount(source.last_success_downloaded ?? source.downloaded)} lines` +
    ` · ${formatCount(source.last_success_parsed ?? source.parsed)} valid hosts parsed`
  );
}

/**
 * True when the stored dataset timestamp differs from the one the scan cache
 * was last synchronised with, so cached verdicts must be dropped.
 */
export function needsCacheInvalidation(marker, status) {
  if (!status || !status.updated_at) return false;
  if (!marker || !marker.updatedAt) return true;
  return marker.updatedAt !== status.updated_at;
}

/** True when a cache entry was decided against the dataset now in use. */
export function cacheEntryIsCurrent(entry, marker) {
  if (!entry) return false;
  if (!marker || !marker.updatedAt) return true;
  const stamped = entry.threatUpdatedAt || entry.result?.threat_intel?.updated_at || null;
  if (!stamped) return true; // a genuine no-match carries no dataset stamp
  return stamped === marker.updatedAt;
}

/**
 * Human-readable threat-intelligence line for one scan result. A lookup that
 * never ran, a stale dataset and a clean no-match are all reported differently.
 */
export function threatIntelSummary(threat) {
  const intel = threat && typeof threat === 'object' ? threat : {};
  const coverage =
    intel.coverage && typeof intel.coverage === 'object' ? intel.coverage : {};

  if (intel.matched) {
    const source = intel.source_name || intel.source || 'a local feed';
    return `match: ${intel.indicator} (${source}${intel.stale ? ', stale dataset' : ''})`;
  }
  if (coverage.checked) {
    const updated = String(coverage.dataset_updated_at || '').slice(0, 10);
    return (
      `not found in ${formatCount(coverage.dataset_indicators)} local feed indicator(s)` +
      (updated ? ` (dataset updated ${updated})` : '') +
      (coverage.dataset_stale ? ' — dataset stale' : '')
    );
  }
  if (coverage.reason === 'no_dataset' || intel.reason_code === 'no_dataset') {
    return 'not checked — no local threat dataset';
  }
  return 'lookup did not run';
}

/** Short status text for a source card. */
export function feedStateText(source) {
  switch (feedState(source)) {
    case 'fresh':
      return 'fresh';
    case 'stale':
      return 'stale';
    case 'never':
      return 'never downloaded';
    default:
      return 'unknown';
  }
}
