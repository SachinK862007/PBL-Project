/**
 * SecureBrowse — URL helpers.
 *
 * Mirrors the Python validator's core rules so the extension can immediately
 * reject nonsense without asking the engine. The Python engine remains
 * authoritative for anything it is asked to analyse.
 */

import { RESTRICTED_SCHEME_RE } from './constants.js';

const HOST_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function isRestrictedUrl(url) {
  return !url || RESTRICTED_SCHEME_RE.test(url);
}

export function isHttpUrl(url) {
  return typeof url === 'string' && /^https?:\/\//i.test(url) && !isRestrictedUrl(url);
}

export function isSearchEngineUrl(url) {
  return isSearchEngineHost(hostnameOf(url));
}

export function isSearchEngineHost(host) {
  if (!host) return false;
  return (
    /(^|\.)google\.[a-z.]+$/.test(host) ||
    /(^|\.)bing\.com$/.test(host) ||
    /(^|\.)duckduckgo\.com$/.test(host) ||
    /(^|\.)search\.brave\.com$/.test(host) ||
    /(^|\.)startpage\.com$/.test(host) ||
    /(^|\.)ecosia\.org$/.test(host)
  );
}

export function hostnameOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

export function isIpHost(host) {
  const match = IPV4_RE.exec(host || '');
  if (!match) return false;
  return match.slice(1).every((part) => Number(part) <= 255);
}

/**
 * Validate a user-typed URL. Returns `{ ok, url, message }`.
 * Bare hosts get an https:// prefix, exactly like the Python validator.
 */
export function normalizeUserInput(raw) {
  const value = String(raw ?? '').trim();
  if (!value) return { ok: false, message: 'Enter a URL to scan.' };
  if (value.length > 2048) return { ok: false, message: 'That URL is too long to scan.' };
  if (/\s/.test(value)) return { ok: false, message: 'URLs cannot contain spaces.' };
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    return { ok: false, message: 'The URL contains control characters.' };
  }

  let candidate = value;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
    if (!/^https?:\/\//i.test(candidate)) {
      return { ok: false, message: 'Only http and https links can be analysed.' };
    }
  } else if (/^[a-z][a-z0-9+.-]*:/i.test(candidate) && !candidate.includes('@')) {
    return { ok: false, message: 'Only http and https links can be analysed.' };
  } else {
    candidate = `https://${candidate}`;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, message: 'That does not look like a valid URL.' };
  }
  if (!/^https?:$/.test(parsed.protocol)) {
    return { ok: false, message: 'Only http and https links can be analysed.' };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host) return { ok: false, message: 'The URL has no domain name.' };
  if (!isIpHost(host) && (!HOST_RE.test(host) || !host.includes('.'))) {
    return { ok: false, message: 'The domain is not valid.' };
  }
  return { ok: true, url: parsed.href, host };
}

/** Strip query and fragment — logs must never keep them. */
export function redactForStorage(url) {
  try {
    const parsed = new URL(url);
    const path = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname.slice(0, 120) : '/';
    return `${parsed.protocol}//${parsed.hostname.toLowerCase()}${path}`;
  } catch {
    return '';
  }
}

export function registrableDomain(host) {
  const value = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!value) return '';
  if (isIpHost(value)) return value;
  const labels = value.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const MULTI = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
    'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in', 'gen.in', 'firm.in',
    'co.jp', 'ne.jp', 'or.jp', 'com.au', 'net.au', 'org.au', 'edu.au',
    'com.br', 'com.sg', 'com.my', 'com.pk', 'com.bd', 'com.np', 'com.lk',
    'co.za', 'co.nz', 'co.kr', 'co.id', 'com.tr', 'com.cn', 'com.hk',
    'com.mx', 'com.ar', 'com.co', 'co.il', 'com.sa', 'com.ae', 'com.ng',
    'sbi', 'gov.in',
  ]);
  const lastTwo = labels.slice(-2).join('.');
  if (MULTI.has(lastTwo) && labels.length >= 3) return labels.slice(-3).join('.');
  return lastTwo;
}

/**
 * Host for display. JavaScript has no built-in punycode decoder, so the
 * Unicode form is supplied by the Python engine (`display_host`); this helper
 * only marks punycode hosts so the UI can label them clearly.
 */
export function displayHost(host) {
  if (!host) return '';
  return host.includes('xn--') ? `${host} (punycode)` : host;
}

export function safeHostLabel(host) {
  if (!host) return 'No site';
  return host.length > 46 ? `${host.slice(0, 44)}…` : host;
}
