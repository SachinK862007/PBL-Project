/**
 * SecureBrowse — search-result destination resolution.
 *
 * Search engines rarely link straight at the destination: Google wraps results
 * as `/url?q=…`, DuckDuckGo as `/l/?uddg=…` and Bing as `/ck/a?u=a1…`. This
 * module turns a result anchor's href into the real http(s) destination, or
 * returns null when the href is engine chrome rather than a result.
 *
 * It is a classic script (content scripts cannot use ES modules) that exposes
 * one global, `SBSearchUrls`, so the content script and the Node test harness
 * exercise exactly the same code.
 */

(function (global) {
  'use strict';

  const GOOGLE_HOST_RE = /(^|\.)google\.[a-z.]{2,}$/i;
  const ENGINE_INFRA_RE =
    /(^|\.)(gstatic\.com|googleusercontent\.com|googleadservices\.com|googlesyndication\.com|googleapis\.com)$/i;
  const ENGINE_HOST_RE =
    /(^|\.)(bing\.com|duckduckgo\.com|search\.brave\.com|startpage\.com|ecosia\.org)$/i;
  const MAX_UNWRAP = 4;

  function parse(value, base) {
    try {
      return new URL(value, base || 'https://search.invalid/');
    } catch {
      return null;
    }
  }

  function decodeParam(value) {
    if (typeof value !== 'string' || !value) return '';
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }

  /** Bing hides the destination in base64url after an "a1" marker. */
  function bingTarget(value) {
    if (typeof value !== 'string' || value.slice(0, 2) !== 'a1') return '';
    try {
      let raw = value.slice(2).replace(/-/g, '+').replace(/_/g, '/');
      while (raw.length % 4) raw += '=';
      const decoded = global.atob ? global.atob(raw) : '';
      return /^https?:\/\//i.test(decoded) ? decoded : '';
    } catch {
      return '';
    }
  }

  /** One hop of unwrapping. Returns the next raw href, or '' when done. */
  function unwrapOnce(parsed) {
    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname;

    if (GOOGLE_HOST_RE.test(host) && (path === '/url' || path === '/url/')) {
      return (
        parsed.searchParams.get('q') ||
        parsed.searchParams.get('url') ||
        parsed.searchParams.get('imgurl') ||
        ''
      );
    }
    if (/(^|\.)duckduckgo\.com$/.test(host) && (path === '/l/' || path === '/l')) {
      return parsed.searchParams.get('uddg') || '';
    }
    if (/(^|\.)bing\.com$/.test(host) && /^\/ck\/a\/?$/.test(path)) {
      return bingTarget(parsed.searchParams.get('u') || '');
    }
    return '';
  }

  /**
   * Resolve a result anchor href to its destination.
   * Returns a normalised http(s) href, or null when it is not a destination.
   */
  function resolveDestination(href, pageUrl) {
    const value = String(href == null ? '' : href).trim();
    if (!value || value.charAt(0) === '#') return null;
    if (/^(javascript|mailto|tel|data|blob|about|chrome|chrome-extension):/i.test(value)) return null;

    let current = value;
    for (let hop = 0; hop < MAX_UNWRAP; hop += 1) {
      const parsed = parse(current, pageUrl);
      if (!parsed) return null;
      const next = unwrapOnce(parsed);
      if (!next) {
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
        // The search engine's own pages and support hosts are never results.
        if (isEngineHost(parsed.hostname)) return null;
        return parsed.href;
      }
      current = decodeParam(next);
    }
    return null;
  }

  function isGoogleHost(host) {
    return GOOGLE_HOST_RE.test(String(host || ''));
  }

  /** Engine chrome: the search site itself and its supporting infrastructure. */
  function isEngineHost(host) {
    const value = String(host || '').toLowerCase();
    if (!value) return true;
    if (isGoogleHost(value)) return true;
    if (ENGINE_INFRA_RE.test(value)) return true;
    return ENGINE_HOST_RE.test(value);
  }

  function hostOf(href) {
    const parsed = parse(href);
    return parsed ? parsed.hostname.toLowerCase() : '';
  }

  const api = { resolveDestination, isGoogleHost, isEngineHost, hostOf };

  global.SBSearchUrls = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
