/**
 * SecureBrowse — search-result risk labels.
 *
 * Adds one small label beside each organic result on a supported search page.
 * Every label comes from the same local assessment the popup uses: the URL is
 * sent to the service worker, which calls the existing Python engine over
 * Native Messaging. Nothing is computed or guessed here.
 *
 * Guarantees
 * ----------
 *  - never reads the search query, page text, form values or cookies;
 *  - never re-orders, hides or rewrites the search provider's results;
 *  - one label per result, updated in place, never duplicated;
 *  - destinations already assessed are reused from a bounded local cache;
 *  - a missing engine produces UNKNOWN, never a fabricated "safe" label;
 *  - protection OFF removes the labels and says so, rather than scanning.
 */

(() => {
  const MODULE_KEY = '__securebrowse_search__';
  if (window[MODULE_KEY]) return;
  window[MODULE_KEY] = true;

  const Helpers = window.SBSearchUrls || {};
  const MAX_RESULTS = 30;
  const CHUNK = 25;
  const CACHE_TTL_MS = 10 * 60 * 1000;
  const FAILURE_RETRY_MS = 30 * 1000;
  const GOOGLE = Boolean(Helpers.isGoogleHost && Helpers.isGoogleHost(window.location.hostname));

  const LABELS = {
    blocked: { text: 'BLOCKED', tone: 'blocked' },
    high: { text: 'HIGH RISK', tone: 'high' },
    caution: { text: 'MEDIUM RISK', tone: 'caution' },
    low: { text: 'LOW RISK', tone: 'low' },
    unavailable: { text: 'UNKNOWN', tone: 'unknown' },
  };

  const TONES = {
    light: {
      low: { fg: '#0b6b43', bg: '#e8f5ee', border: '#b7dcc8' },
      caution: { fg: '#8a5300', bg: '#fdf0d9', border: '#eccf9b' },
      high: { fg: '#a8231b', bg: '#fcebe9', border: '#f0bdb8' },
      blocked: { fg: '#8f1d16', bg: '#f8e0dd', border: '#e6a9a3' },
      unknown: { fg: '#5f6368', bg: '#f1f3f4', border: '#dadce0' },
    },
    dark: {
      low: { fg: '#7ee2ab', bg: 'rgba(31,157,99,0.16)', border: 'rgba(126,226,171,0.35)' },
      caution: { fg: '#f7c65b', bg: 'rgba(201,138,18,0.16)', border: 'rgba(247,198,91,0.35)' },
      high: { fg: '#ff9a91', bg: 'rgba(200,56,43,0.18)', border: 'rgba(255,154,145,0.38)' },
      blocked: { fg: '#ff8f85', bg: 'rgba(200,56,43,0.26)', border: 'rgba(255,143,133,0.45)' },
      unknown: { fg: '#bdc1c6', bg: 'rgba(255,255,255,0.08)', border: 'rgba(255,255,255,0.18)' },
    },
  };

  const TOOLTIP = {
    low: 'No significant warning indicators were detected by the local engine. This is not a guarantee that the site is safe.',
    caution: 'The local engine found warning indicators for this destination. Review the result before opening it.',
    high: 'The local engine found strong phishing indicators for this destination.',
    blocked: 'This domain is on your local blocklist. SecureBrowse stops navigation to it.',
    unavailable: 'The local engine could not assess this destination. No safety claim is made.',
  };

  const BASE_STYLE = [
    'display:inline-flex',
    'align-items:center',
    'gap:4px',
    'margin-left:7px',
    'padding:1px 7px',
    'border-radius:6px',
    'border:1px solid transparent',
    'font:600 10px/1.7 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif',
    'letter-spacing:.03em',
    'vertical-align:middle',
    'white-space:nowrap',
    'text-transform:none',
  ].join(';');

  let settings = { analyzeSearchResults: true, protectionEnabled: true };
  let observer = null;
  let timer = 0;
  let running = false;
  let rerun = false;
  let notice = null;

  const cache = new Map(); // destination url -> { level, reason, at, failedAt }
  const labelStates = new WeakMap();
  const scheme = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function palette() {
    return scheme && scheme.matches ? TONES.dark : TONES.light;
  }

  function send(message) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(message, (response) => {
          if (chrome.runtime.lastError) resolve({ ok: false });
          else resolve(response || { ok: false });
        });
      } catch {
        resolve({ ok: false });
      }
    });
  }

  function isPromoted(anchor) {
    return Boolean(
      anchor.closest(
        '[data-text-ad], #tads, #bottomads, #tadsb, .uEierd, .commercial-unit-desktop-top, .cu-container',
      ),
    );
  }

  function resolve(anchor) {
    return Helpers.resolveDestination
      ? Helpers.resolveDestination(anchor.getAttribute('href'), window.location.href)
      : null;
  }

  function isDestination(url) {
    if (!url) return false;
    const host = Helpers.hostOf ? Helpers.hostOf(url) : '';
    if (!host) return false;
    return !(Helpers.isEngineHost && Helpers.isEngineHost(host));
  }

  /**
   * Google has used two result layouts: the anchor inside the h3, and (more
   * recently) the h3 inside the anchor. Both are handled, one entry per title.
   */
  function googleEntries() {
    const entries = [];
    const seen = new Set();
    for (const heading of document.querySelectorAll('#rso h3, #search h3')) {
      if (entries.length >= MAX_RESULTS) break;
      const anchor = heading.closest('a[href]') || heading.querySelector('a[href]');
      if (!anchor || seen.has(anchor) || isPromoted(heading)) continue;
      const url = resolve(anchor);
      if (!isDestination(url)) continue;
      seen.add(anchor);
      entries.push({
        anchor,
        url,
        host: Helpers.hostOf ? Helpers.hostOf(url) : '',
        mount: heading,
        mode: anchor.contains(heading) ? 'after' : 'inside',
      });
    }
    return entries;
  }

  function genericEntries() {
    const entries = [];
    const seen = new Set();
    const selector = [
      '.result__a[href]',
      'li.b_algo h2 a[href]',
      '#links .result h3 a[href]',
      'main article h2 a[href]',
      'main article h3 a[href]',
    ].join(', ');
    for (const anchor of document.querySelectorAll(selector)) {
      if (entries.length >= MAX_RESULTS) break;
      if (seen.has(anchor) || isPromoted(anchor)) continue;
      const url = resolve(anchor);
      if (!isDestination(url)) continue;
      seen.add(anchor);
      entries.push({
        anchor,
        url,
        host: Helpers.hostOf ? Helpers.hostOf(url) : '',
        mount: anchor,
        mode: 'after',
      });
    }
    return entries;
  }

  function collectEntries() {
    return GOOGLE ? googleEntries() : genericEntries();
  }

  function createLabel() {
    const el = document.createElement('span');
    el.setAttribute('data-sb-label', '1');
    el.setAttribute('role', 'note');
    el.style.cssText = BASE_STYLE;

    const dot = document.createElement('span');
    dot.setAttribute('data-sb-dot', '1');
    dot.style.cssText = 'width:5px;height:5px;border-radius:999px;flex:0 0 auto';
    const text = document.createElement('span');
    text.setAttribute('data-sb-text', '1');
    el.append(dot, text);
    return el;
  }

  function renderLabel(el, state) {
    const level = state.level || 'unavailable';
    const spec = LABELS[level] || LABELS.unavailable;
    const tone = palette()[spec.tone];
    const base = TOOLTIP[level] || TOOLTIP.unavailable;
    // Freshness matters: a cached verdict must never look like a new scan.
    let freshness = '';
    if (Number.isFinite(state.at)) {
      const ageMs = Math.max(0, Date.now() - state.at);
      freshness = ageMs < 60_000
        ? 'Assessed locally just now.'
        : `Assessed locally ${Math.round(ageMs / 60_000)} min ago.`;
    }
    const tooltip = [base, state.reason, freshness].filter(Boolean).join(' ');

    el.setAttribute('data-sb-level', level);
    el.setAttribute('title', `SecureBrowse — ${spec.text}. ${tooltip}`);
    el.setAttribute('aria-label', `${spec.text}. ${tooltip}`);
    el.style.color = tone.fg;
    el.style.backgroundColor = tone.bg;
    el.style.borderColor = tone.border;
    const dot = el.querySelector('[data-sb-dot]');
    if (dot) dot.style.backgroundColor = tone.fg;
    const text = el.querySelector('[data-sb-text]');
    if (text && text.textContent !== spec.text) text.textContent = spec.text;
    labelStates.set(el, state);
  }

  function existingLabel(entry) {
    if (entry.mode === 'inside') return entry.mount.querySelector('[data-sb-label]');
    const next = entry.anchor.nextElementSibling;
    return next && next.hasAttribute && next.hasAttribute('data-sb-label') ? next : null;
  }

  function decorate(entries) {
    for (const entry of entries) {
      const state = cache.get(entry.url);
      if (!state) continue;
      let el = existingLabel(entry);
      if (!el) {
        el = createLabel();
        if (entry.mode === 'inside') {
          entry.mount.appendChild(el);
        } else {
          el.style.marginLeft = GOOGLE ? '0' : '7px';
          entry.anchor.insertAdjacentElement('afterend', el);
        }
      }
      renderLabel(el, state);
    }
  }

  function clearLabels() {
    document.querySelectorAll('[data-sb-label]').forEach((node) => node.remove());
  }

  function redraw() {
    document.querySelectorAll('[data-sb-label]').forEach((el) => {
      const state = labelStates.get(el);
      if (state) renderLabel(el, state);
    });
    if (notice && !notice.hidden) showNotice(notice.getAttribute('data-sb-text') || '');
  }

  function showNotice(text) {
    if (!notice) {
      notice = document.createElement('div');
      notice.setAttribute('data-sb-notice', '1');
      notice.setAttribute('role', 'status');
      notice.style.cssText = [
        'position:fixed',
        'left:14px',
        'bottom:14px',
        'z-index:2147483646',
        'padding:5px 9px',
        'border-radius:7px',
        'border:1px solid',
        'font:600 10.5px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif',
        'box-shadow:0 8px 20px -12px rgba(0,0,0,.55)',
        'pointer-events:none',
      ].join(';');
      document.body.appendChild(notice);
    }
    const tone = palette().unknown;
    notice.textContent = text;
    notice.setAttribute('data-sb-text', text);
    notice.style.color = tone.fg;
    notice.style.backgroundColor = tone.bg;
    notice.style.borderColor = tone.border;
    notice.hidden = false;
  }

  function hideNotice() {
    if (notice) notice.hidden = true;
  }

  async function refreshSettings() {
    const state = await send({ type: 'sb:getState' });
    if (state?.ok && state.settings) {
      settings = {
        analyzeSearchResults: state.settings.analyzeSearchResults !== false,
        protectionEnabled: state.settings.protectionEnabled !== false,
      };
    }
  }

  function schedule(delay) {
    clearTimeout(timer);
    timer = setTimeout(run, delay);
  }

  async function run() {
    if (running) {
      rerun = true;
      return;
    }
    running = true;
    try {
      const entries = collectEntries();
      if (!entries.length) return;

      if (!settings.analyzeSearchResults) {
        clearLabels();
        hideNotice();
        return;
      }
      if (!settings.protectionEnabled) {
        clearLabels();
        showNotice('SecureBrowse protection is OFF — search results are not assessed.');
        return;
      }
      hideNotice();

      const now = Date.now();
      const needed = [];
      for (const entry of entries) {
        const hit = cache.get(entry.url);
        if (hit) {
          const fresh = now - hit.at < CACHE_TTL_MS;
          const coolingDown = hit.failedAt && now - hit.failedAt < FAILURE_RETRY_MS;
          if (fresh || coolingDown) continue;
        }
        needed.push(entry.url);
      }

      const unique = [...new Set(needed)].slice(0, CHUNK * 2);
      for (let index = 0; index < unique.length; index += CHUNK) {
        const chunk = unique.slice(index, index + CHUNK);
        const response = await send({ type: 'sb:searchResults', urls: chunk });
        if (!response?.ok) {
          const at = Date.now();
          for (const url of chunk) {
            cache.set(url, { level: 'unavailable', reason: '', at, failedAt: at });
          }
          continue;
        }
        const byUrl = new Map();
        for (const result of response.results || []) {
          if (result?.request_url) byUrl.set(result.request_url, result);
        }
        for (const url of chunk) {
          const result = byUrl.get(url);
          const at = Date.now();
          if (!result) {
            cache.set(url, { level: 'unavailable', reason: '', at, failedAt: at });
            continue;
          }
          const blocked = Boolean(
            result.blocked || (result.blocklist?.matched && result.blocklist?.kind === 'block'),
          );
          cache.set(url, {
            level: blocked ? 'blocked' : LABELS[result.level] ? result.level : 'unavailable',
            reason: result.explanation?.summary || '',
            at,
          });
        }
      }

      decorate(entries);
    } finally {
      running = false;
      if (rerun) {
        rerun = false;
        schedule(150);
      }
    }
  }

  function isOurs(node) {
    // Text nodes inside a label are ours too: writing a label must never look
    // like a page change, or the observer would rescan forever.
    const element = node && node.nodeType === 1 ? node : node && node.parentElement;
    return Boolean(
      element &&
        (element.hasAttribute?.('data-sb-label') ||
          element.closest?.('[data-sb-label], [data-sb-notice]')),
    );
  }

  function start() {
    refreshSettings().then(() => schedule(350));

    observer = new MutationObserver((mutations) => {
      const relevant = mutations.some((mutation) => {
        if (mutation.type !== 'childList') return false;
        const added = [...mutation.addedNodes];
        if (!added.length) return mutation.removedNodes.length > 0;
        return added.some((node) => !isOurs(node));
      });
      if (relevant) schedule(450);
    });
    observer.observe(document.body, { childList: true, subtree: true });

    window.addEventListener('popstate', () => schedule(350));

    if (scheme?.addEventListener) {
      scheme.addEventListener('change', redraw);
    }

    // The service worker pushes settings changes to search tabs directly.
    chrome.runtime.onMessage.addListener((message) => {
      if (message?.channel !== 'sb:settings' || !message.settings) return;
      const wasEnabled = settings.protectionEnabled;
      settings = {
        analyzeSearchResults: message.settings.analyzeSearchResults !== false,
        protectionEnabled: message.settings.protectionEnabled !== false,
      };
      if (settings.protectionEnabled !== wasEnabled || !settings.analyzeSearchResults) {
        cache.clear();
        clearLabels();
      }
      schedule(120);
    });
  }

  if (document.readyState === 'complete') {
    start();
  } else {
    window.addEventListener('load', start, { once: true });
  }
})();
