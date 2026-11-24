/**
 * SecureBrowse — search-result labels.
 *
 * Adds a local risk label beside visible result links on supported search
 * engines. It never re-orders or hides the search provider's results, never
 * reads the search query, and never claims a provider considers a site
 * legitimate. The separate "SecureBrowse order" panel is our own sorted view.
 */

(() => {
  const MODULE_KEY = '__securebrowse_search__';
  if (window[MODULE_KEY]) return;
  window[MODULE_KEY] = true;

  const LABELS = {
    low: { text: 'Low observed risk', color: '#1f9d63' },
    caution: { text: 'Caution', color: '#c98a12' },
    high: { text: 'High risk', color: '#c8382b' },
    unavailable: { text: 'Not analyzed', color: '#6b7280' },
  };

  const MAX_RESULTS = 25;
  const RANK = { low: 0, caution: 1, high: 2, unavailable: 3 };

  let panel = null;
  let results = [];
  let enabled = true;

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

  function escapeText(value) {
    return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[ch]));
  }

  /** Result anchors: prefer the engine's result containers, fall back to all anchors. */
  function collectLinks() {
    const selectors = [
      '#search a[href^="http"]',
      '#rso a[href^="http"]',
      '#links a[href^="http"]',
      '.result__a[href^="http"]',
      'main a[href^="http"]',
      'a[href^="http"]',
    ];
    const anchors = [];
    const seen = new Set();
    for (const selector of selectors) {
      for (const anchor of document.querySelectorAll(selector)) {
        if (anchors.length >= MAX_RESULTS) break;
        let url;
        try {
          url = new URL(anchor.href);
        } catch {
          continue;
        }
        if (!/^https?:$/.test(url.protocol)) continue;
        if (url.hostname === window.location.hostname) continue;
        if (seen.has(url.href)) continue;
        // Skip engine chrome (settings, account, ads about the engine itself).
        if (/(^|\.)gstatic\.com$|(^|\.)googleusercontent\.com$/.test(url.hostname)) continue;
        seen.add(url.href);
        anchors.push({ anchor, url: url.href });
      }
      if (anchors.length) break;
    }
    return anchors;
  }

  function makeLabel(level) {
    const spec = LABELS[level] || LABELS.unavailable;
    const span = document.createElement('span');
    span.textContent = spec.text;
    span.title = 'SecureBrowse local assessment — not a ranking signal from the search engine.';
    span.style.cssText = [
      'display:inline-flex',
      'align-items:center',
      'margin-left:6px',
      'padding:1px 6px',
      'border-radius:999px',
      'font:600 10px/1.6 system-ui,sans-serif',
      'letter-spacing:.02em',
      `color:${spec.color}`,
      `border:1px solid ${spec.color}55`,
      `background:${spec.color}14`,
      'vertical-align:middle',
      'white-space:nowrap',
    ].join(';');
    return span;
  }

  function clearLabels() {
    document.querySelectorAll('[data-sb-label]').forEach((node) => node.remove());
  }

  function decorate(entries) {
    clearLabels();
    const byUrl = new Map(results.map((result) => [result.url, result]));
    for (const entry of entries) {
      const result = byUrl.get(entry.url);
      const level = result?.level || 'unavailable';
      const label = makeLabel(level);
      label.dataset.sbLabel = '1';
      label.dataset.sbLevel = level;
      entry.anchor.insertAdjacentElement('afterend', label);
    }
  }

  function buildPanel(entries) {
    if (panel) panel.remove();
    const sorted = [...results].sort(
      (a, b) => (RANK[a.level] ?? 3) - (RANK[b.level] ?? 3) || (b.score || 0) - (a.score || 0),
    );

    const box = document.createElement('aside');
    box.setAttribute('data-sb-panel', '1');
    box.style.cssText = [
      'position:fixed',
      'right:16px',
      'bottom:16px',
      'z-index:2147483646',
      'width:300px',
      'max-height:60vh',
      'overflow:auto',
      'padding:12px',
      'border-radius:14px',
      'border:1px solid #2f3441',
      'background:#161b26',
      'color:#eef2f8',
      'font:12px/1.5 system-ui,sans-serif',
      'box-shadow:0 18px 40px -18px rgba(0,0,0,.8)',
    ].join(';');

    box.innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px">
        <strong style="font:600 12px/1.4 system-ui,sans-serif">SecureBrowse order</strong>
        <button type="button" data-sb-close style="background:none;border:0;color:#98a2b3;cursor:pointer;font-size:14px;line-height:1">×</button>
      </div>
      <p style="margin:0 0 8px;color:#98a2b3;font-size:10.5px">Local order only — the search engine's ranking is unchanged.</p>
      ${sorted.map((result) => {
        const spec = LABELS[result.level] || LABELS.unavailable;
        return `<a href="${escapeText(result.url)}" target="_blank" rel="noopener noreferrer"
             style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-top:1px solid #232936;color:inherit;text-decoration:none">
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeText(result.domain || result.url)}</span>
            <span style="flex:0 0 auto;padding:1px 6px;border-radius:999px;font-size:10px;font-weight:600;color:${spec.color};border:1px solid ${spec.color}55;background:${spec.color}14">${spec.text}</span>
          </a>`;
      }).join('')}
    `;

    box.querySelector('[data-sb-close]').addEventListener('click', () => {
      box.remove();
      panel = null;
    });
    document.body.appendChild(box);
    panel = box;
  }

  async function run() {
    const state = await send({ type: 'sb:getState' });
    enabled = Boolean(state?.settings?.analyzeSearchResults ?? true);
    if (!enabled) return;

    const entries = collectLinks();
    if (!entries.length) return;

    const response = await send({ type: 'sb:searchResults', urls: entries.map((entry) => entry.url) });
    if (!response?.ok) {
      results = entries.map((entry) => ({ url: entry.url, domain: '', level: 'unavailable', score: 0 }));
      decorate(entries);
      return;
    }
    results = response.results || [];
    decorate(entries);

    const highRisk = results.filter((result) => result.level === 'high').length;
    if (highRisk > 0 && !panel) buildPanel(entries);
  }

  if (document.readyState === 'complete') {
    setTimeout(run, 400);
  } else {
    window.addEventListener('load', () => setTimeout(run, 400), { once: true });
  }
})();
