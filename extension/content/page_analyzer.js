/**
 * SecureBrowse — page analyzer (content script).
 *
 * Collects a small set of *structural* observations and hands them to the
 * service worker. It never reads page text, form values, cookies, storage or
 * clipboard content, and it never talks to the Python host directly.
 *
 * It also pauses user-initiated link navigations for a local assessment when
 * protection is enabled, so an unknown link can be checked before it loads.
 */

(() => {
  const observedKey = '__securebrowse_observed__';
  if (window[observedKey]) return;
  window[observedKey] = true;

  const MAX_FORMS = 25;
  const MAX_IFRAMES = 40;

  function hostOf(value) {
    try {
      return new URL(value, window.location.href).hostname.toLowerCase();
    } catch {
      return '';
    }
  }

  function collectSignals() {
    const pageHost = window.location.hostname.toLowerCase();
    let formCount = 0;
    let hasPasswordField = false;
    let hasLoginForm = false;
    let hasPaymentField = false;
    let externalFormAction = false;
    let externalFormHost = '';

    const forms = Array.from(document.forms).slice(0, MAX_FORMS);
    formCount = document.forms.length;

    for (const form of forms) {
      if (form.querySelector('input[type="password"]')) {
        hasPasswordField = true;
        hasLoginForm = true;
      }
      if (form.querySelector('input[autocomplete="current-password"], input[name*="pass"], input[id*="pass"]')) {
        hasLoginForm = true;
      }
      if (
        form.querySelector(
          'input[autocomplete^="cc-"], input[name*="card"], input[name*="cvv"], input[name*="expiry"]',
        )
      ) {
        hasPaymentField = true;
      }
      const action = form.getAttribute('action');
      if (action) {
        const actionHost = hostOf(action);
        if (actionHost && actionHost !== pageHost) {
          externalFormAction = true;
          externalFormHost = actionHost;
        }
      }
    }

    const iframes = Array.from(document.querySelectorAll('iframe')).slice(0, MAX_IFRAMES);
    let crossHostIframes = 0;
    let hiddenIframes = 0;
    for (const frame of iframes) {
      const src = frame.getAttribute('src');
      const frameHost = src ? hostOf(src) : '';
      if (frameHost && frameHost !== pageHost) crossHostIframes += 1;
      const style = window.getComputedStyle(frame);
      const hidden =
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        (Number(style.width) <= 2 && Number(style.height) <= 2) ||
        frame.hidden;
      if (hidden) hiddenIframes += 1;
    }

    // Urgency pattern: a short countdown inside an element whose id/class says
    // "timer"/"countdown". Structure only — no text is read or stored.
    const urgencyNode = document.querySelector('[id*="countdown"], [class*="countdown"], [id*="timer"], [class*="timer"]');
    const countdownTimer = Boolean(
      urgencyNode && /\b\d{1,2}:\d{2}\b/.test(urgencyNode.textContent || '').valueOf(),
    );

    return {
      observed: true,
      has_password_field: hasPasswordField,
      has_login_form: hasLoginForm,
      has_payment_field: hasPaymentField,
      external_form_action: externalFormAction,
      external_form_host: externalFormHost || undefined,
      cross_host_iframes: crossHostIframes,
      hidden_iframes: hiddenIframes,
      form_count: formCount,
      iframe_count: document.querySelectorAll('iframe').length,
      right_click_blocked: typeof window.oncontextmenu === 'function',
      countdown_timer: countdownTimer,
    };
  }

  function send(message) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(message, (response) => {
          if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
          else resolve(response || { ok: false });
        });
      } catch {
        resolve({ ok: false, error: 'extension_context_invalidated' });
      }
    });
  }

  let settings = { protectionEnabled: true, interceptLinks: true };

  async function refreshSettings() {
    const state = await send({ type: 'sb:getState' });
    if (state?.ok && state.settings) settings = state.settings;
  }

  /* ---------------------------------------------------------- link guarding */

  function isGuardable(anchor) {
    if (!anchor) return null;
    const href = anchor.getAttribute('href');
    if (!href || href.startsWith('#') || href.startsWith('javascript:')) return null;
    if (anchor.hasAttribute('download')) return null;
    if (anchor.target && anchor.target !== '_self') return null;
    let url;
    try {
      url = new URL(href, window.location.href);
    } catch {
      return null;
    }
    if (!/^https?:$/.test(url.protocol)) return null;
    if (url.hostname === window.location.hostname) return null;
    if (anchor.dataset.sbContinue === '1') return null;
    return url.href;
  }

  async function assessLink(url) {
    // Hard cap so a slow or missing engine can never trap the user's click.
    const timeout = new Promise((resolve) => setTimeout(() => resolve({ ok: false, timeout: true }), 900));
    const response = await Promise.race([send({ type: 'sb:analyzeLink', url }), timeout]);
    return response;
  }

  document.addEventListener(
    'click',
    async (event) => {
      if (!settings.protectionEnabled || !settings.interceptLinks) return;
      if (event.defaultPrevented || event.button !== 0) return;
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;

      const anchor = event.target?.closest?.('a[href]');
      const url = isGuardable(anchor);
      if (!url) return;

      event.preventDefault();
      const response = await assessLink(url);

      if (response?.ok && response.result) {
        const level = response.result.level;
        if (level === 'high') {
          await send({ type: 'sb:linkBlocked', url });
          return;
        }
        if (level === 'caution') {
          // Caution does not silently stop the user: show the badge state and go.
          anchor.dataset.sbContinue = '1';
          window.location.href = url;
          return;
        }
      }
      // Unknown, unavailable or low risk: resume navigation rather than trapping.
      anchor.dataset.sbContinue = '1';
      window.location.href = url;
    },
    true,
  );

  /* ---------------------------------------------------------- page reporting */

  async function reportPage() {
    await refreshSettings();
    if (!settings.protectionEnabled) return;
    const signals = collectSignals();
    send({ type: 'sb:pageSignals', url: window.location.href, signals });
  }

  if (document.readyState === 'complete') {
    setTimeout(reportPage, 120);
  } else {
    window.addEventListener('load', () => setTimeout(reportPage, 120), { once: true });
  }
})();
