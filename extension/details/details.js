/**
 * SecureBrowse — Full Details controller.
 *
 * Hosts the local protection lock: create a profile (username → password →
 * PIN), then change any factor only after proving the current password. The
 * password and PIN are verified here, in an extension page, and are never sent
 * to the Python host or anywhere else.
 */

import { EVENT_TYPE, LEVEL, LEVEL_LABEL, LIMITS } from '../lib/constants.js';
import {
  changePassword,
  changePin,
  changeUsername,
  createLock,
  isLockConfigured,
  lockSummary,
  removeLock,
  validatePasswordRules,
  validatePinRules,
  validateUsernameRules,
  verifyPassword,
} from '../lib/lock.js';
import {
  clearCache,
  clearEvents,
  getEvents,
  getSettings,
  updateSettings,
  wipeAllLocalData,
  getLockRecord,
} from '../lib/storage.js';
import { redactForStorage } from '../lib/url.js';

const $ = (id) => document.getElementById(id);

const TONE = { low: 'tone-success', caution: 'tone-warning', high: 'tone-danger', unavailable: 'tone-neutral' };

const state = {
  settings: null,
  lock: null,
  events: [],
  tabState: null,
  health: null,
  info: null,
  wizard: { username: '', password: '' },
  formMode: null,
};

/* ------------------------------------------------------------------ helpers */

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}

function send(message) {
  return chrome.runtime.sendMessage(message).catch(() => ({ ok: false }));
}

let toastTimer = null;
function toast(text) {
  const node = $('toast');
  node.textContent = text;
  node.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    node.hidden = true;
  }, 3000);
}

function formatDateTime(iso) {
  const stamp = Date.parse(iso);
  if (!Number.isFinite(stamp)) return '—';
  return new Date(stamp).toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

function formatDate(iso) {
  const date = new Date(`${iso}T00:00:00`);
  if (Number.isNaN(date.getTime())) return iso || '—';
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function setBanner(node, kind, text) {
  node.hidden = false;
  node.className = `error-text`;
  node.textContent = text;
  node.dataset.kind = kind;
}

/* ------------------------------------------------------------------- hero */

async function renderHero() {
  // This page is itself a tab, so the active tab is usually this page. Prefer
  // the tab id handed over by the popup, then fall back to the active tab.
  const requested = Number(new URLSearchParams(window.location.search).get('tab'));
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const tabIds = [Number.isInteger(requested) && requested > 0 ? requested : null, tab?.id ?? null].filter(
    (id, index, all) => id != null && all.indexOf(id) === index,
  );

  let response = null;
  for (const tabId of tabIds) {
    const attempt = await send({ type: 'sb:getState', tabId });
    response ??= attempt;
    if (attempt?.ok && attempt.state?.result) {
      response = attempt;
      break;
    }
  }
  state.tabState = response?.ok ? response.state : null;
  const result = state.tabState?.result || null;

  const arc = $('hero-arc');
  const CIRC = 2 * Math.PI * 58;
  const stop = $('hero-stop');

  if (!result || result.analysis_complete === false) {
    arc.setAttribute('stroke-dasharray', `0 ${CIRC}`);
    $('hero-score').textContent = '—';
    $('hero-domain').textContent = result?.domain || 'No active website';
    $('hero-level').textContent = result ? 'Analysis Unavailable' : 'Not analysed';
    $('hero-level').className = 'badge tone-neutral';
    $('hero-summary').textContent =
      result?.explanation?.summary || 'Open a page and SecureBrowse will report what it observed there.';
    $('hero-time').textContent = 'Scanned —';
    $('hero-action').textContent = 'Action —';
    $('hero-signals').innerHTML = '';
    $('hero-reasons').innerHTML = '';
    return;
  }

  const level = result.level;
  const color = level === LEVEL.LOW ? 'oklch(0.76 0.155 158)' : level === LEVEL.CAUTION ? 'oklch(0.81 0.145 78)' : 'oklch(0.63 0.2 22)';
  stop.setAttribute('stop-color', color);
  const progress = (Math.max(0, Math.min(100, Number(result.score))) / 100) * CIRC;
  arc.setAttribute('stroke-dasharray', `${progress} ${CIRC}`);

  $('hero-score').textContent = String(Math.round(result.score));
  $('hero-domain').textContent = result.display_host || result.domain || '—';
  $('hero-level').textContent = LEVEL_LABEL[level] || level;
  $('hero-level').className = `badge ${TONE[level] || 'tone-neutral'}`;
  $('hero-summary').textContent = result.explanation?.summary || '';
  const scannedAt = new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  $('hero-time').textContent = `Scanned today at ${scannedAt}`;
  $('hero-action').textContent = `Engine v${result.engine?.version || '—'} · ${result.engine?.timing_ms ?? '—'} ms`;

  const signals = result.explanation?.signals || [];
  $('hero-signals').innerHTML = signals.map((signal) => `
    <div class="signal-card">
      <p class="title">${esc(signal.label)}</p>
      <p class="detail">${esc(signal.detail)}</p>
    </div>`).join('');

  const reasons = result.explanation?.reasons || [];
  $('hero-reasons').innerHTML = reasons.length
    ? `<p class="label" style="margin-bottom: 6px">Detected reasons</p>
       <ul class="checklist">
         ${reasons.slice(0, 8).map((reason) => `<li>
           <svg width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" style="color: ${reason.tone === 'destructive' ? 'oklch(var(--destructive))' : 'oklch(var(--warning))'}"><use href="#i-alert"/></svg>
           <span><strong style="color: oklch(var(--foreground))">${esc(reason.label)}</strong> — ${esc(reason.detail)}</span>
         </li>`).join('')}
       </ul>`
    : '<p class="hint">No negative indicators fired for this address. That is not a promise the site is safe.</p>';
}

/* ---------------------------------------------------------------- history */

function renderHistory() {
  const events = state.events;
  $('history-count').textContent = `${events.length} ${events.length === 1 ? 'record' : 'records'}`;
  const body = $('history-body');

  if (!events.length) {
    body.innerHTML = '<div class="empty" style="margin: 16px">No security events recorded yet.</div>';
    $('data-events').textContent = '0';
    $('data-progress').style.width = '0%';
    return;
  }

  body.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col">Domain</th>
            <th scope="col">Date &amp; time</th>
            <th scope="col">Risk</th>
            <th scope="col">Event</th>
            <th scope="col" style="text-align: right">Action</th>
          </tr>
        </thead>
        <tbody>
          ${events.slice(0, 50).map((event) => `
            <tr data-row="${esc(event.id)}" style="cursor: pointer">
              <td>
                <p class="truncate" style="font-weight: 600; max-width: 240px">${esc(event.domain)}</p>
                <p class="hint truncate" style="max-width: 260px">${esc(event.primaryReason || event.reason || '')}</p>
              </td>
              <td style="white-space: nowrap; color: oklch(var(--muted-foreground))">
                <span style="display:block">${esc(formatDate(event.date))}</span>
                <span class="tabular hint" style="font-size: 11px">${esc(event.time)}</span>
              </td>
              <td><span class="badge ${TONE[event.level] || 'tone-neutral'}">${esc(event.label)}</span></td>
              <td class="hint">${esc(event.eventType)}</td>
              <td style="text-align: right">
                <span style="font-size: 12px; font-weight: 600; color: ${event.action === 'Blocked' ? 'oklch(var(--destructive))' : event.action === 'Warned' ? 'oklch(var(--warning))' : 'oklch(var(--muted-foreground))'}">${esc(event.action)}</span>
              </td>
            </tr>
            <tr data-detail="${esc(event.id)}" hidden>
              <td colspan="5" style="background-color: oklch(var(--background) / 0.5)">
                <div style="display: grid; gap: 10px; padding: 6px 0">
                  <div>
                    <p class="label" style="margin-bottom: 4px">Detection reasons</p>
                    ${(event.reasons || []).length
                      ? `<ul class="checklist">${event.reasons.map((reason) => `<li><svg width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><use href="#i-alert"/></svg><span>${esc(reason.label)} — ${esc(reason.detail)}</span></li>`).join('')}</ul>`
                      : '<p class="hint">No individual reasons were stored for this event.</p>'}
                  </div>
                  <div>
                    <p class="label" style="margin-bottom: 4px">Why it was ${esc(event.action.toLowerCase())}</p>
                    <p class="hint">${esc(event.reason)}</p>
                  </div>
                  <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 4px 14px">
                    <div class="kv"><span class="k">Score</span><span class="v tabular">${Number(event.score)}/100</span></div>
                    <div class="kv"><span class="k">Model</span><span class="v">${esc(event.modelVersion)}</span></div>
                    <div class="kv"><span class="k">Engine</span><span class="v">${esc(event.engineVersion)}</span></div>
                    <div class="kv"><span class="k">Source</span><span class="v">${esc(event.detectionSource)}</span></div>
                    <div class="kv"><span class="k">Override</span><span class="v">${event.eventType === EVENT_TYPE.OVERRIDE ? 'Used once' : 'None'}</span></div>
                    <div class="kv"><span class="k">Stored URL</span><span class="v mono" style="font-size: 11px">${esc(event.redactedUrl || event.domain)}</span></div>
                  </div>
                </div>
              </td>
            </tr>`).join('')}
        </tbody>
      </table>
    </div>`;

  body.querySelectorAll('[data-row]').forEach((row) => {
    row.addEventListener('click', () => {
      const detail = body.querySelector(`[data-detail="${row.dataset.row}"]`);
      if (detail) detail.hidden = !detail.hidden;
    });
  });

  $('data-events').textContent = String(events.length);
  $('data-progress').style.width = `${Math.min(100, Math.round((events.length / LIMITS.maxEvents) * 100))}%`;
}

/* -------------------------------------------------------------------- lock */

function setWizardStep(step) {
  for (const index of [1, 2, 3]) {
    $(`wizard-step-${index}`).hidden = index !== step;
    const chip = document.querySelector(`.step[data-step="${index}"]`);
    chip.classList.toggle('active', index === step);
    chip.classList.toggle('done', index < step);
  }
}

function readPinBoxes() {
  return Array.from(document.querySelectorAll('#pin-inputs .pin-input'))
    .map((input) => input.value.replace(/\D/g, ''))
    .join('');
}

function wirePinBoxes() {
  const boxes = Array.from(document.querySelectorAll('#pin-inputs .pin-input'));
  boxes.forEach((box, index) => {
    box.addEventListener('input', () => {
      box.value = box.value.replace(/\D/g, '').slice(0, 1);
      if (box.value && index < boxes.length - 1) boxes[index + 1].focus();
    });
    box.addEventListener('keydown', (event) => {
      if (event.key === 'Backspace' && !box.value && index > 0) boxes[index - 1].focus();
      if (event.key === 'ArrowLeft' && index > 0) boxes[index - 1].focus();
      if (event.key === 'ArrowRight' && index < boxes.length - 1) boxes[index + 1].focus();
    });
    box.addEventListener('paste', (event) => {
      event.preventDefault();
      const digits = (event.clipboardData?.getData('text') || '').replace(/\D/g, '').slice(0, boxes.length);
      digits.split('').forEach((digit, offset) => {
        if (boxes[offset]) boxes[offset].value = digit;
      });
      boxes[Math.min(digits.length, boxes.length - 1)].focus();
    });
  });
}

function renderLock() {
  const configured = Boolean(state.lock?.configured);
  $('lock-wizard').hidden = configured;
  $('lock-profile').hidden = !configured;
  const badge = $('lock-state-badge');
  badge.textContent = configured ? 'Configured' : 'Not configured';
  badge.className = `badge ${configured ? 'tone-success' : 'tone-neutral'}`;

  if (!configured) {
    setWizardStep(1);
    return;
  }
  $('lock-username-value').textContent = state.lock.username || '—';
  $('lock-created').textContent = formatDateTime(state.lock.createdAt);
  $('lock-password-updated').textContent = formatDateTime(state.lock.passwordUpdatedAt);
  $('lock-pin-updated').textContent = formatDateTime(state.lock.pinUpdatedAt);
  $('lock-failures').textContent = String(state.lock.failedAttempts || 0);
}

function openLockForm(mode) {
  state.formMode = mode;
  const form = $('lock-form');
  form.hidden = false;
  $('lock-form-error').hidden = true;
  $('lock-current-password').value = '';
  $('lock-new-password').value = '';
  $('lock-new-password-2').value = '';
  $('lock-new-pin').value = '';
  $('lock-new-pin-2').value = '';
  $('lock-new-username').value = '';

  $('lock-new-password-fields').hidden = mode !== 'password';
  $('lock-new-pin-fields').hidden = mode !== 'pin';
  $('lock-new-username-field').hidden = mode !== 'username';

  const titles = {
    password: ['Change password', 'Enter your current password, then choose a new one.'],
    pin: ['Change PIN', 'Enter your current password, then choose a new PIN.'],
    username: ['Change username', 'Enter your current password, then choose a new username.'],
    remove: ['Remove local profile', 'Enter your current password to delete the local lock. High-risk overrides will be unavailable afterwards.'],
  };
  $('lock-form-title').textContent = titles[mode][0];
  $('lock-form-desc').textContent = titles[mode][1];
  $('lock-form-submit').textContent = mode === 'remove' ? 'Remove profile' : 'Save changes';
  $('lock-form-submit').className = mode === 'remove' ? 'btn btn-danger' : 'btn btn-primary';
  $('lock-current-password').focus();
}

async function submitLockForm() {
  const mode = state.formMode;
  const currentPassword = $('lock-current-password').value;
  const errorNode = $('lock-form-error');
  const fail = (message) => {
    errorNode.hidden = false;
    errorNode.textContent = message;
  };

  if (!currentPassword) {
    fail('Enter your current password.');
    return;
  }

  let response;
  if (mode === 'password') {
    const next = $('lock-new-password').value;
    if (next !== $('lock-new-password-2').value) {
      fail('The new passwords do not match.');
      return;
    }
    const rules = validatePasswordRules(next);
    if (!rules.ok) {
      fail(rules.message);
      return;
    }
    response = await changePassword({ currentPassword, newPassword: next });
    if (response.ok) toast('Password updated');
  } else if (mode === 'pin') {
    const pin = $('lock-new-pin').value.replace(/\D/g, '');
    if (pin !== $('lock-new-pin-2').value.replace(/\D/g, '')) {
      fail('The PINs do not match.');
      return;
    }
    const rules = validatePinRules(pin);
    if (!rules.ok) {
      fail(rules.message);
      return;
    }
    response = await changePin({ currentPassword, newPin: pin });
    if (response.ok) toast('PIN updated');
  } else if (mode === 'username') {
    const username = $('lock-new-username').value.trim();
    const rules = validateUsernameRules(username);
    if (!rules.ok) {
      fail(rules.message);
      return;
    }
    response = await changeUsername({ currentPassword, newUsername: username });
    if (response.ok) toast('Username updated');
  } else if (mode === 'remove') {
    const confirm = await openConfirm({
      title: 'Remove local protection lock?',
      text: 'You will be able to change protection settings without a password, and high-risk overrides will no longer require credentials.',
      requirePassword: false,
    });
    if (!confirm) return;
    response = await removeLock({ currentPassword });
    if (response.ok) toast('Local profile removed');
  }

  if (!response?.ok) {
    fail(response?.message || 'That password was not correct.');
    return;
  }
  $('lock-form').hidden = true;
  state.lock = await lockSummary();
  renderLock();
}

/* --------------------------------------------------------- confirm dialog */

function openConfirm({ title, text, requirePassword }) {
  return new Promise((resolve) => {
    const overlay = $('confirm-overlay');
    $('confirm-title').textContent = title;
    $('confirm-text').textContent = text;
    $('confirm-error').hidden = true;
    $('confirm-password-field').hidden = !requirePassword;
    $('confirm-password').value = '';
    overlay.hidden = false;

    const cleanup = (value) => {
      overlay.hidden = true;
      $('confirm-ok').removeEventListener('click', onOk);
      $('confirm-cancel').removeEventListener('click', onCancel);
      resolve(value);
    };
    const onOk = () => cleanup({ confirmed: true, password: $('confirm-password').value });
    const onCancel = () => cleanup(false);
    $('confirm-ok').addEventListener('click', onOk);
    $('confirm-cancel').addEventListener('click', onCancel);
  });
}

/* ---------------------------------------------------------------- settings */

function renderSettings() {
  const settings = state.settings;
  document.querySelectorAll('[data-setting]').forEach((button) => {
    button.setAttribute('aria-checked', String(Boolean(settings[button.dataset.setting])));
  });
  $('protection-switch').setAttribute('aria-checked', String(Boolean(settings.protectionEnabled)));
  $('retention-select').value = String(settings.retentionDays ?? 30);
  const pill = $('protection-pill');
  pill.className = `pill ${settings.protectionEnabled ? 'on' : 'off'}`;
  $('protection-pill-text').textContent = settings.protectionEnabled ? 'Protection ON' : 'Protection OFF';
}

async function patchSettings(patch) {
  const response = await send({ type: 'sb:setSettings', patch });
  if (response?.ok) {
    state.settings = response.settings;
    renderSettings();
  }
  return response;
}

async function toggleProtection(enabled) {
  if (await isLockConfigured()) {
    const answer = await openConfirm({
      title: enabled ? 'Turn protection on?' : 'Turn protection off?',
      text: 'Your local protection lock requires the password before this setting can change.',
      requirePassword: true,
    });
    if (!answer?.confirmed) {
      renderSettings();
      return;
    }
    const verdict = await verifyPassword(state.lock?.username || '', answer.password);
    if (!verdict.ok) {
      toast(verdict.message || 'Password not accepted');
      renderSettings();
      return;
    }
  }
  const response = await send({ type: 'sb:setProtection', enabled });
  if (response?.ok) {
    state.settings = response.settings;
    renderSettings();
    toast(enabled ? 'Protection enabled' : 'Protection disabled');
  }
}

/* ------------------------------------------------------- engine information */

async function renderEngine() {
  const response = await send({ type: 'sb:health' });
  const online = Boolean(response?.online);
  const info = response?.info || null;
  state.health = { online, info };

  $('engine-badge').textContent = online ? 'Connected' : 'Offline';
  $('engine-badge').className = `badge ${online ? 'tone-success' : 'tone-danger'}`;
  $('engine-online').innerHTML = online
    ? '<span style="color: oklch(var(--success))">Connected to native host</span>'
    : '<span style="color: oklch(var(--destructive))">Not connected — analysis unavailable</span>';
  $('engine-version').textContent = info?.engine_version || '—';
  $('engine-scorer').textContent = info?.scorer_version ? `indicator index v${info.scorer_version}` : '—';
  $('engine-features').textContent = info?.feature_count != null ? String(info.feature_count) : '—';
  $('engine-blocklist').textContent = info?.lists?.blocklist_entries != null
    ? `${info.lists.blocklist_entries} blocked · ${info.lists.allowlist_entries} allowed`
    : String(response?.blocklistSize ?? '—');

  const model = info?.model;
  $('model-state').innerHTML = model?.available
    ? '<span style="color: oklch(var(--success))">Loaded and integrity-verified</span>'
    : '<span style="color: oklch(var(--warning))">Unavailable — heuristics only</span>';
  $('model-version').textContent = model?.version || '—';
  $('model-algorithm').textContent = model?.algorithm || '—';
  $('model-trained').textContent = model?.trained_at ? formatDateTime(model.trained_at) : '—';
  const metrics = await getModelMetrics();
  $('model-accuracy').textContent = metrics?.accuracy != null
    ? `${(metrics.accuracy * 100).toFixed(2)}% on synthetic test split`
    : '—';
  if (metrics?.caveat) $('model-caveat').textContent = metrics.caveat;
}

async function getModelMetrics() {
  // Metrics are bundled with the model metadata and reported by the engine.
  const info = state.health?.info;
  if (info?.model?.metrics) return info.model.metrics;
  return null;
}

/* -------------------------------------------------------------------- data */

async function exportLogs() {
  const events = state.events.map((event) => ({
    date: event.date,
    time: event.time,
    domain: event.domain,
    level: event.level,
    label: event.label,
    score: event.score,
    action: event.action,
    eventType: event.eventType,
    reason: event.reason,
    detectionSource: event.detectionSource,
    modelVersion: event.modelVersion,
    engineVersion: event.engineVersion,
    redactedUrl: event.redactedUrl || redactForStorage(event.domain ? `https://${event.domain}` : ''),
  }));
  const payload = {
    exportedAt: new Date().toISOString(),
    application: 'SecureBrowse',
    note: 'Sanitised export: query strings, fragments, page text and credentials are never stored.',
    count: events.length,
    events,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const stamp = new Date().toISOString().slice(0, 10);
  await chrome.downloads.download({ url, filename: `securebrowse-logs-${stamp}.json`, saveAs: true });
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  toast('Sanitised export prepared');
}

/* -------------------------------------------------------------------- wire */

function wire() {
  $('back-button').addEventListener('click', () => window.close());

  // Wizard
  $('wizard-next-1').addEventListener('click', () => {
    const username = $('wizard-username').value.trim();
    const rules = validateUsernameRules(username);
    if (!rules.ok) {
      setBanner($('wizard-error'), 'error', rules.message);
      return;
    }
    $('wizard-error').hidden = true;
    state.wizard.username = username;
    setWizardStep(2);
    $('wizard-password').focus();
  });
  $('wizard-back-2').addEventListener('click', () => setWizardStep(1));
  $('wizard-next-2').addEventListener('click', () => {
    const password = $('wizard-password').value;
    if (password !== $('wizard-password-2').value) {
      setBanner($('wizard-error'), 'error', 'The passwords do not match.');
      return;
    }
    const rules = validatePasswordRules(password);
    if (!rules.ok) {
      setBanner($('wizard-error'), 'error', rules.message);
      return;
    }
    $('wizard-error').hidden = true;
    state.wizard.password = password;
    setWizardStep(3);
    document.querySelector('#pin-inputs .pin-input')?.focus();
  });
  $('wizard-back-3').addEventListener('click', () => setWizardStep(2));
  $('wizard-create').addEventListener('click', async () => {
    const pin = readPinBoxes();
    const confirmPin = $('wizard-pin-2').value.replace(/\D/g, '');
    if (pin !== confirmPin) {
      setBanner($('wizard-error'), 'error', 'The PINs do not match.');
      return;
    }
    const rules = validatePinRules(pin);
    if (!rules.ok) {
      setBanner($('wizard-error'), 'error', rules.message);
      return;
    }
    $('wizard-create').disabled = true;
    const response = await createLock({
      username: state.wizard.username,
      password: state.wizard.password,
      pin,
    });
    $('wizard-create').disabled = false;
    if (!response.ok) {
      setBanner($('wizard-error'), 'error', response.message || 'Could not create the profile.');
      return;
    }
    $('wizard-error').hidden = true;
    $('wizard-password').value = '';
    $('wizard-password-2').value = '';
    $('wizard-pin-2').value = '';
    document.querySelectorAll('#pin-inputs .pin-input').forEach((input) => {
      input.value = '';
    });
    state.wizard = { username: '', password: '' };
    state.lock = await lockSummary();
    renderLock();
    toast('Local protection lock created');
  });

  // Profile actions
  document.querySelectorAll('[data-open-form]').forEach((button) => {
    button.addEventListener('click', () => openLockForm(button.dataset.openForm));
  });
  $('lock-form-cancel').addEventListener('click', () => {
    $('lock-form').hidden = true;
  });
  $('lock-form-submit').addEventListener('click', submitLockForm);

  // Settings
  document.querySelectorAll('[data-setting]').forEach((button) => {
    button.addEventListener('click', async () => {
      const key = button.dataset.setting;
      const next = !state.settings[key];
      await patchSettings({ [key]: next });
    });
  });
  $('protection-switch').addEventListener('click', () => {
    toggleProtection(!state.settings.protectionEnabled);
  });
  $('retention-select').addEventListener('change', (event) => {
    patchSettings({ retentionDays: Number(event.target.value) }).then(() => toast('Retention updated'));
  });

  $('reload-engine').addEventListener('click', async () => {
    const response = await send({ type: 'sb:engineReload' });
    await renderEngine();
    toast(response?.online ? 'Engine reloaded' : 'Engine is not reachable');
  });

  // Data
  $('export-logs').addEventListener('click', exportLogs);
  $('clear-logs').addEventListener('click', async () => {
    const answer = await openConfirm({
      title: 'Clear the security log?',
      text: 'All locally stored security events will be deleted. Settings and your local lock are kept.',
      requirePassword: false,
    });
    if (!answer?.confirmed) return;
    state.events = await clearEvents();
    renderHistory();
    toast('Security log cleared');
  });
  $('clear-cache').addEventListener('click', async () => {
    await clearCache();
    await send({ type: 'sb:clearCache' });
    toast('Scan cache cleared');
  });
  $('wipe-all').addEventListener('click', async () => {
    const configured = Boolean(state.lock?.configured);
    const answer = await openConfirm({
      title: 'Delete all local data?',
      text: 'This removes settings, security events and the local protection lock from this browser profile. It cannot be undone.',
      requirePassword: configured,
    });
    if (!answer?.confirmed) return;
    if (configured) {
      const verdict = await verifyPassword(state.lock.username, answer.password);
      if (!verdict.ok) {
        toast(verdict.message || 'Password not accepted');
        return;
      }
    }
    await wipeAllLocalData();
    toast('All local data deleted');
    setTimeout(() => window.location.reload(), 900);
  });
}

/* -------------------------------------------------------------------- main */

async function main() {
  wirePinBoxes();
  wire();

  state.settings = await getSettings();
  state.lock = await lockSummary();
  state.events = await getEvents();

  renderSettings();
  renderLock();
  renderHistory();
  await renderHero();
  await renderEngine();

  if (window.location.hash === '#lock') {
    $('lock').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // Refresh when the service worker reports a new tab result.
  chrome.runtime.onMessage.addListener((message) => {
    if (message?.channel === 'sb:tab') {
      renderHero();
      getEvents().then((events) => {
        state.events = events;
        renderHistory();
      });
    }
    if (message?.channel === 'sb:settings' && message.settings) {
      state.settings = message.settings;
      renderSettings();
    }
  });
}

main().catch((error) => {
  console.error('[SecureBrowse] details init failed', error);
  document.querySelector('.layout').innerHTML =
    `<div class="banner banner-danger" style="grid-column: 1/-1">SecureBrowse could not load this page: ${esc(error?.message || 'unknown error')}</div>`;
});
