/**
 * SecureBrowse — warning page controller.
 *
 * A confirmed local blocklist hit is final: no override control is rendered at
 * all. For ordinary high-risk results the only way forward is the local
 * protection lock — username, password AND PIN — plus an explicit
 * acknowledgement. The override is one-time and is not added to any allowlist.
 */

import { LEVEL } from '../lib/constants.js';
import { isLockConfigured, verifyCredentials } from '../lib/lock.js';

const $ = (id) => document.getElementById(id);

const params = new URLSearchParams(window.location.search);
const token = params.get('t');

const state = {
  payload: null,
  lockConfigured: false,
  submitting: false,
};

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
  }, 3200);
}

function readPin() {
  return Array.from(document.querySelectorAll('#w-pin-inputs .pin-input'))
    .map((input) => input.value.replace(/\D/g, ''))
    .join('');
}

function wirePinBoxes() {
  const boxes = Array.from(document.querySelectorAll('#w-pin-inputs .pin-input'));
  boxes.forEach((box, index) => {
    box.addEventListener('input', () => {
      box.value = box.value.replace(/\D/g, '').slice(0, 1);
      if (box.value && index < boxes.length - 1) boxes[index + 1].focus();
    });
    box.addEventListener('keydown', (event) => {
      if (event.key === 'Backspace' && !box.value && index > 0) boxes[index - 1].focus();
      if (event.key === 'ArrowRight' && index < boxes.length - 1) boxes[index + 1].focus();
      if (event.key === 'ArrowLeft' && index > 0) boxes[index - 1].focus();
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

function renderExpired() {
  $('warning-card').innerHTML = `
    <div class="warning-content">
      <div class="banner banner-info">
        <svg width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-alert"/></svg>
        <span>This warning has expired. The original detection details are no longer held in memory — SecureBrowse keeps only a redacted log entry.</span>
      </div>
      <div class="actions">
        <button class="btn btn-primary" type="button" id="w-expired-back">Back to safety</button>
      </div>
    </div>`;
  $('w-expired-back').addEventListener('click', () => {
    chrome.tabs.getCurrent((tab) => {
      if (tab?.id != null) chrome.tabs.remove(tab.id);
      else window.close();
    });
  });
}

function render() {
  const result = state.payload?.result;
  if (!result) {
    renderExpired();
    return;
  }

  const blocklisted = Boolean(result.blocklist?.matched && result.blocklist?.kind === 'block');
  const url = state.payload.url || result.url || '';

  $('w-domain').textContent = result.display_host || result.domain || url.replace(/^https?:\/\//, '');
  $('w-level').textContent = result.label || 'High Risk';
  $('w-score').textContent = String(Math.round(Number(result.score) || 0));
  $('w-blocked').textContent = blocklisted ? 'Match' : 'No match';
  $('w-blocked').style.color = blocklisted ? 'oklch(var(--destructive))' : 'oklch(var(--muted-foreground))';

  const reasons = result.explanation?.reasons || [];
  $('w-reasons').innerHTML = reasons.length
    ? reasons.slice(0, 8).map((reason) => `
        <li><span class="reason-bullet"></span><span><strong>${esc(reason.label)}</strong> — ${esc(reason.detail)}</span></li>`).join('')
    : '<li><span class="reason-bullet"></span><span>Multiple weighted indicators triggered a high-risk result.</span></li>';

  const signals = result.explanation?.signals || [];
  $('w-evidence').innerHTML = signals.length
    ? signals.map((signal) => `<li><span class="reason-bullet" style="background-color: oklch(var(--accent))"></span><span><strong>${esc(signal.label)}</strong> — ${esc(signal.detail)}</span></li>`).join('')
    : '<li><span class="reason-bullet"></span><span>No supporting evidence was returned.</span></li>';

  $('w-why').textContent =
    result.explanation?.why_blocked ||
    'The local analysis weighted several high-severity indicators as a likely phishing attempt.';
  $('w-recommendation').textContent = result.explanation?.recommendation || '';

  const ml = result.ml || {};
  $('w-metadata').innerHTML = `
    <div class="kv"><span class="k">Model</span><span class="v">${ml.available ? `${esc(ml.label)} · ${Number(ml.probability_phishing ?? 0).toFixed(3)}` : 'unavailable'}</span></div>
    <div class="kv"><span class="k">Engine</span><span class="v">v${esc(result.engine?.version || '—')}</span></div>
    <div class="kv"><span class="k">Scan time</span><span class="v">${result.engine?.timing_ms ?? '—'} ms</span></div>
    <div class="kv"><span class="k">Detected</span><span class="v">${new Date().toLocaleTimeString()}</span></div>
  `;

  const candidates = result.explanation?.official_candidates || [];
  $('w-official').innerHTML = candidates.length
    ? `<p class="label" style="margin-top: 14px">Possible official website</p>
       <p class="hint" style="margin-top: 4px">${esc(candidates[0].reason)}</p>
       <a class="btn btn-outline btn-sm" style="margin-top: 8px" href="${esc(candidates[0].url)}" target="_blank" rel="noopener noreferrer">
         <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><use href="#i-external"/></svg>
         ${esc(candidates[0].domain)}
       </a>
       <p class="hint" style="margin-top: 6px; font-size: 10px">Unverified candidate from the bundled brand list — not a confirmed destination.</p>`
    : '';

  const continueButton = $('w-continue');
  if (blocklisted) {
    // Hard stop: no override path exists for a confirmed blocklist entry.
    continueButton.disabled = true;
    continueButton.style.display = 'none';
    $('w-lock-notice').innerHTML = `
      <div class="banner banner-danger">
        <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-shield-alert"/></svg>
        <span>This address matches your <strong>local blocklist</strong> (“${esc(result.blocklist?.entry || '')}”). Confirmed blocklist threats cannot be overridden.</span>
      </div>`;
  } else if (!state.lockConfigured) {
    continueButton.disabled = false;
    $('w-lock-notice').innerHTML = `
      <div class="banner banner-warning">
        <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-lock"/></svg>
        <span>No local protection lock is configured, so this warning cannot be overridden. Create a username, password and PIN in <strong>Full Details → Local protection lock</strong> first.</span>
      </div>`;
    continueButton.disabled = true;
  }

  $('w-time').textContent = `Flagged ${new Date().toLocaleString()} · SecureBrowse ${result.engine?.version || '1.0.0'}`;
  $('w-details-panel').hidden = true;
}

async function goBackToSafety() {
  const response = await send({ type: 'sb:backToSafety', token });
  if (!response?.ok || !response.navigated) {
    window.location.href = 'about:blank';
  }
}

async function submitOverride(event) {
  event.preventDefault();
  if (state.submitting) return;

  const errorNode = $('w-error');
  const fail = (message) => {
    errorNode.hidden = false;
    errorNode.textContent = message;
  };

  const username = $('w-username').value.trim();
  const password = $('w-password').value;
  const pin = readPin();

  if (!username || !password || !pin) {
    fail('Enter your local username, password and PIN.');
    return;
  }
  if (!$('w-ack').checked) {
    fail('You must acknowledge the risk before continuing.');
    return;
  }

  state.submitting = true;
  $('w-submit').disabled = true;
  $('w-submit').textContent = 'Verifying…';

  const verdict = await verifyCredentials({ username, password, pin });

  if (!verdict.ok) {
    state.submitting = false;
    $('w-submit').disabled = false;
    $('w-submit').textContent = 'Unlock and continue once';
    fail(verdict.message || 'Those credentials were not accepted.');
    $('w-password').value = '';
    document.querySelectorAll('#w-pin-inputs .pin-input').forEach((input) => {
      input.value = '';
    });
    return;
  }

  const response = await send({ type: 'sb:grantOverride', token });
  if (!response?.ok) {
    state.submitting = false;
    $('w-submit').disabled = false;
    $('w-submit').textContent = 'Unlock and continue once';
    fail(response?.message || 'The override could not be granted.');
    return;
  }
  toast('Override granted for this visit only.');
}

async function openOverrideForm() {
  if (!state.lockConfigured) return;
  $('w-override-form').hidden = false;
  $('w-continue').hidden = true;
  $('w-username').focus();
  $('w-override-form').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function wire() {
  wirePinBoxes();
  $('w-back').addEventListener('click', goBackToSafety);
  $('w-continue').addEventListener('click', openOverrideForm);
  $('w-details').addEventListener('click', () => {
    const panel = $('w-details-panel');
    panel.hidden = !panel.hidden;
    if (!panel.hidden) panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  });
  $('w-cancel').addEventListener('click', () => {
    $('w-override-form').hidden = true;
    $('w-continue').hidden = false;
  });
  $('w-override-form').addEventListener('submit', submitOverride);
  $('w-error').hidden = true;

  // Escape always means "go back", never "continue".
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') goBackToSafety();
  });
}

async function main() {
  wire();
  state.lockConfigured = await isLockConfigured();

  if (!token) {
    renderExpired();
    return;
  }

  const response = await send({ type: 'sb:getWarning', token });
  if (!response?.ok) {
    renderExpired();
    return;
  }
  state.payload = response.payload;
  if (state.payload?.result?.level !== LEVEL.HIGH && !state.payload?.result?.blocklist?.matched) {
    // Defensive: only ever warn about genuinely flagged destinations.
    renderExpired();
    return;
  }
  render();
}

main().catch((error) => {
  console.error('[SecureBrowse] warning init failed', error);
  renderExpired();
});
