/**
 * SecureBrowse — warning page controller.
 *
 * Three clear actions: go back to the previous safe page, continue anyway
 * (authenticated, one time only), or open the SecureBrowse dashboard.
 *
 * A confirmed local blocklist hit is final: the Continue button stays visible
 * but disabled, and the service worker refuses an override even if the page is
 * bypassed. No credentials are ever written to the security log.
 */

import { LEVEL } from '../lib/constants.js';
import { isLockConfigured, verifyCredentials } from '../lib/lock.js';
import { initTheme } from '../lib/theme.js';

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

/* ------------------------------------------------------------------ render */

function renderExpired() {
  $('warning-card').innerHTML = `
    <div class="warning-content">
      <div class="banner banner-info">
        <svg width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-alert"/></svg>
        <span>This warning has expired. The original detection details are no longer held in memory — SecureBrowse keeps only a redacted log entry.</span>
      </div>
      <div class="actions">
        <button class="btn btn-primary" type="button" id="w-expired-back">Back to Search Page</button>
      </div>
    </div>`;
  document.querySelector('#w-expired-back').addEventListener('click', goBackToSafety);
}

function render() {
  const result = state.payload?.result;
  if (!result) {
    renderExpired();
    return;
  }

  const blocklisted = Boolean(result.blocklist?.matched && result.blocklist?.kind === 'block');
  const confirmedThreat = Boolean(result.threat_intel?.matched);
  const finalBlock = blocklisted || confirmedThreat;
  const url = state.payload.url || result.url || '';
  const threatDetail = confirmedThreat
    ? `${result.threat_intel.indicator} (${result.threat_intel.source_name || result.threat_intel.source || 'public feed'})`
    : null;

  $('w-domain').textContent = result.display_host || result.domain || url.replace(/^https?:\/\//, '');
  $('w-level').textContent = finalBlock ? 'Blocked' : result.label || 'High Risk';
  $('w-score').textContent = String(Math.round(Number(result.score) || 0));
  $('w-blocked').textContent = finalBlock ? 'Match' : 'No match';
  $('w-blocked').style.color = finalBlock
    ? 'oklch(var(--destructive))'
    : 'oklch(var(--muted-foreground))';

  const reasons = (result.explanation?.reasons || []).filter((reason) => reason.tone !== 'info');
  $('w-reasons').innerHTML = reasons.length
    ? reasons.slice(0, 8).map((reason) => `
        <li><span class="reason-bullet"></span><span><strong>${esc(reason.label)}</strong> — ${esc(reason.detail)}</span></li>`).join('')
    : '<li><span class="reason-bullet"></span><span>Multiple weighted indicators triggered a high-risk result.</span></li>';

  const signals = result.explanation?.signals || [];
  $('w-evidence').innerHTML = signals.length
    ? signals.map((signal) => `<li><span class="reason-bullet" style="background-color: oklch(var(--accent))"></span><span><strong>${esc(signal.label)}</strong> — ${esc(signal.detail)}</span></li>`).join('')
    : '<li><span class="reason-bullet"></span><span>No supporting evidence was returned.</span></li>';

  $('w-why').textContent = result.explanation?.why_blocked
    || 'The local analysis weighted several high-severity indicators as a likely phishing attempt.';
  $('w-recommendation').textContent = result.explanation?.recommendation || '';

  const ml = result.ml || {};
  $('w-metadata').innerHTML = `
    <div class="kv"><span class="k">Connection</span><span class="v">${result.scheme === 'https' ? 'Encrypted (HTTPS) — certificate not verified' : 'Not encrypted (HTTP)'}</span></div>
    <div class="kv"><span class="k">Website risk</span><span class="v">${esc(finalBlock ? 'Blocked' : result.label || 'High Risk')}</span></div>
    <div class="kv"><span class="k">Threat intelligence</span><span class="v">${threatDetail ? `confirmed: ${esc(threatDetail)}${result.threat_intel.stale ? ' (stale dataset)' : ''}` : 'no feed match'}</span></div>
    <div class="kv"><span class="k">Model</span><span class="v">${ml.available ? `${esc(ml.label)} · ${Number(ml.probability_phishing ?? 0).toFixed(3)}` : 'unavailable'}</span></div>
    <div class="kv"><span class="k">Engine</span><span class="v">v${esc(result.engine?.version || '—')}</span></div>
    <div class="kv"><span class="k">Scan time</span><span class="v">${result.engine?.timing_ms ?? '—'} ms</span></div>
    <div class="kv"><span class="k">Detected</span><span class="v">${new Date().toLocaleTimeString()}</span></div>`;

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
  const note = $('w-continue-note');
  if (finalBlock) {
    continueButton.disabled = true;
    note.textContent = confirmedThreat
      ? `This address matches a confirmed threat indicator (${threatDetail}). Confirmed threat-intelligence matches cannot be overridden.`
      : `This address matches your local blocklist (${result.blocklist?.entry || 'confirmed entry'}). Confirmed blocklist threats cannot be overridden.`;
    $('w-lock-notice').innerHTML = confirmedThreat
      ? `
      <div class="banner banner-danger">
        <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-shield-alert"/></svg>
        <span>This address matches <strong>confirmed threat intelligence</strong> (“${esc(result.threat_intel?.indicator || '')}”). SecureBrowse has installed a Chrome blocking rule. Confirmed threats cannot be overridden with credentials.</span>
      </div>`
      : `
      <div class="banner banner-danger">
        <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-shield-alert"/></svg>
        <span>This address matches your <strong>local blocklist</strong> (“${esc(result.blocklist?.entry || '')}”). Confirmed threats cannot be overridden with credentials.</span>
      </div>`;
  } else if (!state.lockConfigured) {
    continueButton.disabled = true;
    note.textContent = 'Create a local account in SecureBrowse → Local Account & Security to enable an authenticated one-time override.';
    $('w-lock-notice').innerHTML = `
      <div class="banner banner-warning">
        <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:0 0 auto;margin-top:1px"><use href="#i-lock"/></svg>
        <span>No local account is configured, so this warning cannot be overridden.</span>
      </div>`;
  } else {
    continueButton.disabled = false;
    note.textContent = 'An override is one-time and is never added to an allowlist.';
  }

  $('w-time').textContent = `Flagged ${new Date().toLocaleString()} · SecureBrowse ${result.engine?.version || '1.0.0'}`;
  $('w-details-panel').hidden = true;
}

/* ----------------------------------------------------------------- actions */

async function goBackToSafety() {
  const response = await send({ type: 'sb:backToSafety', token });
  if (response?.ok && response.navigated) return;
  // No previous safe page: land in the dashboard rather than the flagged site.
  await send({ type: 'sb:openDashboard', section: 'overview' });
}

async function openDashboard() {
  await send({ type: 'sb:openDashboard', section: 'overview' });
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
  const secretKey = $('w-secret').value;

  if (!username || !password || !secretKey) {
    fail('Enter your local username, password and secret key.');
    return;
  }
  if (!$('w-ack').checked) {
    fail('You must acknowledge the risk before continuing.');
    return;
  }

  state.submitting = true;
  $('w-submit').disabled = true;
  $('w-submit').textContent = 'Verifying…';

  const verdict = await verifyCredentials({ username, password, secretKey });

  if (!verdict.ok) {
    state.submitting = false;
    $('w-submit').disabled = false;
    $('w-submit').textContent = 'Unlock and continue once';
    fail(verdict.message || 'Those credentials were not accepted.');
    $('w-password').value = '';
    $('w-secret').value = '';
    // Record the denied attempt without any credential material.
    await send({ type: 'sb:overrideDenied', token });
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

function openOverrideForm() {
  if (!state.lockConfigured || $('w-continue').disabled) return;
  $('w-override-form').hidden = false;
  $('w-continue').hidden = true;
  $('w-username').focus();
  $('w-override-form').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/* -------------------------------------------------------------------- wire */

function wireReveals() {
  document.querySelectorAll('[data-reveal]').forEach((button) => {
    button.addEventListener('click', () => {
      const input = $(button.dataset.reveal);
      if (!input) return;
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      button.textContent = show ? 'Hide' : 'Show';
    });
  });
}

function wire() {
  wireReveals();
  $('w-back').addEventListener('click', goBackToSafety);
  $('w-continue').addEventListener('click', openOverrideForm);
  $('w-dashboard').addEventListener('click', openDashboard);
  $('w-details').addEventListener('click', () => {
    const panel = $('w-details-panel');
    panel.hidden = !panel.hidden;
    if (!panel.hidden) panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  });
  $('w-cancel').addEventListener('click', () => {
    $('w-override-form').hidden = true;
    $('w-continue').hidden = false;
    $('w-password').value = '';
    $('w-secret').value = '';
    $('w-error').hidden = true;
  });
  $('w-override-form').addEventListener('submit', submitOverride);
  $('w-error').hidden = true;

  // Escape always means "go back", never "continue".
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') goBackToSafety();
  });
}

async function main() {
  await initTheme();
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
  if (
    state.payload?.result?.level !== LEVEL.HIGH &&
    state.payload?.result?.level !== LEVEL.BLOCKED &&
    !state.payload?.result?.blocklist?.matched &&
    !state.payload?.result?.threat_intel?.matched
  ) {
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
