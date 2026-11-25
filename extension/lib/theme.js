/**
 * SecureBrowse — theme controller.
 *
 * One preference, stored inside the existing settings record in
 * chrome.storage.local, applied to the <html data-theme> attribute on every
 * extension page. There is no automatic or time-based switching.
 */

import { DEFAULT_SETTINGS, KEYS } from './constants.js';

export const THEMES = Object.freeze(['light', 'dark']);

function normalize(theme) {
  return THEMES.includes(theme) ? theme : DEFAULT_SETTINGS.theme;
}

export function applyTheme(theme) {
  const next = normalize(theme);
  document.documentElement.dataset.theme = next;
  return next;
}

export async function getStoredTheme() {
  try {
    const result = await chrome.storage.local.get(KEYS.SETTINGS);
    return normalize(result?.[KEYS.SETTINGS]?.theme);
  } catch {
    return DEFAULT_SETTINGS.theme;
  }
}

export async function initTheme() {
  const theme = applyTheme(await getStoredTheme());
  if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local' || !changes[KEYS.SETTINGS]) return;
      applyTheme(changes[KEYS.SETTINGS].newValue?.theme);
    });
  }
  return theme;
}

export async function saveTheme(theme) {
  const next = applyTheme(theme);
  const result = await chrome.storage.local.get(KEYS.SETTINGS);
  const stored = result?.[KEYS.SETTINGS];
  const settings = { ...DEFAULT_SETTINGS, ...(stored && typeof stored === 'object' ? stored : {}) };
  await chrome.storage.local.set({ [KEYS.SETTINGS]: { ...settings, theme: next } });
  return next;
}

export function currentTheme() {
  return normalize(document.documentElement.dataset.theme);
}
