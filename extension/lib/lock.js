/**
 * SecureBrowse — Local Account & Security.
 *
 * This is a device-local application account, not a cloud account and not a
 * replacement for operating-system security. Nothing leaves the device.
 *
 * Security properties
 * -------------------
 *  - The password and the secret key are never stored. Only a PBKDF2-SHA256
 *    verifier of each secret with its own 16-byte random salt is persisted.
 *  - Password AND secret key are required to override a high-risk warning.
 *  - Verification uses a constant-time comparison.
 *  - Failed attempts are counted locally and escalate to a cooldown.
 *  - Changing a credential requires the current password first.
 *  - Turning protection off never touches this record.
 */

import { getLockRecord, saveLockRecord, clearLockRecord } from './storage.js';

const PASSWORD_ITERATIONS = 310000;
const SECRET_ITERATIONS = 310000;
const PASSWORD_MIN = 8;
const SECRET_MIN = 8;
const MAX_ATTEMPTS = 5;
const BASE_COOLDOWN_MS = 60 * 1000;
const MAX_COOLDOWN_MS = 5 * 60 * 1000;

const subtle = globalThis.crypto?.subtle;

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

function toBase64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(text) {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function derive(secret, saltB64, iterations) {
  if (!subtle) throw new Error('WebCrypto is unavailable in this context.');
  const salt = fromBase64(saltB64);
  const keyMaterial = await subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    keyMaterial,
    256,
  );
  return toBase64(new Uint8Array(bits));
}

/** Length-independent, constant-time string comparison. */
function timingSafeEqual(a, b) {
  const left = String(a ?? '');
  const right = String(b ?? '');
  let mismatch = left.length === right.length ? 0 : 1;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    mismatch |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
  }
  return mismatch === 0;
}

export function validatePasswordRules(password) {
  const value = String(password ?? '');
  if (value.length < PASSWORD_MIN) {
    return { ok: false, message: `Use at least ${PASSWORD_MIN} characters.` };
  }
  if (value.length > 256) return { ok: false, message: 'That password is too long.' };
  if (!/[a-zA-Z]/.test(value) || !/[0-9]/.test(value)) {
    return { ok: false, message: 'Include at least one letter and one number.' };
  }
  return { ok: true };
}

export function validateSecretKeyRules(secretKey) {
  const value = String(secretKey ?? '');
  if (value.length < SECRET_MIN) {
    return { ok: false, message: `Use at least ${SECRET_MIN} characters.` };
  }
  if (value.length > 256) return { ok: false, message: 'That secret key is too long.' };
  if (/\s/.test(value)) return { ok: false, message: 'The secret key cannot contain spaces.' };
  return { ok: true };
}

export function validateUsernameRules(username) {
  const value = String(username ?? '').trim();
  if (value.length < 3) return { ok: false, message: 'Use at least 3 characters.' };
  if (value.length > 32) return { ok: false, message: 'Use at most 32 characters.' };
  if (!/^[A-Za-z0-9._-]+$/.test(value)) {
    return { ok: false, message: 'Letters, numbers, dot, dash and underscore only.' };
  }
  return { ok: true };
}

export async function isLockConfigured() {
  const record = await getLockRecord();
  return Boolean(record && record.passwordHash && (record.secretHash || record.pinHash) && record.username);
}

export async function lockSummary() {
  const record = await getLockRecord();
  if (!record) return { configured: false };
  return {
    configured: Boolean(record.passwordHash && (record.secretHash || record.pinHash) && record.username),
    username: record.username || '',
    createdAt: record.createdAt || null,
    updatedAt: record.updatedAt || null,
    passwordUpdatedAt: record.passwordUpdatedAt || record.createdAt || null,
    secretUpdatedAt: record.secretUpdatedAt || record.pinUpdatedAt || record.createdAt || null,
    lockedUntil: record.lockedUntil || 0,
    failedAttempts: record.failedAttempts || 0,
    cooldownActive: (record.lockedUntil || 0) > Date.now(),
  };
}

/** Create the local account: username, password and secret key. */
export async function createLock({ username, password, secretKey }) {
  const existing = await getLockRecord();
  if (existing?.passwordHash) {
    return { ok: false, message: 'A local account already exists on this device.' };
  }
  const userCheck = validateUsernameRules(username);
  if (!userCheck.ok) return userCheck;
  const passCheck = validatePasswordRules(password);
  if (!passCheck.ok) return passCheck;
  const secretCheck = validateSecretKeyRules(secretKey);
  if (!secretCheck.ok) return secretCheck;
  if (password === secretKey) {
    return { ok: false, message: 'The secret key must differ from the password.' };
  }

  const passwordSalt = toBase64(randomBytes(16));
  const secretSalt = toBase64(randomBytes(16));
  const now = new Date().toISOString();
  const record = {
    version: 2,
    username: String(username).trim(),
    passwordSalt,
    passwordIterations: PASSWORD_ITERATIONS,
    passwordHash: await derive(password, passwordSalt, PASSWORD_ITERATIONS),
    secretSalt,
    secretIterations: SECRET_ITERATIONS,
    secretHash: await derive(secretKey, secretSalt, SECRET_ITERATIONS),
    createdAt: now,
    updatedAt: now,
    passwordUpdatedAt: now,
    secretUpdatedAt: now,
    failedAttempts: 0,
    lockedUntil: 0,
  };
  await saveLockRecord(record);
  return { ok: true, record: await lockSummary() };
}

function cooldownFor(attempts) {
  if (attempts < MAX_ATTEMPTS) return 0;
  const over = attempts - MAX_ATTEMPTS;
  return Math.min(BASE_COOLDOWN_MS * 2 ** over, MAX_COOLDOWN_MS);
}

async function registerFailure(record) {
  const failedAttempts = (record.failedAttempts || 0) + 1;
  const lockedUntil = Date.now() + cooldownFor(failedAttempts);
  await saveLockRecord({ ...record, failedAttempts, lockedUntil });
  return {
    ok: false,
    message:
      cooldownFor(failedAttempts) > 0
        ? 'Too many failed attempts. Try again in a moment.'
        : 'Those credentials were not correct.',
    cooldownMs: cooldownFor(failedAttempts),
    failedAttempts,
  };
}

async function resetFailures(record) {
  if ((record.failedAttempts || 0) === 0 && !(record.lockedUntil || 0)) return;
  await saveLockRecord({ ...record, failedAttempts: 0, lockedUntil: 0 });
}

async function checkPasswordAgainst(record, password) {
  const derived = await derive(password, record.passwordSalt, record.passwordIterations);
  return timingSafeEqual(derived, record.passwordHash);
}

async function checkSecretAgainst(record, secretKey) {
  // Records created before the secret key existed stored a numeric PIN with
  // the same verifier shape; they remain verifiable after an upgrade.
  const salt = record.secretSalt || record.pinSalt;
  const iterations = record.secretIterations || record.pinIterations;
  if (!salt || !iterations) return false;
  const derived = await derive(secretKey, salt, iterations);
  return timingSafeEqual(derived, record.secretHash || record.pinHash);
}

/** Verify username + password only (used for changing settings). */
export async function verifyPassword(username, password) {
  const record = await getLockRecord();
  if (!record?.passwordHash) return { ok: false, message: 'No local account is configured.' };
  if ((record.lockedUntil || 0) > Date.now()) {
    const seconds = Math.ceil((record.lockedUntil - Date.now()) / 1000);
    return { ok: false, message: `Locked. Try again in ${seconds}s.`, cooldownMs: record.lockedUntil - Date.now() };
  }
  const userOk = timingSafeEqual(String(username || '').trim().toLowerCase(), record.username.toLowerCase());
  const passOk = await checkPasswordAgainst(record, password);
  if (!userOk || !passOk) return registerFailure(record);
  await resetFailures(record);
  return { ok: true };
}

/**
 * Verify BOTH the password and the secret key — required to override a
 * high-risk warning. A wrong username, password or secret key never
 * authorises anything.
 */
export async function verifyCredentials({ username, password, secretKey }) {
  const record = await getLockRecord();
  if (!record?.passwordHash || !(record.secretHash || record.pinHash)) {
    return { ok: false, message: 'No local account is configured yet.', unconfigured: true };
  }
  if ((record.lockedUntil || 0) > Date.now()) {
    const seconds = Math.ceil((record.lockedUntil - Date.now()) / 1000);
    return { ok: false, message: `Locked. Try again in ${seconds}s.`, cooldownMs: record.lockedUntil - Date.now() };
  }
  const userOk = timingSafeEqual(
    String(username || '').trim().toLowerCase(),
    record.username.toLowerCase(),
  );
  const passOk = await checkPasswordAgainst(record, password);
  const secretOk = await checkSecretAgainst(record, secretKey);
  if (!userOk || !passOk || !secretOk) {
    // Deliberately identical failure for every field: no oracle for attackers.
    return registerFailure(record);
  }
  await resetFailures(record);
  return { ok: true };
}

/** Change the password; the current password must be supplied. */
export async function changePassword({ currentPassword, newPassword }) {
  const record = await getLockRecord();
  if (!record?.passwordHash) return { ok: false, message: 'No local account is configured.' };
  if ((record.lockedUntil || 0) > Date.now()) {
    return { ok: false, message: 'Locked. Try again shortly.' };
  }
  if (!(await checkPasswordAgainst(record, currentPassword))) {
    return registerFailure(record);
  }
  const check = validatePasswordRules(newPassword);
  if (!check.ok) return check;
  if (await checkPasswordAgainst(record, newPassword)) {
    return { ok: false, message: 'The new password must differ from the current one.' };
  }
  const passwordSalt = toBase64(randomBytes(16));
  const now = new Date().toISOString();
  const next = {
    ...record,
    passwordSalt,
    passwordIterations: PASSWORD_ITERATIONS,
    passwordHash: await derive(newPassword, passwordSalt, PASSWORD_ITERATIONS),
    passwordUpdatedAt: now,
    updatedAt: now,
    failedAttempts: 0,
    lockedUntil: 0,
  };
  await saveLockRecord(next);
  return { ok: true, record: await lockSummary() };
}

/** Change the secret key; the current password must be supplied. */
export async function changeSecretKey({ currentPassword, newSecretKey }) {
  const record = await getLockRecord();
  if (!record?.passwordHash) return { ok: false, message: 'No local account is configured.' };
  if ((record.lockedUntil || 0) > Date.now()) {
    return { ok: false, message: 'Locked. Try again shortly.' };
  }
  if (!(await checkPasswordAgainst(record, currentPassword))) {
    return registerFailure(record);
  }
  const check = validateSecretKeyRules(newSecretKey);
  if (!check.ok) return check;
  if (await checkSecretAgainst(record, newSecretKey)) {
    return { ok: false, message: 'The new secret key must differ from the current one.' };
  }
  const secretSalt = toBase64(randomBytes(16));
  const now = new Date().toISOString();
  const next = {
    ...record,
    secretSalt,
    secretIterations: SECRET_ITERATIONS,
    secretHash: await derive(newSecretKey, secretSalt, SECRET_ITERATIONS),
    secretUpdatedAt: now,
    updatedAt: now,
    failedAttempts: 0,
    lockedUntil: 0,
  };
  if ('pinHash' in next) {
    delete next.pinHash;
    delete next.pinSalt;
    delete next.pinIterations;
    delete next.pinUpdatedAt;
  }
  await saveLockRecord(next);
  return { ok: true, record: await lockSummary() };
}

/** Change the local username; the current password must be supplied. */
export async function changeUsername({ currentPassword, newUsername }) {
  const record = await getLockRecord();
  if (!record?.passwordHash) return { ok: false, message: 'No local account is configured.' };
  if (!(await checkPasswordAgainst(record, currentPassword))) {
    return registerFailure(record);
  }
  const check = validateUsernameRules(newUsername);
  if (!check.ok) return check;
  await saveLockRecord({
    ...record,
    username: String(newUsername).trim(),
    updatedAt: new Date().toISOString(),
  });
  return { ok: true, record: await lockSummary() };
}

/** Destroy the local account. Requires the current password. */
export async function removeLock({ currentPassword }) {
  const record = await getLockRecord();
  if (!record?.passwordHash) return { ok: true };
  if (!(await checkPasswordAgainst(record, currentPassword))) {
    return registerFailure(record);
  }
  await clearLockRecord();
  return { ok: true };
}
