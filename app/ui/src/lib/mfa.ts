// Second factors for opening the file (hardware key, TOTP codes): recognizing backend replies and
// small display helpers.

import { t } from './i18n/index.svelte';

/** What the backend replied to an unlock attempt or a submitted code. */
export type UnlockStep =
  /** The file requires a hardware key; `message` is the PIN mode and the recovery code mark (`keyStep`). */
  | { kind: 'needs_key'; message: string }
  /** The key or PIN did not match, trying again is possible. */
  | { kind: 'bad_key'; message: string }
  /** The password was right, a code is still needed. */
  | { kind: 'needs_code'; message: string }
  /** The code was wrong, trying again is possible. */
  | { kind: 'bad_code'; message: string }
  /** We have to start from the password (too many attempts or the time ran out). */
  | { kind: 'start_over'; message: string }
  /** Another error, e.g. a wrong password. */
  | { kind: 'error'; message: string };

const PREFIXES: [string, UnlockStep['kind']][] = [
  ['NEEDS_KEY:', 'needs_key'],
  ['KEY_BAD:', 'bad_key'],
  ['KEY_EXPIRED:', 'start_over'],
  ['NEEDS_TOTP:', 'needs_code'],
  ['TOTP_BAD:', 'bad_code'],
  ['TOTP_EXPIRED:', 'start_over'],
];

/**
 * Turns an error of the `unlock`, `unlock_key`, `unlock_recovery` or `unlock_totp` command into a
 * step of the unlock screen.
 */
export function unlockStep(err: unknown): UnlockStep {
  const text = String(err);
  for (const [prefix, kind] of PREFIXES) {
    if (text.startsWith(prefix)) return { kind, message: text.slice(prefix.length) };
  }
  return { kind: 'error', message: text };
}

/**
 * Base32 secret in groups of four characters, so that it can be copied by hand without a mistake.
 */
export function groupSecret(secret: string): string {
  return secret.replace(/\s+/g, '').replace(/(.{4})(?=.)/g, '$1 ');
}

/**
 * Whether the text looks like a TOTP code (6 digits) or a backup code (10 characters); spaces and the
 * hyphen do not count.
 */
export function looksLikeCode(text: string): boolean {
  const t = text.replace(/[\s-]/g, '');
  return /^\d{6}$/.test(t) || /^[A-Za-z2-7]{10}$/.test(t);
}

/**
 * Who asks for the key PIN: the program (a field in the window) or the system in its own window.
 */
export type PinMode = 'app' | 'system';

/** PIN mode from the backend reply; an unknown value means a field in the program. */
export function pinMode(text: string | null | undefined): PinMode {
  return text === 'system' ? 'system' : 'app';
}

/**
 * Details of the key step from the backend reply, e.g. `system,recovery`: who asks for the PIN,
 * whether this system supports keys at all (`none` when not) and whether the file has a recovery
 * code.
 */
export function keyStep(message: string): { pin: PinMode; supported: boolean; recovery: boolean } {
  const [mode, ...marks] = message.split(',');
  return { pin: pinMode(mode), supported: mode !== 'none', recovery: marks.includes('recovery') };
}

/**
 * Whether the text has the length and the characters of a recovery code (28 without the hyphens).
 * O, I and L are read as digits; a typo is caught by the backend with the checksum.
 */
export function looksLikeRecoveryCode(text: string): boolean {
  return /^[0-9A-TV-Z]{28}$/i.test(text.replace(/[\s-]/g, ''));
}

/** Whether the text can be the last group of a recovery code. */
export function looksLikeCodeGroup(text: string): boolean {
  return /^[0-9A-TV-Z]{4}$/i.test(text.replace(/[\s-]/g, ''));
}

/** Whether an operation on the key can start: in `app` mode a typed PIN is needed. */
export function pinReady(mode: PinMode, pin: string): boolean {
  return mode === 'system' || pin.length > 0;
}

/** Label for the time of waiting for the key, with the touch number when there are several. */
export function touchLabel(touch: { step: number; of: number } | null): string {
  if (!touch || touch.of <= 1) return t('unlock.touch_key');
  return t('unlock.touch_key_step', { step: touch.step, of: touch.of });
}
