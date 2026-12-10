import type { Settings } from './api';
import { t } from './i18n/index.svelte';
import type { SettingsCategory } from './settings/categories';

/** Checks the terminal font size: an integer in the range 9-32, otherwise an error message. */
export function fontSizeError(value: unknown): string | null {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 9 && value <= 32) return null;
  return t('hosts.validation.font_size');
}

/**
 * Checks the master password change; when all fields are empty there is no change and the result is
 * null.
 */
export function passwordChangeError(oldPw: string, newPw: string, newPw2: string): string | null {
  if (oldPw === '' && newPw === '' && newPw2 === '') return null;
  if (oldPw === '') return t('hosts.validation.password_current');
  if ([...newPw].length < 8) return t('hosts.validation.password_short');
  if (newPw !== newPw2) return t('hosts.validation.password_mismatch');
  return null;
}

const intInRange = (v: unknown, min: number, max: number) => typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;

/** Checks the number of backups (1-20); texts as in the backend. */
export function backupCountError(n: unknown): string | null {
  return intInRange(n, 1, 20) ? null : t('hosts.validation.backup_count');
}

/**
 * Checks the whole copy of the settings; returns the first error and the category the field lies
 * in.
 */
export function settingsError(s: Settings): { category: SettingsCategory; message: string } | null {
  const fs = fontSizeError(s.terminal_font_size);
  if (fs) return { category: 'terminal', message: fs };
  if (typeof s.ssh_term !== 'string' || !/^[A-Za-z0-9._+-]{1,64}$/.test(s.ssh_term)) {
    return { category: 'terminal', message: t('hosts.validation.term') };
  }
  if (!intInRange(s.terminal_scrollback, 0, 100000)) {
    return { category: 'terminal', message: t('hosts.validation.scrollback') };
  }
  if (!intInRange(s.ssh_keepalive_secs, 0, 3600)) {
    return { category: 'sessions', message: t('hosts.validation.keepalive') };
  }
  if (!intInRange(s.auto_lock_minutes, 0, 1440)) {
    return { category: 'security', message: t('hosts.validation.auto_lock') };
  }
  return null;
}
