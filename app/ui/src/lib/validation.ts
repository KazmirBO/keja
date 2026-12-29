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

/** Like `model::valid_font_family`: one family name that can be put in quotes in a CSS list. */
export function validFontFamily(name: unknown): name is string {
  if (typeof name !== 'string') return false;
  const len = [...name].length;
  // eslint-disable-next-line no-control-regex
  return len >= 1 && len <= 64 && name.trim() === name && !/[\u0000-\u001f\u007f-\u009f'"\\,;{}<>]/.test(name);
}

const intInRange = (v: unknown, min: number, max: number) => typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;

/** Checks the number of backups (1-20); texts as in the backend. */
export function backupCountError(n: unknown): string | null {
  return intInRange(n, 1, 20) ? null : t('hosts.validation.backup_count');
}

/** The settings to save: an invalid name of the custom font is dropped when another font is chosen,
 *  because its field is hidden then and the error could not be corrected. */
export function withoutHiddenFont(s: Settings): Settings {
  return s.terminal_font !== 'custom' && !validFontFamily(s.terminal_font_custom) ? { ...s, terminal_font_custom: '' } : s;
}

/**
 * Checks the whole copy of the settings; returns the first error and the category the field lies
 * in.
 */
export function settingsError(s: Settings): { category: SettingsCategory; message: string } | null {
  const fs = fontSizeError(s.terminal_font_size);
  if (fs) return { category: 'terminal', message: fs };
  if ((s.terminal_font === 'custom' || s.terminal_font_custom) && !validFontFamily(s.terminal_font_custom)) {
    return { category: 'terminal', message: t('hosts.validation.font_family') };
  }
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
