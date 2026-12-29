// What is started in the settings, does not work yet and would be lost with the window. Saving the
// settings does not finish it.

import { t } from '../i18n/index.svelte';

export interface Unfinished {
  /** One-time backup codes are on the screen. */
  codes: boolean;
  /** A recovery code is on the screen and not confirmed. */
  recovery: boolean;
  /** Turning on the codes from the app is not confirmed. */
  totp: boolean;
}

/** Text of the question before the settings close, or `null` when nothing is unfinished. */
export function unfinished(what: Unfinished): string | null {
  const texts: string[] = [];
  if (what.codes) texts.push(t('settings.dialog.discard_codes'));
  if (what.recovery) texts.push(t('settings.dialog.discard_recovery'));
  if (what.totp) texts.push(t('settings.dialog.discard_totp'));
  return texts.length ? texts.join(' ') : null;
}
