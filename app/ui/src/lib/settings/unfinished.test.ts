import { describe, expect, it } from 'vitest';
import { t } from '../i18n/index.svelte';
import { unfinished } from './unfinished';

const nothing = { codes: false, recovery: false, totp: false };

describe('unfinished', () => {
  it('asks nothing when nothing is started', () => {
    expect(unfinished(nothing)).toBeNull();
  });
  it('names each thing that does not work yet', () => {
    expect(unfinished({ ...nothing, codes: true })).toBe(t('settings.dialog.discard_codes'));
    expect(unfinished({ ...nothing, recovery: true })).toBe(t('settings.dialog.discard_recovery'));
    expect(unfinished({ ...nothing, totp: true })).toBe(t('settings.dialog.discard_totp'));
  });
  it('several at once are all named', () => {
    const text = unfinished({ codes: false, recovery: true, totp: true });
    expect(text).toContain(t('settings.dialog.discard_recovery'));
    expect(text).toContain(t('settings.dialog.discard_totp'));
  });
});
