import { afterEach, describe, expect, it, vi } from 'vitest';
import { describeBackup, restoreLabel } from './backups';
import { DEFAULT_LANG, setLanguage } from './i18n/index.svelte';

afterEach(() => {
  setLanguage(DEFAULT_LANG);
  vi.unstubAllEnvs();
});

// 2026-12-29 in UTC; the version itself was saved three days earlier.
const day = { n: Date.UTC(2026, 11, 29) / 86_400_000, kind: 'day' as const, modified: Date.UTC(2026, 11, 26, 12) / 1000, size: 3000 };

describe('daily copy', () => {
  it('goes by the day whose changes it does not have, not by the day of its save', () => {
    setLanguage('pl');
    const { title, detail } = describeBackup(day);
    expect(title).toContain('29.12.2026');
    expect(detail).toContain('26.12.2026');
    expect(restoreLabel(day)).toContain('29.12.2026');
  });

  it('keeps its day in every time zone', () => {
    // UTC goes last: on Windows the zone set last stays after the variable is removed.
    for (const zone of ['Pacific/Honolulu', 'Pacific/Auckland', 'UTC']) {
      vi.stubEnv('TZ', zone);
      expect(describeBackup(day).title, zone).toContain('29');
    }
  });
});

it('the other versions go by the time of their save', () => {
  setLanguage('pl');
  const save = { ...day, n: 2, kind: 'save' as const };
  expect(describeBackup(save).title).toContain('26.12.2026');
  expect(describeBackup(save).detail).toContain('kopia 2');
  expect(describeBackup({ ...save, n: 0, kind: 'download' }).title).toContain('26.12.2026');
});
