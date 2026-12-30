// Descriptions of the versions on the backups list, split out of the window so that they can be
// checked without DOM.
import type { BackupInfo } from './api';
import { dateLocale, t } from './i18n/index.svelte';

const DAY_MS = 86_400_000;

const time = (secs: number) => new Date(secs * 1000).toLocaleString(dateLocale());
/** The day of a daily copy. It is a day in UTC, so the local time zone must not move it. */
const day = (n: number) => new Date(n * DAY_MS).toLocaleDateString(dateLocale(), { timeZone: 'UTC' });
const size = (bytes: number) => `${Math.max(1, Math.round(bytes / 1024))} KiB`;

/** Two lines about a version. A daily copy goes by the day whose changes it does not have yet: the
 *  time when it was saved is the one of the last change before that day. */
export function describeBackup(b: BackupInfo): { title: string; detail: string } {
  const params = { size: size(b.size) };
  if (b.kind === 'day') {
    return { title: t('shell.backups.day', { date: day(b.n) }), detail: t('shell.backups.item_day', { ...params, time: time(b.modified) }) };
  }
  const detail = b.kind === 'download' ? t('shell.backups.item_download', params) : t('shell.backups.item', { ...params, n: b.n });
  return { title: time(b.modified), detail };
}

export function restoreLabel(b: BackupInfo): string {
  if (b.kind === 'day') return t('shell.backups.restore_day', { date: day(b.n) });
  return b.kind === 'download' ? t('shell.backups.restore_download') : t('shell.backups.restore_n', { n: b.n });
}
