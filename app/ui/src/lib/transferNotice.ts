// Sentences shown at the end of an upload or a download: what arrived, what did not and where it is.

import type { DownloadEvent, DownloadPlan } from './api';
import { t, tn } from './i18n/index.svelte';
import type { UploadResult } from './upload';

export interface Notice {
  text: string;
  error: boolean;
}

/** Several sentences; the first one may end with a message of the backend, which has no period. */
const join = (parts: string[]) => parts.map((p, i) => (i < parts.length - 1 && !/[.!?]$/.test(p) ? `${p}.` : p)).join(' ');

export function uploadNotice(result: UploadResult, dir: string): Notice {
  const parts: string[] = [];
  if (result.error) {
    parts.push(t('shell.upload.failed', { name: result.error.name, error: result.error.message }));
    if (result.sent) parts.push(tn('shell.upload.sent_before', result.sent, { dir }));
  } else if (result.cancelled) {
    parts.push(t('shell.upload.cancelled', { n: result.sent }));
  } else if (result.sent) {
    parts.push(tn('shell.upload.done', result.sent, { dir }));
  }
  if (result.skipped) parts.push(tn('shell.upload.skipped', result.skipped));
  return { text: join(parts), error: result.error !== null };
}

/** `name` is ready for display (`displayName`). */
export function downloadNotice(e: Exclude<DownloadEvent, { t: 'progress' }>, name: string, kind: DownloadPlan['kind']): Notice {
  if (e.t === 'error') {
    const parts = [t('shell.download.failed', { name, error: e.message })];
    if (e.files) parts.push(t('shell.download.partial', { n: e.files, path: e.path }));
    return { text: join(parts), error: true };
  }
  if (e.cancelled) {
    return { text: kind === 'file' ? t('shell.download.cancelled_file') : t('shell.download.cancelled', { n: e.files, path: e.path }), error: false };
  }
  // A single file that could not be opened: nothing was created.
  if (kind === 'file' && !e.files) return { text: t('shell.download.no_access', { name }), error: true };
  const parts = [tn('shell.download.done', e.files, { path: e.path })];
  if (e.renamed) parts.push(t('shell.download.renamed', { n: e.renamed }));
  if (e.unreadable) parts.push(t('shell.download.unreadable_files', { n: e.unreadable }));
  if (e.unnamed) parts.push(t('shell.download.unnamed', { n: e.unnamed }));
  return { text: join(parts), error: e.unreadable > 0 || e.unnamed > 0 };
}
