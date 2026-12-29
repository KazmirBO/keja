import { afterEach, describe, expect, it } from 'vitest';
import type { DownloadEvent } from './api';
import { DEFAULT_LANG, setLanguage } from './i18n/index.svelte';
import { downloadNotice, uploadNotice } from './transferNotice';

afterEach(() => setLanguage(DEFAULT_LANG));

const done = (o: Partial<Extract<DownloadEvent, { t: 'done' }>>): Extract<DownloadEvent, { t: 'done' }> => ({
  t: 'done', path: '/dl/x', files: 0, renamed: 0, unreadable: 0, unnamed: 0, cancelled: false, ...o,
});

describe('uploadNotice', () => {
  const error = { name: 'c', message: 'disk full' };

  it('an error in the middle of a batch says what was sent and skipped', () => {
    const { text, error: failed } = uploadNotice({ sent: 2, skipped: 1, cancelled: false, error }, '/srv');
    expect(failed).toBe(true);
    for (const part of ['disk full', '2 files', '/srv', 'Skipped 1']) expect(text).toContain(part);
    expect(uploadNotice({ sent: 0, skipped: 0, cancelled: false, error }, '/srv').text).toBe('Could not upload c: disk full');
  });

  it('a stopped and a finished batch are not errors', () => {
    expect(uploadNotice({ sent: 1, skipped: 1, cancelled: true, error: null }, '/srv')).toEqual({
      text: 'Upload stopped. Files uploaded: 1. Skipped 1 existing file.', error: false,
    });
    setLanguage('pl');
    expect(uploadNotice({ sent: 3, skipped: 0, cancelled: false, error: null }, '/srv').text).toBe('Wysłano 3 pliki do /srv.');
  });
});

describe('downloadNotice', () => {
  it('an error says where the files that arrived are', () => {
    const e: DownloadEvent = { t: 'error', message: 'lost', files: 500, path: '/dl/x' };
    expect(downloadNotice(e, 'x', 'dir').text).toBe('Could not download x: lost. Downloaded files (500) are in /dl/x.');
    expect(downloadNotice({ ...e, files: 0 }, 'x', 'dir').text).toBe('Could not download x: lost');
  });

  it('a single file without access does not claim that anything was saved', () => {
    const { text, error } = downloadNotice(done({ unreadable: 1 }), 'x', 'file');
    expect(error).toBe(true);
    expect(text).not.toContain('/dl/x');
  });

  it('counts the names that do not exist on this system', () => {
    const { text, error } = downloadNotice(done({ files: 3, unnamed: 2 }), 'x', 'dir');
    expect(error).toBe(true);
    expect(text).toContain(': 2.');
    expect(downloadNotice(done({ files: 3 }), 'x', 'dir').error).toBe(false);
  });
});
