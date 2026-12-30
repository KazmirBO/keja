// Uploading files to an SSH session over SFTP: file queue, chunks, the overwrite question,
// cancelling. The logic is separated from the view (`UploadFiles.svelte`) and from the backend
// (`deps`), so that it can be checked with tests.

import type { Id } from './api';

/** Size of a chunk sent with one backend call. */
export const CHUNK = 1024 * 1024;

/** Prefix of the backend error when a file with this name already exists (`upload::EXISTS`). */
const EXISTS = 'EXISTS:';

/** Data source of one file (in the program a `File` from the picker or from a drag). */
export interface Source {
  name: string;
  size: number;
  read(offset: number, length: number): Promise<Uint8Array>;
}

export function fileSource(file: File): Source {
  return {
    name: file.name,
    size: file.size,
    read: async (offset, length) => new Uint8Array(await file.slice(offset, offset + length).arrayBuffer()),
  };
}

/** Answer to the question what to do with a file that already exists. */
export type Conflict = 'replace' | 'replace_all' | 'skip' | 'cancel';

export interface Progress {
  /** Number of the current file from 1. */
  index: number;
  count: number;
  name: string;
  /** Bytes of the current file and of all files. */
  sent: number;
  size: number;
  totalSent: number;
  total: number;
}

export interface UploadDeps {
  /** Starts an upload and returns its identifier; an error with the `EXISTS:` prefix when the file
   *  exists. */
  start(name: string, size: number, overwrite: boolean): Promise<string>;
  chunk(upload: string, data: Uint8Array): Promise<void>;
  finish(upload: string): Promise<void>;
  cancel(upload: string): Promise<void>;
  askConflict(name: string): Promise<Conflict>;
  progress(p: Progress): void;
  /** Request to abort (checked between chunks, and an error after it is only its consequence). */
  cancelled(): boolean;
}

export interface UploadResult {
  sent: number;
  skipped: number;
  cancelled: boolean;
  /** First error; the upload ends on it (further files would usually hit the same problem). */
  error: { name: string; message: string } | null;
}

/** Name of the existing file from the backend error, or `null` for another error. */
export function existingName(error: unknown): string | null {
  const text = String(error);
  return text.startsWith(EXISTS) ? text.slice(EXISTS.length) : null;
}

/** Uploads files one after another. Does not throw: the result describes what succeeded. */
export async function runUploads(files: Source[], deps: UploadDeps): Promise<UploadResult> {
  const result: UploadResult = { sent: 0, skipped: 0, cancelled: false, error: null };
  const total = files.reduce((n, f) => n + f.size, 0);
  let totalSent = 0;
  let replaceAll = false;
  for (const [i, file] of files.entries()) {
    const report = (sent: number) =>
      deps.progress({ index: i + 1, count: files.length, name: file.name, sent, size: file.size, totalSent: totalSent + sent, total });
    if (deps.cancelled()) {
      result.cancelled = true;
      return result;
    }
    report(0);
    let upload: string;
    try {
      upload = await deps.start(file.name, file.size, replaceAll);
    } catch (e) {
      if (deps.cancelled()) {
        result.cancelled = true;
        return result;
      }
      if (existingName(e) === null) {
        result.error = { name: file.name, message: String(e) };
        return result;
      }
      const answer = await deps.askConflict(file.name);
      if (answer === 'cancel') {
        result.cancelled = true;
        return result;
      }
      if (answer === 'skip') {
        result.skipped++;
        totalSent += file.size;
        continue;
      }
      replaceAll = answer === 'replace_all';
      try {
        upload = await deps.start(file.name, file.size, true);
      } catch (e2) {
        if (deps.cancelled()) result.cancelled = true;
        else result.error = { name: file.name, message: String(e2) };
        return result;
      }
    }
    try {
      let offset = 0;
      while (offset < file.size) {
        if (deps.cancelled()) {
          await deps.cancel(upload).catch(() => {});
          result.cancelled = true;
          return result;
        }
        const data = await file.read(offset, Math.min(CHUNK, file.size - offset));
        // File shortened along the way: the backend will reject the upload at `finish` anyway, so
        // we end right away.
        if (data.length === 0) break;
        await deps.chunk(upload, data);
        offset += data.length;
        report(offset);
      }
      await deps.finish(upload);
    } catch (e) {
      // The backend aborts the upload by itself on a chunk error; `cancel` cleans up when the error
      // was on the file reading side (e.g. the file was deleted from disk along the way).
      await deps.cancel(upload).catch(() => {});
      if (deps.cancelled()) result.cancelled = true;
      else result.error = { name: file.name, message: String(e) };
      return result;
    }
    totalSent += file.size;
    result.sent++;
  }
  return result;
}

/** Size in binary units with one decimal place (B without a fractional part). */
export function formatSize(bytes: number, locale: string): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  const digits = unit === 0 ? 0 : 1;
  const text = new Intl.NumberFormat(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false }).format(value);
  return `${text} ${units[unit]}`;
}

/** Files to upload from a drag. Directories (not supported yet) are counted separately. */
export function droppedFiles(data: DataTransfer): { files: File[]; folders: number } {
  const files: File[] = [];
  let folders = 0;
  const items = [...data.items].filter((it) => it.kind === 'file');
  if (items.length && typeof items[0].webkitGetAsEntry === 'function') {
    for (const it of items) {
      const entry = it.webkitGetAsEntry();
      if (entry?.isDirectory) {
        folders++;
        continue;
      }
      const f = it.getAsFile();
      if (f) files.push(f);
    }
    return { files, folders };
  }
  return { files: [...data.files], folders };
}

/** Whether the dragged data contains files (and not e.g. a tab or a host). */
export function hasFiles(data: DataTransfer | null): boolean {
  return !!data && [...data.types].includes('Files');
}

/**
 * Target directory from the form field; `null` for an empty one. `given` is what the field started
 * with: a path from the server is used exactly, because spaces at the end are part of a name there
 * (`/srv/a ` is not `/srv/a`). A path typed or pasted loses them: they come from copying it.
 */
export function targetDir(text: string, given: string): string | null {
  const dir = text === given ? text : text.trim();
  return dir.trim() ? dir : null;
}

/**
 * The path under which the files panel has the target directory: without `~`, repeated `/` and `/` at
 * the end. `null` when it needs the home directory and that is not known.
 */
export function listedDir(dir: string, home: string | null): string | null {
  let path = dir;
  if (!dir.startsWith('/')) {
    if (home === null) return null;
    path = dir === '~' ? home : `${home}/${dir.replace(/^~\//, '')}`;
  }
  return `/${path.split('/').filter(Boolean).join('/')}`;
}

// Last target directory for a host, for the time the program runs (cleared when the file is
// locked).
const lastDirs = new Map<Id, string>();

export function lastDir(host: Id): string | null {
  return lastDirs.get(host) ?? null;
}

export function rememberDir(host: Id, dir: string) {
  lastDirs.set(host, dir);
}

export function forgetDirs() {
  lastDirs.clear();
}
