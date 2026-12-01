// Wysyłanie plików do sesji SSH przez SFTP: kolejka plików, porcje, pytanie o nadpisanie,
// anulowanie. Logika jest oddzielona od widoku (`UploadFiles.svelte`) i od backendu (`deps`), żeby
// dało się ją sprawdzić testami.

import type { Id } from './api';

/** Rozmiar porcji wysyłanej jednym wywołaniem backendu. */
export const CHUNK = 1024 * 1024;

/** Przedrostek błędu backendu, gdy plik o tej nazwie już istnieje (`upload::EXISTS`). */
const EXISTS = 'EXISTS:';

/** Źródło danych jednego pliku (w programie `File` z wyboru albo z przeciągnięcia). */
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

/** Odpowiedź na pytanie, co zrobić z plikiem, który już istnieje. */
export type Conflict = 'replace' | 'replace_all' | 'skip' | 'cancel';

export interface Progress {
  /** Numer bieżącego pliku od 1. */
  index: number;
  count: number;
  name: string;
  /** Bajty bieżącego pliku i wszystkich plików. */
  sent: number;
  size: number;
  totalSent: number;
  total: number;
}

export interface UploadDeps {
  /** Zaczyna wysyłkę i zwraca jej identyfikator; błąd z przedrostkiem `EXISTS:`, gdy plik istnieje. */
  start(name: string, size: number, overwrite: boolean): Promise<string>;
  chunk(upload: string, data: Uint8Array): Promise<void>;
  finish(upload: string): Promise<void>;
  cancel(upload: string): Promise<void>;
  askConflict(name: string): Promise<Conflict>;
  progress(p: Progress): void;
  /** Prośba o przerwanie (sprawdzana między porcjami). */
  cancelled(): boolean;
}

export interface UploadResult {
  sent: number;
  skipped: number;
  cancelled: boolean;
  /** Pierwszy błąd; wysyłka kończy się na nim (kolejne pliki trafiłyby zwykle na ten sam problem). */
  error: { name: string; message: string } | null;
}

/** Nazwa istniejącego pliku z błędu backendu albo `null` dla innego błędu. */
export function existingName(error: unknown): string | null {
  const text = String(error);
  return text.startsWith(EXISTS) ? text.slice(EXISTS.length) : null;
}

/** Wysyła pliki po kolei. Nie rzuca wyjątków: wynik opisuje, co się udało. */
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
        result.error = { name: file.name, message: String(e2) };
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
        // Plik skrócony w trakcie: backend i tak odrzuci wysyłkę przy `finish`, więc kończymy od razu.
        if (data.length === 0) break;
        await deps.chunk(upload, data);
        offset += data.length;
        report(offset);
      }
      await deps.finish(upload);
    } catch (e) {
      // Backend przerywa wysyłkę sam przy błędzie porcji; `cancel` sprząta, gdy błąd był po stronie
      // odczytu pliku (np. plik usunięty z dysku w trakcie).
      await deps.cancel(upload).catch(() => {});
      result.error = { name: file.name, message: String(e) };
      return result;
    }
    totalSent += file.size;
    result.sent++;
  }
  return result;
}

/** Rozmiar w jednostkach dwójkowych z jednym miejscem po przecinku (B bez części ułamkowej). */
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

/** Pliki do wysłania z przeciągnięcia. Katalogi (jeszcze nieobsługiwane) są liczone osobno. */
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

/** Czy przeciągane dane zawierają pliki (a nie np. kartę albo hosta). */
export function hasFiles(data: DataTransfer | null): boolean {
  return !!data && [...data.types].includes('Files');
}

// Ostatni katalog docelowy dla hosta, na czas działania programu (czyszczony przy blokadzie pliku).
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
