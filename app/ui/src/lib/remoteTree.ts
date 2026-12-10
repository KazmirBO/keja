// Drzewo plików na serwerze (panel boczny terminala SSH): ścieżki, kolejność pozycji, spłaszczenie
// rozwiniętych katalogów do listy wierszy i odczyt katalogu z sekwencji OSC 7. Bez stanu: stan trzyma
// `RemoteFiles.svelte`.

import { compareText } from './tree';

export type EntryKind = 'dir' | 'file' | 'link_dir' | 'link' | 'other';

export interface RemoteEntry {
  name: string;
  kind: EntryKind;
  size: number | null;
}

export interface RemoteList {
  path: string;
  entries: RemoteEntry[];
  more: number;
}

/** Stan wczytania jednego katalogu (klucz: ścieżka, pod którą go rozwinięto). */
export type DirState =
  | { status: 'loading' }
  | { status: 'ok'; entries: RemoteEntry[]; more: number }
  | { status: 'error'; error: string };

export type Row =
  | { type: 'entry'; path: string; name: string; depth: number; kind: EntryKind; size: number | null; expanded: boolean }
  | { type: 'loading' | 'error' | 'more' | 'empty'; path: string; depth: number; text?: string; count?: number };

export const ROOT = '/';

/** Najdłuższa ścieżka z OSC 7 (jak `ssh::MAX_DIR_LEN`) i najgłębsze zagnieżdżenie. */
const MAX_OSC7_PATH = 4096;
const MAX_OSC7_DEPTH = 64;

/** Znaki sterujące (C0, DEL, C1) i znaki sterujące kierunkiem tekstu (bidi). */
const HIDDEN = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

/**
 * Nazwa albo ścieżka z serwera do wyświetlenia: niewidoczne znaki sterujące i znaki zmieniające
 * kierunek tekstu (np. U+202E, który pokazałby `fakturaexe.pdf` zamiast `faktura...fdp.exe`) stają
 * się widocznym zapisem `\u202E`. Tylko do pokazania; operacje używają prawdziwej ścieżki.
 */
export function displayName(name: string): string {
  return name.replace(HIDDEN, (c) => `\\u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
}

export function isDir(kind: EntryKind): boolean {
  return kind === 'dir' || kind === 'link_dir';
}

/** Katalogi od korzenia do `path` włącznie: `/a/b` daje `/`, `/a`, `/a/b`. */
export function ancestors(path: string): string[] {
  const parts = path.split('/').filter(Boolean);
  const out = [ROOT];
  let cur = '';
  for (const p of parts) {
    cur += `/${p}`;
    out.push(cur);
  }
  return out;
}

export function childPath(parent: string, name: string): string {
  return parent === ROOT ? `/${name}` : `${parent}/${name}`;
}

export function parentPath(path: string): string {
  const i = path.lastIndexOf('/');
  return i <= 0 ? ROOT : path.slice(0, i);
}

/** Najpierw katalogi (także dowiązania do katalogów), potem reszta; w grupie według nazwy. */
export function sortEntries(entries: RemoteEntry[]): RemoteEntry[] {
  return [...entries].sort((a, b) => Number(isDir(b.kind)) - Number(isDir(a.kind)) || compareText(a.name, b.name));
}

/** Lista wierszy do pokazania: korzeń i rozwinięte katalogi w głąb, z wierszami stanu. */
export function rows(dirs: Map<string, DirState>, expanded: Set<string>, showHidden: boolean): Row[] {
  const out: Row[] = [];
  const walk = (path: string, depth: number) => {
    const state = dirs.get(path);
    if (!state || state.status === 'loading') {
      out.push({ type: 'loading', path, depth });
      return;
    }
    if (state.status === 'error') {
      out.push({ type: 'error', path, depth, text: state.error });
      return;
    }
    // Nazwa pusta, z `/` albo powtórzona dałaby wiersz o tej samej ścieżce co inny (klucz w `#each`
    // musi być unikalny). Backend je pomija; tu tylko na wypadek innego źródła danych.
    const names = new Set<string>();
    const unique = state.entries.filter((e) => {
      if (!e.name || e.name.includes('/') || names.has(e.name)) return false;
      names.add(e.name);
      return true;
    });
    const shown = sortEntries(unique.filter((e) => showHidden || !e.name.startsWith('.')));
    if (!shown.length && !state.more) out.push({ type: 'empty', path, depth });
    for (const e of shown) {
      const p = childPath(path, e.name);
      const open = isDir(e.kind) && expanded.has(p);
      out.push({ type: 'entry', path: p, name: e.name, depth, kind: e.kind, size: e.size, expanded: open });
      if (open) walk(p, depth + 1);
    }
    if (state.more) out.push({ type: 'more', path, depth, count: state.more });
  };
  out.push({ type: 'entry', path: ROOT, name: ROOT, depth: 0, kind: 'dir', size: null, expanded: expanded.has(ROOT) });
  if (expanded.has(ROOT)) walk(ROOT, 1);
  return out;
}

/** Rozwinięte katalogi widoczne na liście, w kolejności wierszy (rodzic przed swoimi dziećmi). */
export function openDirs(list: Row[]): string[] {
  return list.flatMap((r) => (r.type === 'entry' && r.expanded ? [r.path] : []));
}

/** Czy dwa odczyty katalogu pokazują to samo: te same nazwy, rodzaje i rozmiary, w dowolnej kolejności. */
export function sameListing(a: { entries: RemoteEntry[]; more: number }, b: { entries: RemoteEntry[]; more: number }): boolean {
  if (a.more !== b.more || a.entries.length !== b.entries.length) return false;
  const key = (e: RemoteEntry) => `${e.kind}\0${e.size ?? ''}\0${e.name}`;
  const seen = new Map<string, number>();
  for (const e of a.entries) seen.set(key(e), (seen.get(key(e)) ?? 0) + 1);
  for (const e of b.entries) {
    const n = seen.get(key(e));
    if (!n) return false;
    seen.set(key(e), n - 1);
  }
  return true;
}

/**
 * Katalogi do odświeżenia w jednym przebiegu: wszystkie widoczne, a przy limicie najpierw droga do
 * bieżącego katalogu terminala (tam najczęściej coś się zmienia), potem reszta w kolejności wierszy.
 */
export function refreshOrder(open: string[], current: string | null, limit = Infinity): string[] {
  if (open.length <= limit) return open;
  const near = new Set(current ? ancestors(current) : []);
  return [...open.filter((p) => near.has(p)), ...open.filter((p) => !near.has(p))].slice(0, limit);
}

/**
 * Katalog z sekwencji OSC 7 (`file://host/ścieżka`, ścieżka zakodowana jak w adresie URL), którą
 * część powłok wysyła po każdej zmianie katalogu. `null` dla innej treści. Sekwencję może wysłać
 * każde wyjście terminala (np. `cat` pliku), a panel wczytuje każdy poziom ścieżki osobno, więc
 * ścieżka musi być bezwzględna i kanoniczna (bez `.` i `..`; powtórzone `/` są zwijane), najwyżej
 * 4096 znaków i 64 poziomy.
 */
export function decodeOsc7(data: string): string | null {
  const m = /^file:\/\/[^/]*(\/.*)$/.exec(data);
  if (!m) return null;
  let path: string;
  try {
    path = decodeURIComponent(m[1]);
  } catch {
    return null;
  }
  // Znaki sterujące w ścieżce oznaczają uszkodzoną albo podstawioną sekwencję.
  if ([...path].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) return null;
  if (path.length > MAX_OSC7_PATH) return null;
  const parts = path.split('/').filter(Boolean);
  if (parts.length > MAX_OSC7_DEPTH || parts.some((p) => p === '.' || p === '..')) return null;
  return `/${parts.join('/')}`;
}
