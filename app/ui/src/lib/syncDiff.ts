// Różnice między wersją lokalną a plikiem z folderu synchronizacji: typy z backendu i teksty.
import type { Id, Protocol, SyncStatus } from './api';
import { t, tn } from './i18n/index.svelte';

export type DiffSide = 'local_only' | 'remote_only' | 'changed';
/** Kategoria pól, w której host albo katalog się różni; wartości backend nie ujawnia. */
export type FieldPart = 'usernames' | 'passwords' | 'ssh_keys' | 'key_paths' | 'options' | 'login_command';
export type DiffChange =
  | { kind: 'name'; local: string; remote: string }
  | { kind: 'address'; local: string; remote: string }
  | { kind: 'protocol'; local: Protocol; remote: Protocol }
  | { kind: 'location'; local: string; remote: string }
  | { kind: 'favorite' }
  | { kind: 'notes' }
  | { kind: 'part'; part: FieldPart };
export interface DiffItem {
  id: Id; name: string; path: string;
  /** Tylko hosty. */
  address: string | null; protocol: Protocol | null;
  side: DiffSide; changes: DiffChange[];
}
export interface DocDiff {
  folders: DiffItem[]; hosts: DiffItem[];
  defaults: FieldPart[];
  trusted_local_only: number; trusted_remote_only: number;
  settings_differ: boolean;
  /** Różni się wymóg dodatkowego składnika przy otwieraniu pliku. */
  mfa_differ: boolean;
}
/** `readable: false` oznacza plik z innym hasłem głównym albo inną listą kluczy sprzętowych: nie da się go odczytać kluczem z pamięci. */
export interface SyncDiff { readable: boolean; diff: DocDiff | null }

// Gettery, żeby zmiana języka była widoczna bez ponownego ładowania modułu.
const PART_LABELS: Record<FieldPart, string> = {
  get usernames() { return t('data.diff.part_usernames'); },
  get passwords() { return t('data.diff.part_passwords'); },
  get ssh_keys() { return t('data.diff.part_ssh_keys'); },
  get key_paths() { return t('data.diff.part_key_paths'); },
  get options() { return t('data.diff.part_options'); },
  get login_command() { return t('data.diff.part_login_command'); },
};

const place = (path: string) => path || t('data.diff.top_level');

/** Jedna różnica słowami. Wartości mają tylko nazwa, adres, protokół i położenie. */
export function changeText(c: DiffChange): string {
  switch (c.kind) {
    case 'name': return t('data.diff.name', { local: c.local, remote: c.remote });
    case 'address': return t('data.diff.address', { local: c.local, remote: c.remote });
    case 'protocol': return t('data.diff.protocol', { local: c.local.toUpperCase(), remote: c.remote.toUpperCase() });
    case 'location': return t('data.diff.location', { local: place(c.local), remote: place(c.remote) });
    case 'favorite': return t('data.diff.favorite');
    case 'notes': return t('data.diff.notes');
    case 'part': return PART_LABELS[c.part];
  }
}

export interface DiffRow extends DiffItem { type: 'folder' | 'host' }
export interface DiffGroup { side: DiffSide; title: string; rows: DiffRow[] }

const TITLES: Record<DiffSide, string> = {
  get local_only() { return t('data.diff.title_local_only'); },
  get remote_only() { return t('data.diff.title_remote_only'); },
  get changed() { return t('data.diff.title_changed'); },
};

/** Pozycje pogrupowane według strony; w grupie najpierw katalogi, potem hosty. Puste grupy odpadają. */
export function diffGroups(d: DocDiff): DiffGroup[] {
  const rows: DiffRow[] = [
    ...d.folders.map((f) => ({ ...f, type: 'folder' as const })),
    ...d.hosts.map((h) => ({ ...h, type: 'host' as const })),
  ];
  return (['local_only', 'remote_only', 'changed'] as const)
    .map((side) => ({ side, title: TITLES[side], rows: rows.filter((r) => r.side === side) }))
    .filter((g) => g.rows.length > 0);
}

/** Różnice poza hostami i katalogami: ustawienia domyślne drzewa, zaufane klucze, ustawienia programu. */
export function extraLines(d: DocDiff): string[] {
  const out: string[] = [];
  if (d.defaults.length) out.push(t('data.diff.extra_defaults', { parts: d.defaults.map((p) => PART_LABELS[p]).join(', ') }));
  if (d.trusted_local_only || d.trusted_remote_only) {
    out.push(t('data.diff.extra_trusted', { local: d.trusted_local_only, remote: d.trusted_remote_only }));
  }
  if (d.settings_differ) out.push(t('data.diff.extra_settings'));
  if (d.mfa_differ) out.push(t('data.diff.extra_mfa'));
  return out;
}

export function diffIsEmpty(d: DocDiff): boolean {
  return d.folders.length === 0 && d.hosts.length === 0 && extraLines(d).length === 0;
}

/** Liczba różniących się hostów i katalogów, do nagłówka listy. */
export function diffCount(d: DocDiff): string {
  const h = d.hosts.length, f = d.folders.length;
  return t('data.diff.count', { hosts: tn('data.count.hosts', h), folders: tn('data.count.folders', f) });
}

/** Co synchronizacja zrobi z pokazanymi różnicami, zależnie od stanu. */
export function diffIntro(status: SyncStatus | null): string {
  switch (status) {
    case 'zdalne_zmiany':
      return t('data.diff.intro_remote');
    case 'lokalne_zmiany':
      return t('data.diff.intro_local');
    case 'konflikt':
      return t('data.diff.intro_conflict');
    default:
      return '';
  }
}
