// Eksport i import hostów: kategorie danych, teksty podsumowań i kontrole formularza.
import type { FolderView, Id } from './api';
import { t, tn } from './i18n/index.svelte';
import { compareText } from './tree';

export type PartId =
  | 'usernames' | 'passwords' | 'ssh_keys' | 'key_paths' | 'options' | 'login_command' | 'notes' | 'trusted_keys';
/** Kategorie danych; to samo co `model::transfer::Parts` w backendzie. */
export type Parts = Record<PartId, boolean>;

export interface ImportSummary {
  /** Kategorie obecne w pliku. */
  parts: Parts;
  folders_new: number; folders_existing: number;
  hosts_new: number; hosts_existing: number;
  trusted_new: number;
}
export interface ImportReport {
  folders_added: number; folders_updated: number;
  hosts_added: number; hosts_updated: number;
  unchanged: number;
  trusted_added: number; trusted_conflicts: number;
  jumps_dropped: number;
  /** Hosty, którym plik zmienił adres albo protokół, przez co straciły lokalne hasło i klucz. */
  secrets_cleared: number;
  /** Hosty, którym plik chciał zmienić adres albo protokół, ale dziedziczą lokalne hasło albo klucz. */
  addresses_kept: number;
}
export interface ExportDone { path: string; folders: number; hosts: number; trusted_keys: number }

/** Rodzaj pliku importu: zaszyfrowany plik eksportu albo jawna lista hostów w CSV. */
export type ImportFormat = 'mrmx' | 'csv';

/** Rodzaj pliku z jego nazwy: `.csv` to lista hostów, wszystko inne to plik eksportu. */
export function importFormat(fileName: string): ImportFormat {
  return /\.csv$/i.test(fileName.trim()) ? 'csv' : 'mrmx';
}

/** Największy plik importu (jak `MAX_IMPORT_FILE` w backendzie). */
export const MAX_IMPORT_FILE = 4 * 1024 * 1024;

/**
 * Kategorie w kolejności wyświetlania. `secret` to dane domyślnie odznaczone zawsze. `trust` to dane
 * domyślnie odznaczone przy imporcie: polecenie z pliku wykonałoby się na serwerze po połączeniu,
 * a zaufany klucz z pliku wyłącza pytanie o klucz hosta, więc bierze się je świadomie.
 */
export const PARTS: { id: PartId; label: string; secret?: boolean; trust?: boolean }[] = [
  { id: 'usernames', get label() { return t('data.transfer.part_usernames'); } },
  { id: 'passwords', get label() { return t('data.transfer.part_passwords'); }, secret: true },
  { id: 'ssh_keys', get label() { return t('data.transfer.part_ssh_keys'); }, secret: true },
  { id: 'key_paths', get label() { return t('data.transfer.part_key_paths'); }, secret: true },
  { id: 'options', get label() { return t('data.transfer.part_options'); } },
  { id: 'login_command', get label() { return t('data.transfer.part_login_command'); }, trust: true },
  { id: 'notes', get label() { return t('data.transfer.part_notes'); } },
  { id: 'trusted_keys', get label() { return t('data.transfer.part_trusted_keys'); }, trust: true },
];

/**
 * Domyślny wybór. Eksport (bez argumentu): wszystko poza hasłami, kluczami i ścieżkami kluczy.
 * Import (`available` to kategorie obecne w pliku): to samo, ale bez polecenia po zalogowaniu
 * i zaufanych kluczy, i nigdy kategoria, której plik nie ma.
 */
export function defaultParts(available?: Parts): Parts {
  const out = {} as Parts;
  for (const p of PARTS) out[p.id] = !p.secret && (available ? available[p.id] && !p.trust : true);
  return out;
}

/** Katalogi do wyboru zakresu eksportu: pełna ścieżka nazw, posortowane. */
export function folderChoices(folders: FolderView[]): { id: Id; label: string }[] {
  const byId = new Map(folders.map((f) => [f.id, f]));
  const path = (f: FolderView): string => {
    const names: string[] = [];
    const seen = new Set<Id>();
    for (let cur: FolderView | undefined = f; cur && !seen.has(cur.id); cur = cur.parent ? byId.get(cur.parent) : undefined) {
      seen.add(cur.id);
      names.unshift(cur.name);
    }
    return names.join(' / ');
  };
  return folders.map((f) => ({ id: f.id, label: path(f) })).sort((a, b) => compareText(a.label, b.label));
}

/** Hasło pliku eksportu: co najmniej 8 znaków, dwa razy to samo. */
export function exportPasswordError(pw: string, pw2: string): string | null {
  if ([...pw].length < 8) return t('data.transfer.password_short');
  if (pw !== pw2) return t('data.transfer.password_mismatch');
  return null;
}

const hosts = (n: number) => tn('data.count.hosts', n);
const folders = (n: number) => tn('data.count.folders', n);
const fresh = (n: number) => tn('data.count.fresh', n);

/** Jedno zdanie o tym, co zapisał eksport. */
export function exportText(d: ExportDone): string {
  const p = { hosts: hosts(d.hosts), folders: folders(d.folders) };
  return d.trusted_keys ? t('data.transfer.export_saved_keys', { ...p, keys: d.trusted_keys }) : t('data.transfer.export_saved', p);
}

/** Podgląd importu: co jest w pliku i ile z tego już masz. */
export function summaryText(s: ImportSummary): string {
  const h = s.hosts_new + s.hosts_existing;
  const f = s.folders_new + s.folders_existing;
  const part = (total: string, n: number, existing: number) =>
    existing ? t('data.transfer.part_existing', { total, fresh: fresh(n), existing }) : total;
  const p = { hosts: part(hosts(h), s.hosts_new, s.hosts_existing), folders: part(folders(f), s.folders_new, s.folders_existing) };
  return s.parts.trusted_keys ? t('data.transfer.summary_trusted', { ...p, trusted: s.trusted_new }) : t('data.transfer.summary', p);
}

/** Wynik importu w zdaniach; pomija to, czego nie było. */
export function reportText(r: ImportReport): string {
  const out: string[] = [];
  if (r.hosts_added || r.folders_added) out.push(t('data.transfer.report_added', { hosts: hosts(r.hosts_added), folders: folders(r.folders_added) }));
  if (r.hosts_updated || r.folders_updated) out.push(t('data.transfer.report_updated', { hosts: hosts(r.hosts_updated), folders: folders(r.folders_updated) }));
  if (r.unchanged) out.push(t('data.transfer.report_unchanged', { n: r.unchanged }));
  if (r.trusted_added) out.push(t('data.transfer.report_trusted_added', { n: r.trusted_added }));
  if (r.trusted_conflicts) out.push(t('data.transfer.report_trusted_conflicts', { n: r.trusted_conflicts }));
  if (r.jumps_dropped) out.push(t('data.transfer.report_jumps_dropped', { n: r.jumps_dropped }));
  if (r.secrets_cleared) out.push(t('data.transfer.report_secrets_cleared', { n: r.secrets_cleared }));
  if (r.addresses_kept) out.push(t('data.transfer.report_addresses_kept', { n: r.addresses_kept }));
  return out.length ? out.join(' ') : t('data.transfer.report_nothing');
}
