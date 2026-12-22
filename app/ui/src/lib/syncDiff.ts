// Differences between the local version and the file from the sync folder: types from the backend
// and texts.
import type { Forward, Id, Protocol, SyncStatus } from './api';
import { describeForward } from './forwards';
import { t, tn } from './i18n/index.svelte';

export type DiffSide = 'local_only' | 'remote_only' | 'changed';
/** Category of fields in which a host or folder differs; the backend does not reveal the values. */
export type FieldPart = 'usernames' | 'passwords' | 'ssh_keys' | 'key_paths' | 'options' | 'route' | 'rdp_auth' | 'login_command';
export type DiffChange =
  | { kind: 'name'; local: string; remote: string }
  | { kind: 'address'; local: string; remote: string }
  | { kind: 'protocol'; local: Protocol; remote: Protocol }
  | { kind: 'location'; local: string; remote: string }
  | { kind: 'favorite' }
  | { kind: 'notes' }
  | { kind: 'forwards'; local: Forward[]; remote: Forward[] }
  | { kind: 'order' }
  | { kind: 'part'; part: FieldPart };
export interface DiffItem {
  id: Id; name: string; path: string;
  /** Hosts only. */
  address: string | null; protocol: Protocol | null;
  side: DiffSide; changes: DiffChange[];
}
export interface DocDiff {
  folders: DiffItem[]; hosts: DiffItem[];
  defaults: FieldPart[];
  trusted_local_only: number; trusted_remote_only: number;
  settings_differ: boolean;
  /** The second factor requirement for opening the file differs. */
  mfa_differ: boolean;
  /** The command snippets differ (without details). */
  snippets_differ: boolean;
}
/**
 * `readable: false` means a file with a different master password or a different list of hardware keys: it
 * cannot be read with the key from memory.
 */
export interface SyncDiff { readable: boolean; diff: DocDiff | null }

// Getters, so that a language change is visible without reloading the module.
const PART_LABELS: Record<FieldPart, string> = {
  get usernames() { return t('data.diff.part_usernames'); },
  get passwords() { return t('data.diff.part_passwords'); },
  get ssh_keys() { return t('data.diff.part_ssh_keys'); },
  get key_paths() { return t('data.diff.part_key_paths'); },
  get options() { return t('data.diff.part_options'); },
  get route() { return t('data.diff.part_route'); },
  get rdp_auth() { return t('data.diff.part_rdp_auth'); },
  get login_command() { return t('data.diff.part_login_command'); },
};

/** Name of a category of fields. */
export const partLabel = (p: FieldPart): string => PART_LABELS[p];

const place = (path: string) => path || t('data.diff.top_level');

const forwardList = (list: Forward[]): string =>
  list.map((f) => (f.enabled ? describeForward(f) : t('data.diff.forward_off', { forward: describeForward(f) }))).join(', ')
  || t('data.diff.forwards_none');

/** One difference in words. Only name, address, protocol, location and port forwards have values. */
export function changeText(c: DiffChange): string {
  switch (c.kind) {
    case 'name': return t('data.diff.name', { local: c.local, remote: c.remote });
    case 'address': return t('data.diff.address', { local: c.local, remote: c.remote });
    case 'protocol': return t('data.diff.protocol', { local: c.local.toUpperCase(), remote: c.remote.toUpperCase() });
    case 'location': return t('data.diff.location', { local: place(c.local), remote: place(c.remote) });
    case 'favorite': return t('data.diff.favorite');
    case 'notes': return t('data.diff.notes');
    case 'forwards': return t('data.diff.forwards', { local: forwardList(c.local), remote: forwardList(c.remote) });
    case 'order': return t('data.diff.order');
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

/** Entries grouped by side; within a group folders first, then hosts. Empty groups drop out. */
export function diffGroups(d: DocDiff): DiffGroup[] {
  const rows: DiffRow[] = [
    ...d.folders.map((f) => ({ ...f, type: 'folder' as const })),
    ...d.hosts.map((h) => ({ ...h, type: 'host' as const })),
  ];
  return (['local_only', 'remote_only', 'changed'] as const)
    .map((side) => ({ side, title: TITLES[side], rows: rows.filter((r) => r.side === side) }))
    .filter((g) => g.rows.length > 0);
}

/**
 * Differences outside hosts and folders: default settings of the tree, trusted keys, program settings.
 */
export function extraLines(d: DocDiff): string[] {
  const out: string[] = [];
  if (d.defaults.length) out.push(t('data.diff.extra_defaults', { parts: d.defaults.map((p) => PART_LABELS[p]).join(', ') }));
  if (d.trusted_local_only || d.trusted_remote_only) {
    out.push(t('data.diff.extra_trusted', { local: d.trusted_local_only, remote: d.trusted_remote_only }));
  }
  if (d.settings_differ) out.push(t('data.diff.extra_settings'));
  if (d.mfa_differ) out.push(t('data.diff.extra_mfa'));
  if (d.snippets_differ) out.push(t('data.diff.extra_snippets'));
  return out;
}

export function diffIsEmpty(d: DocDiff): boolean {
  return d.folders.length === 0 && d.hosts.length === 0 && extraLines(d).length === 0;
}

/** Number of differing hosts and folders, for the list header. */
export function diffCount(d: DocDiff): string {
  const h = d.hosts.length, f = d.folders.length;
  return t('data.diff.count', { hosts: tn('data.count.hosts', h), folders: tn('data.count.folders', f) });
}

/** What sync will do with the shown differences, depending on the state. */
export function diffIntro(status: SyncStatus | null): string {
  switch (status) {
    case 'remote_changes':
      return t('data.diff.intro_remote');
    case 'local_changes':
      return t('data.diff.intro_local');
    case 'conflict':
      return t('data.diff.intro_conflict');
    default:
      return '';
  }
}
