// Merging the two versions after a sync conflict: types from the backend (`model::merge`) and
// texts.
import type { Id, Protocol } from './api';
import { t, tn } from './i18n/index.svelte';
import type { DiffItem, FieldPart } from './syncDiff';
import { partLabel } from './syncDiff';

export type MergeKey =
  | { kind: 'folder'; id: Id }
  | { kind: 'host'; id: Id }
  | { kind: 'defaults' }
  | { kind: 'settings' }
  | { kind: 'trusted'; protocol: Protocol; host: string; port: number; via?: string | null }
  | { kind: 'mfa' }
  | { kind: 'snippet'; id: Id };
export type MergeEdit = 'added' | 'changed' | 'removed';
export type MergePick = 'local' | 'remote';
export interface MergeConflict {
  key: MergeKey;
  local: MergeEdit;
  remote: MergeEdit;
  /** Folders and hosts; `side` is `local_only` or `remote_only` when one side removed it. */
  item: DiffItem | null;
  /** Default settings of the tree: the differing categories. */
  parts: FieldPart[];
  /** Snippets: the name. */
  name?: string;
}
export interface MergePlanData {
  conflicts: MergeConflict[];
  from_local: number;
  from_remote: number;
  kept: number;
}
/** The plan with the hashes of the files it was made from. */
export interface MergePlan {
  plan: MergePlanData;
  /** A version from before the changes of both sides was found to compare with. */
  common: boolean;
  local: string;
  remote: string;
}

/** Stable text key of a conflict, for the choices map and the list keys. */
export function keyId(k: MergeKey): string {
  switch (k.kind) {
    case 'folder':
    case 'host':
    case 'snippet':
      return `${k.kind}:${k.id}`;
    case 'trusted':
      return `trusted:${k.protocol}:${k.host}:${k.port}:${k.via ?? ''}`;
    default:
      return k.kind;
  }
}

/** Name of a conflict that is not a folder or a host (those show their own row). */
export function conflictTitle(c: MergeConflict): string {
  switch (c.key.kind) {
    case 'defaults':
      return c.parts.length
        ? t('data.merge.defaults_parts', { parts: c.parts.map(partLabel).join(', ') })
        : t('data.merge.defaults');
    case 'settings':
      return t('data.merge.settings');
    case 'trusted':
      return t('data.merge.trusted', { protocol: c.key.protocol.toUpperCase(), host: c.key.host, port: c.key.port })
        + (c.key.via ? ` (${t('shell.trusted.via', { via: c.key.via })})` : '');
    case 'mfa':
      return t('data.merge.mfa');
    case 'snippet':
      return t('data.merge.snippet', { name: c.name ?? '' });
    default:
      return c.item?.name ?? '';
  }
}

// Getters, so that a language change is visible without reloading the module.
const LOCAL_EDITS: Record<MergeEdit, string> = {
  get added() { return t('data.merge.local_added'); },
  get changed() { return t('data.merge.local_changed'); },
  get removed() { return t('data.merge.local_removed'); },
};
const REMOTE_EDITS: Record<MergeEdit, string> = {
  get added() { return t('data.merge.remote_added'); },
  get changed() { return t('data.merge.remote_changed'); },
  get removed() { return t('data.merge.remote_removed'); },
};

/** What each side did with the item, e.g. "changed here, removed in the folder". */
export function editsText(c: MergeConflict): string {
  return `${LOCAL_EDITS[c.local]}, ${REMOTE_EDITS[c.remote]}`;
}

/** Summary of the changes that merge without a question. */
export function planSummary(p: MergePlanData): string[] {
  const out: string[] = [];
  if (p.from_local || p.from_remote) {
    out.push(t('data.merge.summary', { local: tn('data.merge.items', p.from_local), remote: tn('data.merge.items', p.from_remote) }));
  }
  if (p.kept) out.push(tn('data.merge.kept', p.kept));
  if (p.conflicts.length) out.push(tn('data.merge.conflicts', p.conflicts.length));
  else out.push(t('data.merge.no_conflicts'));
  return out;
}

/** Choices in the form the backend takes; `null` while any conflict has no choice. */
export function choicesFor(conflicts: MergeConflict[], picks: Record<string, MergePick>): { key: MergeKey; pick: MergePick }[] | null {
  const out: { key: MergeKey; pick: MergePick }[] = [];
  for (const c of conflicts) {
    const pick = picks[keyId(c.key)];
    if (!pick) return null;
    out.push({ key: c.key, pick });
  }
  return out;
}
