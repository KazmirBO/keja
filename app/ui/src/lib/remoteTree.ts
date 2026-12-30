// Tree of files on the server (side panel of the SSH terminal): paths, order of entries, flattening
// of expanded directories into a list of rows and reading the directory from the OSC 7 sequence.
// Stateless: the state is kept by `RemoteFiles.svelte`.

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

/** Loading state of one directory (key: the path it was expanded under). */
export type DirState =
  | { status: 'loading' }
  | { status: 'ok'; entries: RemoteEntry[]; more: number }
  | { status: 'error'; error: string };

export type Row =
  | { type: 'entry'; path: string; name: string; depth: number; kind: EntryKind; size: number | null; expanded: boolean }
  | { type: 'loading' | 'error' | 'more' | 'empty' | 'hidden'; path: string; depth: number; text?: string; count?: number };

export const ROOT = '/';

/** Longest path from OSC 7 (like `ssh::MAX_DIR_LEN`) and the deepest nesting. */
const MAX_OSC7_PATH = 4096;
const MAX_OSC7_DEPTH = 64;

/** Control characters (C0, DEL, C1) and text direction control characters (bidi). */
const HIDDEN = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

/**
 * Name or path from the server for display: invisible control characters and characters that change
 * text direction (e.g. U+202E, which would show `invoiceexe.pdf` instead of `invoice...fdp.exe`)
 * become the visible notation `\u202E`. For display only; operations use the real path.
 */
export function displayName(name: string): string {
  return name.replace(HIDDEN, (c) => `\\u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
}

/**
 * A link from the terminal output for the hint, split into the scheme with the host (shown in full)
 * and the rest (cut with an ellipsis when it does not fit), both through `displayName`, so that a
 * long path or hidden characters cannot push the real host out of sight.
 */
export function linkHintParts(uri: string): { head: string; tail: string } {
  const m = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)([\s\S]*)$/i.exec(uri);
  return m ? { head: displayName(m[1]), tail: displayName(m[2]) } : { head: displayName(uri), tail: '' };
}

export function isDir(kind: EntryKind): boolean {
  return kind === 'dir' || kind === 'link_dir';
}

/** Directories from the root to `path` inclusive: `/a/b` gives `/`, `/a`, `/a/b`. */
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

/** Directories first (also symlinks to directories), then the rest; by name within a group. */
export function sortEntries(entries: RemoteEntry[]): RemoteEntry[] {
  return [...entries].sort((a, b) => Number(isDir(b.kind)) - Number(isDir(a.kind)) || compareText(a.name, b.name));
}

/** Name of the entry of `dir` that leads to `current`; `null` when `current` is not below `dir`. */
function stepTo(dir: string, current: string | null): string | null {
  const prefix = dir === ROOT ? ROOT : `${dir}/`;
  return current?.startsWith(prefix) ? current.slice(prefix.length).split('/')[0] || null : null;
}

/**
 * List of rows to show: the root and expanded directories in depth, with state rows. The way to
 * `current` is shown also where the filter of hidden names or the listing leaves it out: a home
 * directory often stands in a directory that the account may not read.
 */
export function rows(dirs: Map<string, DirState>, expanded: Set<string>, showHidden: boolean, current: string | null = null): Row[] {
  const out: Row[] = [];
  const entry = (path: string, e: RemoteEntry, depth: number) => {
    const p = childPath(path, e.name);
    const open = isDir(e.kind) && expanded.has(p);
    out.push({ type: 'entry', path: p, name: e.name, depth, kind: e.kind, size: e.size, expanded: open });
    if (open) walk(p, depth + 1);
  };
  /** The step to `current` that the listing did not give, when something on that way was read. */
  const missing = (path: string, step: string | null): RemoteEntry | null => {
    if (!step || !current) return null;
    const p = childPath(path, step);
    const read = ancestors(current).some((a) => (a === p || a.startsWith(`${p}/`)) && dirs.get(a)?.status === 'ok');
    return read ? { name: step, kind: 'dir', size: null } : null;
  };
  const walk = (path: string, depth: number) => {
    const state = dirs.get(path);
    const step = stepTo(path, current);
    if (!state || state.status !== 'ok') {
      if (state?.status === 'error') out.push({ type: 'error', path, depth, text: state.error });
      else out.push({ type: 'loading', path, depth });
      const e = missing(path, step);
      if (e) entry(path, e, depth);
      return;
    }
    // A name that is empty, contains `/` or is repeated would give a row with the same path as
    // another (the key in `#each` must be unique). The backend skips them; here only in case of
    // another data source.
    const names = new Set<string>();
    const unique = state.entries.filter((e) => {
      if (!e.name || e.name.includes('/') || names.has(e.name)) return false;
      names.add(e.name);
      return true;
    });
    // The limit of entries may have cut the listing before the step.
    let more = state.more;
    const cut = more && step && !names.has(step) ? missing(path, step) : null;
    if (cut) {
      unique.push(cut);
      more--;
    }
    const shown = sortEntries(unique.filter((e) => showHidden || !e.name.startsWith('.') || e.name === step));
    if (!shown.length && !more) out.push({ type: unique.length ? 'hidden' : 'empty', path, depth });
    for (const e of shown) entry(path, e, depth);
    if (more) out.push({ type: 'more', path, depth, count: more });
  };
  out.push({ type: 'entry', path: ROOT, name: ROOT, depth: 0, kind: 'dir', size: null, expanded: expanded.has(ROOT) });
  if (expanded.has(ROOT)) walk(ROOT, 1);
  return out;
}

/** Expanded directories visible on the list, in row order (a parent before its children). */
export function openDirs(list: Row[]): string[] {
  return list.flatMap((r) => (r.type === 'entry' && r.expanded ? [r.path] : []));
}

/** Whether two reads of a directory show the same: the same names, kinds and sizes, in any order. */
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
 * Directories to refresh in one pass: all visible ones, and at the limit first the way to the
 * current directory of the terminal (that is where something changes most often), then the rest in
 * row order.
 */
export function refreshOrder(open: string[], current: string | null, limit = Infinity): string[] {
  if (open.length <= limit) return open;
  const near = new Set(current ? ancestors(current) : []);
  return [...open.filter((p) => near.has(p)), ...open.filter((p) => !near.has(p))].slice(0, limit);
}

/**
 * Directory from the OSC 7 sequence (`file://host/path`, the path encoded as in a URL) that some
 * shells send after every directory change. `null` for other content. The sequence can be sent by
 * any terminal output (e.g. `cat` of a file), and the panel loads each level of the path
 * separately, so the path must be absolute and canonical (without `.` and `..`; repeated `/` are
 * collapsed), at most 4096 characters and 64 levels.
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
  // Control characters in the path mean a damaged or planted sequence.
  if ([...path].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) return null;
  if (path.length > MAX_OSC7_PATH) return null;
  const parts = path.split('/').filter(Boolean);
  if (parts.length > MAX_OSC7_DEPTH || parts.some((p) => p === '.' || p === '..')) return null;
  return `/${parts.join('/')}`;
}
