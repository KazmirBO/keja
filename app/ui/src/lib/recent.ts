import type { HostView, Id } from './api';
import { compareText, matches } from './tree';

// Recently used hosts: a list of identifiers on this machine (local storage, like expanded
// folders), not in the encrypted file. Saving in the file would change it at every connection, so
// it would rotate backups and send the file to the sync folder. The list carries identifiers only,
// without names and addresses.

const KEY = 'mrm.recent';
/** The list remembers this many hosts and quick connect shows this many rows. */
export const MAX_RECENT = 8;
/** Upper limit of the identifier length in the saved value; a longer entry is a damaged value. */
const MAX_ID_LENGTH = 128;

/** List with `id` at the start, without repeats, at most `max` entries. */
export function pushRecent(list: readonly Id[], id: Id, max: number = MAX_RECENT): Id[] {
  return [id, ...list.filter((x) => x !== id)].slice(0, Math.max(0, max));
}

/** Turns the value from local storage into a list; an invalid value gives an empty list. */
export function parseRecent(text: string | null): Id[] {
  if (!text) return [];
  try {
    const value: unknown = JSON.parse(text);
    if (!Array.isArray(value)) return [];
    const ids = value.filter((x): x is Id => typeof x === 'string' && x.length > 0 && x.length <= MAX_ID_LENGTH);
    return [...new Set(ids)].slice(0, MAX_RECENT);
  } catch {
    return [];
  }
}

/** Reads the list from local storage; no storage or no value gives an empty list. */
export function loadRecent(): Id[] {
  try {
    return parseRecent(localStorage.getItem(KEY));
  } catch {
    return [];
  }
}

/**
 * Saves the list; missing local storage is silent (the list then works until the program is
 * closed).
 */
export function saveRecent(list: readonly Id[]) {
  try {
    localStorage.setItem(KEY, JSON.stringify(list));
  } catch {
    /* no local storage */
  }
}

/**
 * Rows of quick connect. Without a query recently used hosts come first (newest first), then the
 * rest: favorites, then by name. With a query the order does not depend on history, so that the
 * same text always gives the same first result. Identifiers of hosts that no longer exist (removed
 * or from another file) are skipped.
 */
export function quickResults(hosts: readonly HostView[], query: string, recent: readonly Id[], limit: number = MAX_RECENT): HostView[] {
  const byName = (a: HostView, b: HostView) => Number(b.favorite) - Number(a.favorite) || compareText(a.name, b.name);
  if (query.trim()) return hosts.filter((h) => matches(h, query)).sort(byName).slice(0, limit);
  const byId = new Map(hosts.map((h) => [h.id, h]));
  const first = recent.map((id) => byId.get(id)).filter((h): h is HostView => h !== undefined);
  const seen = new Set(first.map((h) => h.id));
  return [...first, ...hosts.filter((h) => !seen.has(h.id)).sort(byName)].slice(0, limit);
}
