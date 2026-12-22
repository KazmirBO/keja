import type { FieldsIo, FolderView, HostView, Id, TreeSort } from './api';

export interface FolderNode {
  folder: FolderView;
  folders: FolderNode[];
  hosts: HostView[];
}

/**
 * Comparison of names in Polish alphabetical order. One shared object instead of `localeCompare(x, 'pl')`,
 * which builds the order anew at every comparison; the first creation loads locale data and can be slow (on a
 * cold Windows CI machine it took a few seconds), so it happens once, when the module loads.
 */
export const compareText = new Intl.Collator('pl').compare;
const byName = <T extends { name: string }>(a: T, b: T) => compareText(a.name, b.name);

type Placed = { name: string; position?: number | null };

/**
 * Comparison of siblings in the chosen order of the tree. In the custom order the placed items come
 * first, by place, and the rest after them by name (a new host lands at the end of its folder).
 */
export function siblingOrder(sort: TreeSort): (a: Placed, b: Placed) => number {
  if (sort === 'name_desc') return (a, b) => compareText(b.name, a.name);
  if (sort === 'custom') {
    return (a, b) => {
      const pa = a.position ?? Infinity, pb = b.position ?? Infinity;
      return pa !== pb ? (pa < pb ? -1 : 1) : compareText(a.name, b.name);
    };
  }
  return byName;
}

/**
 * New order of a group of siblings after dropping `moved` before or after `anchor`. `siblings` is
 * the group as shown; `moved` may come from another group (then it joins this one).
 */
export function placeAmong(siblings: Id[], moved: Id, anchor: Id, after: boolean): Id[] {
  // Dropped on its own row: the element stays where it is (without this it went to the end).
  if (moved === anchor) return [...siblings];
  const out = siblings.filter((id) => id !== moved);
  const i = out.indexOf(anchor);
  if (i < 0) return [...out, moved];
  out.splice(after ? i + 1 : i, 0, moved);
  return out;
}

/**
 * Where a drop on a row lands in the custom order, from the pointer height `y` in a row starting at
 * `top` with `height`: a host row is split in halves (before, after), a folder row has a middle
 * third that puts the element inside the folder. An expanded folder with visible content has no
 * `after` part: the place right below its row is inside it, and the place after the whole subtree is
 * reached through the next row (#55).
 */
export function dropSpot(y: number, top: number, height: number, folder: boolean, open = false): 'before' | 'after' | 'into' {
  const at = (y - top) / height;
  if (!folder) return at < 0.5 ? 'before' : 'after';
  return at < 1 / 3 ? 'before' : at > 2 / 3 && !open ? 'after' : 'into';
}

/**
 * Top of a row as if the drop gap were not shown. The gap moves the rows below it, so the place is
 * computed in the layout without it: otherwise showing or hiding the gap would move the row under
 * the pointer and the place would jump between before, inside and after (#55).
 */
export function baseTop(rowTop: number, gap: { top: number; height: number } | null): number {
  return gap && gap.top < rowTop ? rowTop - gap.height : rowTop;
}

/** Builds the tree from flat lists; elements with a damaged parent go to the root. */
export function buildTree(
  folders: FolderView[], hosts: HostView[], sort: TreeSort = 'name',
): { roots: FolderNode[]; rootHosts: HostView[] } {
  const nodes = new Map<Id, FolderNode>(folders.map((f) => [f.id, { folder: f, folders: [], hosts: [] }]));
  const roots: FolderNode[] = [];
  for (const n of nodes.values()) {
    const parent = n.folder.parent ? nodes.get(n.folder.parent) : undefined;
    (parent ? parent.folders : roots).push(n);
  }
  const rootHosts: HostView[] = [];
  for (const h of hosts) {
    const parent = h.folder ? nodes.get(h.folder) : undefined;
    (parent ? parent.hosts : rootHosts).push(h);
  }
  const order = siblingOrder(sort);
  const arrange = (list: FolderNode[]) => {
    list.sort((a, b) => order(a.folder, b.folder));
    for (const n of list) {
      n.hosts.sort(order);
      arrange(n.folders);
    }
  };
  arrange(roots);
  rootHosts.sort(order);
  return { roots, rootHosts };
}

/** Identifiers of a folder and all its descendants (for blocking a move into itself). */
export function descendantIds(folders: FolderView[], id: Id): Set<Id> {
  const out = new Set<Id>([id]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const f of folders) {
      if (f.parent && out.has(f.parent) && !out.has(f.id)) {
        out.add(f.id);
        grew = true;
      }
    }
  }
  return out;
}

/** A visible row of the tree: `key` is unique also for a favorite, which is shown twice. */
export interface TreeRow {
  key: string;
  kind: 'host' | 'folder';
  id: Id;
  /** Key of the folder row it lies in. */
  parent: string | null;
}

/**
 * Visible rows from top to bottom, for walking through them with the keyboard. `shown` is the filter
 * (`null` without one): folders without a found host are then hidden.
 */
export function treeRows(
  favorites: HostView[], tree: { roots: FolderNode[]; rootHosts: HostView[] },
  open: (id: Id) => boolean, shown: ((h: HostView) => boolean) | null,
): TreeRow[] {
  const out: TreeRow[] = favorites.map((h) => ({ key: `fav-${h.id}`, kind: 'host', id: h.id, parent: null }));
  const addHosts = (hosts: HostView[], parent: string | null) => {
    for (const h of hosts) if (!shown || shown(h)) out.push({ key: `host-${h.id}`, kind: 'host', id: h.id, parent });
  };
  const walk = (n: FolderNode, parent: string | null) => {
    if (shown && !hasShown(n, shown)) return;
    const key = `folder-${n.folder.id}`;
    out.push({ key, kind: 'folder', id: n.folder.id, parent });
    if (!open(n.folder.id)) return;
    for (const c of n.folders) walk(c, key);
    addHosts(n.hosts, key);
  };
  for (const n of tree.roots) walk(n, null);
  addHosts(tree.rootHosts, null);
  return out;
}

/** Whether a folder has a found host at any depth. */
export function hasShown(n: FolderNode, shown: (h: HostView) => boolean): boolean {
  return n.hosts.some(shown) || n.folders.some((c) => hasShown(c, shown));
}

/** Hosts matching the query: how many there are, and the first `limit` of them in tree order. */
export function limitedMatches(
  tree: { roots: FolderNode[]; rootHosts: HostView[] }, query: string, limit: number,
): { ids: Set<Id>; total: number } {
  const ids = new Set<Id>();
  let total = 0;
  const take = (hosts: HostView[]) => {
    for (const h of hosts) {
      if (!matches(h, query)) continue;
      total++;
      if (ids.size < limit) ids.add(h.id);
    }
  };
  const walk = (n: FolderNode) => {
    n.folders.forEach(walk);
    take(n.hosts);
  };
  tree.roots.forEach(walk);
  take(tree.rootHosts);
  return { ids, total };
}

export function matches(h: HostView, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [h.name, h.address, h.notes].some((s) => s.toLowerCase().includes(q));
}

export type InheritableKey =
  | 'port' | 'username' | 'domain' | 'jump_host' | 'terminal_scheme' | 'rdp_multimon' | 'rdp_kerberos' | 'rdp_kdc' | 'rdp_profile' | 'rdp_webauthn' | 'rdp_smartcard' | 'rdp_audio' | 'rdp_clipboard' | 'rdp_scale' | 'ssh_key_path' | 'ssh_term' | 'ssh_legacy' | 'terminal_font_size' | 'ssh_login_command' | 'cli_port' | 'cli_shell' | 'ftp_plain';

/**
 * Inherited value for a field, counting from the folder `start` upward. The password is skipped:
 * the frontend only knows the fact that it exists. A level with the value `skip` is skipped and
 * inheritance goes on (a bastion pointing at the host being edited, like in `Tree::resolve` on the
 * backend side).
 */
export function inherited(
  folders: FolderView[], start: Id | null, key: InheritableKey, skip?: FieldsIo[InheritableKey],
): { value: NonNullable<FieldsIo[InheritableKey]>; from: string } | null {
  return firstUp(folders, start, (f) => {
    const v = f.fields[key];
    return v !== null && v !== undefined && v !== skip ? { value: v, from: f.name } : null;
  });
}

/**
 * First non-empty result of `pick` going from the folder `start` upward; a loop in the tree ends the
 * walk.
 */
function firstUp<T>(folders: FolderView[], start: Id | null, pick: (f: FolderView) => T | null): T | null {
  const map = new Map(folders.map((f) => [f.id, f]));
  const seen = new Set<Id>();
  let cur = start ? map.get(start) : undefined;
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id);
    const v = pick(cur);
    if (v !== null) return v;
    cur = cur.parent ? map.get(cur.parent) : undefined;
  }
  return null;
}

export function inheritsPassword(folders: FolderView[], start: Id | null): string | null {
  return firstUp(folders, start, (f) => (f.fields.has_password ? f.name : null));
}

/** First folder upward (from `start`) that has an SSH key stored in the hosts file. */
export function inheritsSshKey(
  folders: FolderView[], start: Id | null,
): { from: string; algorithm: string; fingerprint: string } | null {
  return firstUp(folders, start, (f) =>
    f.fields.has_ssh_key
      ? { from: f.name, algorithm: f.fields.ssh_key_algorithm ?? '', fingerprint: f.fields.ssh_key_fingerprint ?? '' }
      : null);
}

/** Zone at the edge of the list (in pixels) in which a dragged element scrolls the list. */
export const EDGE_SCROLL_ZONE = 40;
/** Largest scroll step per frame (in pixels), right at the edge. */
export const EDGE_SCROLL_MAX = 14;

/** Scroll step of the list per frame for a pointer at height `y` while dragging: negative at the
 * top edge, positive at the bottom, zero in the middle. The closer to the edge, the faster; a
 * pointer outside the list scrolls at top speed. */
export function edgeScrollSpeed(y: number, top: number, bottom: number): number {
  const speed = (distance: number) =>
    Math.ceil(((EDGE_SCROLL_ZONE - Math.max(0, distance)) / EDGE_SCROLL_ZONE) * EDGE_SCROLL_MAX);
  // List shorter than two zones: only the half closer to the given edge scrolls.
  const zone = Math.min(EDGE_SCROLL_ZONE, (bottom - top) / 2);
  if (y - top < zone) return -speed(y - top);
  if (bottom - y < zone) return speed(bottom - y);
  return 0;
}
