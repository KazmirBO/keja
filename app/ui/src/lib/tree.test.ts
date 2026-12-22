import { describe, expect, it } from 'vitest';
import { baseTop, buildTree, descendantIds, dropSpot, inherited, inheritsPassword, inheritsSshKey, limitedMatches, matches, treeRows, placeAmong, EDGE_SCROLL_MAX, edgeScrollSpeed } from './tree';
import { emptyFields, type FolderView, type HostView } from './api';

const folder = (id: string, name: string, parent: string | null, patch: Partial<ReturnType<typeof emptyFields>> = {}): FolderView => ({
  id, name, parent, fields: { ...emptyFields(), ...patch },
});
const host = (id: string, name: string, folderId: string | null): HostView => ({
  id, name, address: `${name}.example`, protocol: 'ssh', folder: folderId, favorite: false, notes: '', fields: emptyFields(),
});

describe('buildTree', () => {
  it('arranges folders and hosts, sorting in Polish order', () => {
    const folders = [folder('b', 'Łódź', null), folder('a', 'Zielona', null), folder('c', 'Sub', 'b')];
    const hosts = [host('1', 'zeta', 'b'), host('2', 'alpha', 'b'), host('3', 'root', null)];
    const { roots, rootHosts } = buildTree(folders, hosts);
    expect(roots.map((r) => r.folder.name)).toEqual(['Łódź', 'Zielona']);
    expect(roots[0].folders.map((f) => f.folder.name)).toEqual(['Sub']);
    expect(roots[0].hosts.map((h) => h.name)).toEqual(['alpha', 'zeta']);
    expect(rootHosts.map((h) => h.name)).toEqual(['root']);
  });

  it('elements with a nonexistent parent go to the root', () => {
    const { roots, rootHosts } = buildTree([folder('a', 'A', 'missing')], [host('1', 'h', 'missing')]);
    expect(roots).toHaveLength(1);
    expect(rootHosts).toHaveLength(1);
  });

  it('sorts Z-A on request, folders still before hosts', () => {
    const folders = [folder('a', 'Alfa', null), folder('b', 'Beta', null), folder('c', 'Sub', 'a')];
    const hosts = [host('1', 'alpha', 'a'), host('2', 'zeta', 'a'), host('3', 'one', null), host('4', 'two', null)];
    const { roots, rootHosts } = buildTree(folders, hosts, 'name_desc');
    expect(roots.map((r) => r.folder.name)).toEqual(['Beta', 'Alfa']);
    expect(roots[1].hosts.map((h) => h.name)).toEqual(['zeta', 'alpha']);
    expect(rootHosts.map((h) => h.name)).toEqual(['two', 'one']);
  });

  it('keeps the custom order and puts items without a place after it, by name', () => {
    const folders = [{ ...folder('a', 'Alfa', null), position: 1 }, { ...folder('b', 'Beta', null), position: 0 }, folder('c', 'Gamma', null)];
    const hosts = [
      { ...host('1', 'alpha', null), position: 2 }, { ...host('2', 'zeta', null), position: 0 },
      host('3', 'new-b', null), host('4', 'new-a', null), { ...host('5', 'mid', null), position: 1 },
    ];
    const { roots, rootHosts } = buildTree(folders, hosts, 'custom');
    expect(roots.map((r) => r.folder.name)).toEqual(['Beta', 'Alfa', 'Gamma']);
    expect(rootHosts.map((h) => h.name)).toEqual(['zeta', 'mid', 'alpha', 'new-a', 'new-b']);
    // The name orders ignore places.
    expect(buildTree(folders, hosts).rootHosts.map((h) => h.name)).toEqual(['alpha', 'mid', 'new-a', 'new-b', 'zeta']);
  });
});

describe('placeAmong', () => {
  it('moves an element before or after another one in the same group', () => {
    expect(placeAmong(['a', 'b', 'c', 'd'], 'd', 'b', false)).toEqual(['a', 'd', 'b', 'c']);
    expect(placeAmong(['a', 'b', 'c', 'd'], 'a', 'c', true)).toEqual(['b', 'c', 'a', 'd']);
  });
  it('leaves the order unchanged when an element is dropped on its own row', () => {
    expect(placeAmong(['a', 'b', 'c'], 'b', 'b', true)).toEqual(['a', 'b', 'c']);
    expect(placeAmong(['a', 'b', 'c'], 'b', 'b', false)).toEqual(['a', 'b', 'c']);
  });
  it('adds an element from another group, and at the end when the anchor is missing', () => {
    expect(placeAmong(['a', 'b'], 'x', 'a', true)).toEqual(['a', 'x', 'b']);
    expect(placeAmong(['a', 'b'], 'x', 'gone', false)).toEqual(['a', 'b', 'x']);
  });
});

describe('dropSpot', () => {
  it('splits a host row in halves', () => {
    expect(dropSpot(100, 100, 32, false)).toBe('before');
    expect(dropSpot(115, 100, 32, false)).toBe('before');
    expect(dropSpot(117, 100, 32, false)).toBe('after');
  });
  it('gives a folder row a middle third for dropping inside', () => {
    expect(dropSpot(105, 100, 30, true)).toBe('before');
    expect(dropSpot(109, 100, 30, true)).toBe('before');
    expect(dropSpot(111, 100, 30, true)).toBe('into');
    expect(dropSpot(119, 100, 30, true)).toBe('into');
    expect(dropSpot(121, 100, 30, true)).toBe('after');
  });
  it('puts a drop below an expanded folder row inside the folder', () => {
    expect(dropSpot(105, 100, 30, true, true)).toBe('before');
    expect(dropSpot(128, 100, 30, true, true)).toBe('into');
    expect(dropSpot(128, 100, 30, false, true)).toBe('after');
  });
});

describe('baseTop', () => {
  it('takes away the gap height when the gap is above the row', () => {
    expect(baseTop(112, { top: 100, height: 12 })).toBe(100);
  });
  it('keeps the row top when the gap is below the row or missing', () => {
    expect(baseTop(100, { top: 132, height: 12 })).toBe(100);
    expect(baseTop(100, null)).toBe(100);
  });
  it('keeps a place stable when the gap appears above the row', () => {
    // Pointer 14 px into a 32 px host row starting at 100: before. The gap (12 px) above the row
    // moves it to 112; in the layout without the gap the pointer is still in the upper half.
    expect(dropSpot(114, 100, 32, false)).toBe('before');
    expect(dropSpot(114, baseTop(112, { top: 100, height: 12 }), 32, false)).toBe('before');
  });
});

describe('descendantIds', () => {
  it('contains the folder and its descendants', () => {
    const f = [folder('a', 'A', null), folder('b', 'B', 'a'), folder('c', 'C', 'b'), folder('d', 'D', null)];
    expect([...descendantIds(f, 'a')].sort()).toEqual(['a', 'b', 'c']);
  });
});

describe('inherited', () => {
  const f = [folder('a', 'Company', null, { username: 'admin', port: 2222 }), folder('b', 'Sub', 'a', { port: 2200 })];
  it('takes the nearest value up the tree', () => {
    expect(inherited(f, 'b', 'port')).toEqual({ value: 2200, from: 'Sub' });
    expect(inherited(f, 'b', 'username')).toEqual({ value: 'admin', from: 'Company' });
    expect(inherited(f, 'b', 'domain')).toBeNull();
    expect(inherited(f, null, 'port')).toBeNull();
    // A level with the skipped value is jumped over, inheritance goes higher.
    expect(inherited(f, 'b', 'port', 2200)).toEqual({ value: 2222, from: 'Company' });
    expect(inherited(f, 'a', 'port', 2222)).toBeNull();
    expect(inherited(f, 'b', 'username', 'someone-else')).toEqual({ value: 'admin', from: 'Company' });
  });
  it('inherits the font size and the command after login from the parent folder', () => {
    const p = [folder('a', 'Company', null, { terminal_font_size: 16, ssh_login_command: 'tmux new -A -s main' }), folder('b', 'Sub', 'a')];
    expect(inherited(p, 'b', 'terminal_font_size')).toEqual({ value: 16, from: 'Company' });
    expect(inherited(p, 'b', 'ssh_login_command')).toEqual({ value: 'tmux new -A -s main', from: 'Company' });
    expect(inherited(p, null, 'terminal_font_size')).toBeNull();
  });
  it('inherits the RDP connection profile from the nearest folder that sets it', () => {
    const p = [folder('a', 'Company', null, { rdp_profile: 'slow' }), folder('b', 'Sub', 'a'), folder('c', 'Office', 'b', { rdp_profile: 'fast' })];
    expect(inherited(p, 'b', 'rdp_profile')).toEqual({ value: 'slow', from: 'Company' });
    expect(inherited(p, 'c', 'rdp_profile')).toEqual({ value: 'fast', from: 'Office' });
    // No level sets the profile: the value from Settings picks the view.
    expect(inherited([folder('x', 'X', null)], 'x', 'rdp_profile')).toBeNull();
  });
  it('does not loop on a cycle', () => {
    const cyc = [folder('a', 'A', 'b'), folder('b', 'B', 'a')];
    expect(inherited(cyc, 'a', 'port')).toBeNull();
  });
  it('detects an inherited SSH key in the hosts file', () => {
    const k = { has_ssh_key: true, ssh_key_algorithm: 'ssh-ed25519', ssh_key_fingerprint: 'SHA256:abc' };
    const p = [folder('a', 'A', null, k), folder('b', 'B', 'a'), folder('c', 'C', 'b', { has_ssh_key: true, ssh_key_algorithm: 'ssh-rsa', ssh_key_fingerprint: 'SHA256:xyz' })];
    expect(inheritsSshKey(p, 'b')).toEqual({ from: 'A', algorithm: 'ssh-ed25519', fingerprint: 'SHA256:abc' });
    expect(inheritsSshKey(p, 'c')?.from).toBe('C');
    expect(inheritsSshKey(p, 'a')?.from).toBe('A');
    expect(inheritsSshKey([folder('x', 'X', null)], 'x')).toBeNull();
    expect(inheritsSshKey(p, null)).toBeNull();
    const cyc = [folder('a', 'A', 'b'), folder('b', 'B', 'a')];
    expect(inheritsSshKey(cyc, 'a')).toBeNull();
  });
  it('inherits the SSH key path', () => {
    const p = [folder('a', 'Company', null, { ssh_key_path: '~/.ssh/id' }), folder('b', 'Sub', 'a')];
    expect(inherited(p, 'b', 'ssh_key_path')).toEqual({ value: '~/.ssh/id', from: 'Company' });
    expect(inherited([folder('x', 'X', null)], 'x', 'ssh_key_path')).toBeNull();
  });
  it('detects an inherited password', () => {
    const p = [folder('a', 'A', null, { has_password: true }), folder('b', 'B', 'a')];
    expect(inheritsPassword(p, 'b')).toBe('A');
    expect(inheritsPassword(p, null)).toBeNull();
  });
});

describe('matches', () => {
  it('searches in the name, address and notes regardless of case', () => {
    const h = { ...host('1', 'Server', null), notes: 'Database' };
    expect(matches(h, 'SERV')).toBe(true);
    expect(matches(h, 'example')).toBe(true);
    expect(matches(h, 'database')).toBe(true);
    expect(matches(h, 'zzz')).toBe(false);
    expect(matches(h, '  ')).toBe(true);
  });
});

describe('edgeScrollSpeed', () => {
  it('does not scroll in the middle of the list', () => {
    expect(edgeScrollSpeed(300, 100, 500)).toBe(0);
    expect(edgeScrollSpeed(141, 100, 500)).toBe(0);
    expect(edgeScrollSpeed(459, 100, 500)).toBe(0);
  });
  it('scrolls up at the top edge and down at the bottom, faster closer to the edge', () => {
    expect(edgeScrollSpeed(139, 100, 500)).toBeLessThan(0);
    expect(edgeScrollSpeed(461, 100, 500)).toBeGreaterThan(0);
    expect(Math.abs(edgeScrollSpeed(105, 100, 500))).toBeGreaterThan(Math.abs(edgeScrollSpeed(135, 100, 500)));
    expect(edgeScrollSpeed(100, 100, 500)).toBe(-EDGE_SCROLL_MAX);
    expect(edgeScrollSpeed(500, 100, 500)).toBe(EDGE_SCROLL_MAX);
  });
  it('a pointer outside the list scrolls at top speed', () => {
    expect(edgeScrollSpeed(20, 100, 500)).toBe(-EDGE_SCROLL_MAX);
    expect(edgeScrollSpeed(900, 100, 500)).toBe(EDGE_SCROLL_MAX);
  });
  it('in a short list each half scrolls its own way', () => {
    expect(edgeScrollSpeed(110, 100, 140)).toBeLessThan(0);
    expect(edgeScrollSpeed(130, 100, 140)).toBeGreaterThan(0);
  });
});

describe('rows of the tree', () => {
  const folders = [folder('a', 'Alfa', null), folder('b', 'Beta', null), folder('c', 'Sub', 'a'), folder('e', 'Empty', null)];
  const hosts = [host('1', 'web1', 'a'), host('2', 'web2', 'c'), host('3', 'db', 'b'), host('4', 'web3', null)];
  const tree = buildTree(folders, hosts);
  const keys = (rows: { key: string }[]) => rows.map((r) => r.key);

  it('gives visible rows in order, with the folder they lie in', () => {
    const rows = treeRows([hosts[2]], tree, (id) => id === 'a', null);
    expect(keys(rows)).toEqual(['fav-3', 'folder-a', 'folder-c', 'host-1', 'folder-b', 'folder-e', 'host-4']);
    expect(rows.find((r) => r.key === 'folder-c')?.parent).toBe('folder-a');
    expect(rows.find((r) => r.key === 'host-4')?.parent).toBeNull();
  });
  it('hides folders without a found host', () => {
    const found = limitedMatches(tree, 'web', 10);
    expect(keys(treeRows([], tree, () => true, (h) => found.ids.has(h.id)))).toEqual(['folder-a', 'folder-c', 'host-2', 'host-1', 'host-4']);
  });
  it('counts every match and keeps the first ones in tree order', () => {
    const found = limitedMatches(tree, 'web', 2);
    expect(found.total).toBe(3);
    expect([...found.ids]).toEqual(['2', '1']);
  });
});
