import { describe, expect, it } from 'vitest';
import { ancestors, childPath, decodeOsc7, displayName, linkHintParts, openDirs, parentPath, refreshOrder, rows, sameListing, sortEntries, type DirState, type RemoteEntry } from './remoteTree';

const e = (name: string, kind: RemoteEntry['kind'] = 'file', size: number | null = null): RemoteEntry => ({ name, kind, size });

describe('paths', () => {
  it('ancestors, child and parent', () => {
    expect(ancestors('/')).toEqual(['/']);
    expect(ancestors('/home/alice/data')).toEqual(['/', '/home', '/home/alice', '/home/alice/data']);
    expect(ancestors('/a//b/')).toEqual(['/', '/a', '/a/b']);
    expect(childPath('/', 'etc')).toBe('/etc');
    expect(childPath('/etc', 'ssh')).toBe('/etc/ssh');
    expect(parentPath('/etc/ssh')).toBe('/etc');
    expect(parentPath('/etc')).toBe('/');
    expect(parentPath('/')).toBe('/');
  });
});

describe('sortEntries', () => {
  it('directories and symlinks to directories first, then by name', () => {
    const sorted = sortEntries([e('zeta.txt'), e('Ala', 'dir'), e('beta', 'link_dir'), e('ąb.txt'), e('link', 'link')]);
    expect(sorted.map((x) => x.name)).toEqual(['Ala', 'beta', 'ąb.txt', 'link', 'zeta.txt']);
  });
});

describe('rows', () => {
  const dirs = new Map<string, DirState>([
    ['/', { status: 'ok', entries: [e('home', 'dir'), e('.hidden'), e('etc', 'dir')], more: 0 }],
    ['/home', { status: 'ok', entries: [e('alice', 'dir'), e('notes', 'file', 10)], more: 2 }],
    ['/home/alice', { status: 'loading' }],
    ['/etc', { status: 'error', error: 'permission denied' }],
  ]);

  it('flattens expanded directories with state rows', () => {
    const r = rows(dirs, new Set(['/', '/home', '/home/alice', '/etc']), false);
    expect(r.map((x) => `${x.depth} ${x.type} ${x.type === 'entry' ? x.path : x.text ?? x.count ?? ''}`)).toEqual([
      '0 entry /',
      '1 entry /etc',
      '2 error permission denied',
      '1 entry /home',
      '2 entry /home/alice',
      '3 loading ',
      '2 entry /home/notes',
      '2 more 2',
    ]);
  });

  it('shows hidden files on request, and a collapsed root has no children', () => {
    expect(rows(dirs, new Set(['/']), true).map((x) => x.type === 'entry' && x.name)).toEqual(['/', 'etc', 'home', '.hidden']);
    expect(rows(dirs, new Set(), false)).toHaveLength(1);
  });

  it('skips repeated, empty and impossible names (unique row paths)', () => {
    const d = new Map<string, DirState>([
      ['/', { status: 'ok', entries: [e('a'), e('a', 'dir'), e(''), e('b/c'), e('b', 'dir')], more: 0 }],
    ]);
    const paths = rows(d, new Set(['/']), false).map((x) => x.path);
    expect(paths).toEqual(['/', '/b', '/a']);
  });

  it('an empty directory has an information row, and one with only hidden files another', () => {
    const d = new Map<string, DirState>([['/', { status: 'ok', entries: [], more: 0 }]]);
    expect(rows(d, new Set(['/']), false).map((x) => x.type)).toEqual(['entry', 'empty']);
    d.set('/', { status: 'ok', entries: [e('.only-hidden')], more: 0 });
    expect(rows(d, new Set(['/']), false).map((x) => x.type)).toEqual(['entry', 'hidden']);
  });

  const line = (x: ReturnType<typeof rows>[number]) => `${x.depth} ${x.type} ${x.path}`;

  it('shows the way to the current directory through directories that cannot be read', () => {
    const way = new Set(['/', '/home', '/home/u']);
    const d = new Map<string, DirState>([
      ['/', { status: 'ok', entries: [e('home', 'dir')], more: 0 }],
      ['/home', { status: 'error', error: 'permission denied' }],
      ['/home/u', { status: 'ok', entries: [e('a')], more: 0 }],
    ]);
    const shown = ['0 entry /', '1 entry /home', '2 error /home', '2 entry /home/u', '3 entry /home/u/a'];
    expect(rows(d, way, false, '/home/u').map(line)).toEqual(shown);
    expect(openDirs(rows(d, way, false, '/home/u'))).toEqual(['/', '/home', '/home/u']);
    // It stays while the closed directory is read again.
    d.set('/home', { status: 'loading' });
    expect(rows(d, way, false, '/home/u').map(line)).toEqual(shown.map((x) => x.replace('error', 'loading')));
    // Two closed directories in a row.
    const deep = new Map<string, DirState>([...d, ['/home/u', { status: 'error', error: 'x' }], ['/home/u/w', { status: 'ok', entries: [], more: 0 }]]);
    expect(rows(deep, new Set([...way, '/home/u/w']), false, '/home/u/w').map((x) => x.path)).toContain('/home/u/w');
    // Nothing known below, or the terminal is elsewhere: only the state row.
    d.set('/home/u', { status: 'error', error: 'x' });
    expect(rows(d, way, false, '/home/u').map(line)).toHaveLength(3);
    d.set('/home/u', { status: 'ok', entries: [], more: 0 });
    expect(rows(d, way, false, '/home2').map(line)).toHaveLength(3);
  });

  it('shows the way to the current directory beyond the limit of a listing, once', () => {
    const way = new Set(['/', '/u']);
    const d = new Map<string, DirState>([
      ['/', { status: 'ok', entries: [e('a', 'dir')], more: 7 }],
      ['/u', { status: 'ok', entries: [e('x')], more: 0 }],
    ]);
    expect(rows(d, way, false, '/u').map(line)).toEqual(['0 entry /', '1 entry /a', '1 entry /u', '2 entry /u/x', '1 more /']);
    expect(rows(d, way, false, '/u').at(-1)).toMatchObject({ count: 6 });
    d.set('/', { status: 'ok', entries: [e('a', 'dir'), e('u', 'dir')], more: 7 });
    expect(rows(d, way, false, '/u').filter((x) => x.type === 'entry' && x.path === '/u')).toHaveLength(1);
    // A complete listing without it: the directory is gone.
    d.set('/', { status: 'ok', entries: [e('a', 'dir')], more: 0 });
    expect(rows(d, way, false, '/u').map((x) => x.path)).not.toContain('/u');
  });

  it('shows hidden directories on the way to the current directory', () => {
    const d = new Map<string, DirState>([
      ['/', { status: 'ok', entries: [e('.config', 'dir'), e('.cache', 'dir')], more: 0 }],
      ['/.config', { status: 'ok', entries: [e('app', 'dir')], more: 0 }],
    ]);
    const paths = rows(d, new Set(['/', '/.config']), false, '/.config/app').map((x) => x.path);
    expect(paths).toEqual(['/', '/.config', '/.config/app']);
  });
});

describe('refreshing', () => {
  it('openDirs gives the visible expanded directories, a parent before its children', () => {
    const dirs = new Map<string, DirState>([
      ['/', { status: 'ok', entries: [e('home', 'dir'), e('etc', 'dir'), e('.cache', 'dir')], more: 0 }],
      ['/home', { status: 'ok', entries: [e('alice', 'dir')], more: 0 }],
      ['/home/alice', { status: 'ok', entries: [], more: 0 }],
      ['/home/bob', { status: 'ok', entries: [], more: 0 }],
    ]);
    // `/home/bob` disappeared from the parent's list, `/.cache` is hidden, and `/etc` is not
    // expanded.
    const expanded = new Set(['/', '/home', '/home/alice', '/home/bob', '/.cache']);
    expect(openDirs(rows(dirs, expanded, false))).toEqual(['/', '/home', '/home/alice']);
    expect(openDirs(rows(dirs, expanded, true))).toEqual(['/', '/.cache', '/home', '/home/alice']);
    expect(openDirs(rows(dirs, new Set(), false))).toEqual([]);
  });

  it('sameListing compares names, kinds and sizes regardless of order', () => {
    const a = { entries: [e('a', 'file', 1), e('b', 'dir')], more: 0 };
    expect(sameListing(a, { entries: [e('b', 'dir'), e('a', 'file', 1)], more: 0 })).toBe(true);
    expect(sameListing(a, { entries: [e('a', 'file', 2), e('b', 'dir')], more: 0 })).toBe(false);
    expect(sameListing(a, { entries: [e('a', 'file', 1), e('b', 'file')], more: 0 })).toBe(false);
    expect(sameListing(a, { entries: [e('a', 'file', 1), e('c', 'dir')], more: 0 })).toBe(false);
    expect(sameListing(a, { entries: [e('a', 'file', 1)], more: 0 })).toBe(false);
    expect(sameListing(a, { entries: [e('a', 'file', 1), e('b', 'dir')], more: 3 })).toBe(false);
    // A repeated name must not pass for another entry.
    expect(sameListing({ entries: [e('a'), e('a')], more: 0 }, { entries: [e('a'), e('b')], more: 0 })).toBe(false);
  });

  it('refreshOrder at the limit starts with the way to the current directory of the terminal', () => {
    const open = ['/', '/etc', '/home', '/home/alice', '/var'];
    expect(refreshOrder(open, '/home/alice')).toEqual(open);
    expect(refreshOrder(open, '/home/alice', 4)).toEqual(['/', '/home', '/home/alice', '/etc']);
    expect(refreshOrder(open, null, 2)).toEqual(['/', '/etc']);
  });
});

describe('decodeOsc7', () => {
  it('reads the path from a file:// address', () => {
    expect(decodeOsc7('file://server/home/alice/my%20files')).toBe('/home/alice/my files');
    expect(decodeOsc7('file:///tmp/')).toBe('/tmp');
    expect(decodeOsc7('file://h/')).toBe('/');
    expect(decodeOsc7('file://h/%C5%BC%C3%B3%C5%82w')).toBe('/żółw');
  });

  it('rejects other content and control characters', () => {
    expect(decodeOsc7('http://h/x')).toBeNull();
    expect(decodeOsc7('/no/scheme')).toBeNull();
    expect(decodeOsc7('file://h/a%0Ab')).toBeNull();
    expect(decodeOsc7('file://h/%E0%A4%A')).toBeNull();
  });

  it('accepts only a canonical path of limited length', () => {
    expect(decodeOsc7('file://h//usr//bin/')).toBe('/usr/bin');
    expect(decodeOsc7('file://h/usr/bin/./.')).toBeNull();
    expect(decodeOsc7('file://h/tmp/../etc')).toBeNull();
    expect(decodeOsc7(`file://h${'/proc/self/root'.repeat(30)}`)).toBeNull();
    expect(decodeOsc7(`file://h/${'a'.repeat(5000)}`)).toBeNull();
    expect(decodeOsc7(`file://h${'/a'.repeat(64)}`)).toBe('/a'.repeat(64));
  });
});

describe('displayName', () => {
  it('shows invisible control characters and text direction characters', () => {
    expect(displayName('report.pdf')).toBe('report.pdf');
    expect(displayName('zażółć gęślą')).toBe('zażółć gęślą');
    expect(displayName('invoice\u202efdp.exe')).toBe('invoice\\u202Efdp.exe');
    expect(displayName('a\u2066b\u2069\u200f')).toBe('a\\u2066b\\u2069\\u200F');
    expect(displayName('deploy.sh\x1b[201~x\r')).toBe('deploy.sh\\u001B[201~x\\u000D');
    expect(displayName('/srv/a\nb')).toBe('/srv/a\\u000Ab');
  });
});

describe('linkHintParts', () => {
  it('keeps the host apart from the rest', () => {
    expect(linkHintParts('https://example.com:8443/a/b?c=1')).toEqual({ head: 'https://example.com:8443', tail: '/a/b?c=1' });
    expect(linkHintParts('https://example.com')).toEqual({ head: 'https://example.com', tail: '' });
    expect(linkHintParts('mailto:a@b')).toEqual({ head: 'mailto:a@b', tail: '' });
  });

  it('shows hidden characters in both parts', () => {
    expect(linkHintParts('https://bank.example\u202e.evil/x\u200f')).toEqual({
      head: 'https://bank.example\\u202E.evil',
      tail: '/x\\u200F',
    });
  });
});
