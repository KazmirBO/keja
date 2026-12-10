import { describe, expect, it } from 'vitest';
import { ancestors, childPath, decodeOsc7, displayName, openDirs, parentPath, refreshOrder, rows, sameListing, sortEntries, type DirState, type RemoteEntry } from './remoteTree';

const e = (name: string, kind: RemoteEntry['kind'] = 'file', size: number | null = null): RemoteEntry => ({ name, kind, size });

describe('ścieżki', () => {
  it('przodkowie, dziecko i rodzic', () => {
    expect(ancestors('/')).toEqual(['/']);
    expect(ancestors('/home/ala/dane')).toEqual(['/', '/home', '/home/ala', '/home/ala/dane']);
    expect(ancestors('/a//b/')).toEqual(['/', '/a', '/a/b']);
    expect(childPath('/', 'etc')).toBe('/etc');
    expect(childPath('/etc', 'ssh')).toBe('/etc/ssh');
    expect(parentPath('/etc/ssh')).toBe('/etc');
    expect(parentPath('/etc')).toBe('/');
    expect(parentPath('/')).toBe('/');
  });
});

describe('sortEntries', () => {
  it('katalogi i dowiązania do katalogów najpierw, potem według nazwy', () => {
    const sorted = sortEntries([e('zeta.txt'), e('Ala', 'dir'), e('beta', 'link_dir'), e('ąb.txt'), e('link', 'link')]);
    expect(sorted.map((x) => x.name)).toEqual(['Ala', 'beta', 'ąb.txt', 'link', 'zeta.txt']);
  });
});

describe('rows', () => {
  const dirs = new Map<string, DirState>([
    ['/', { status: 'ok', entries: [e('home', 'dir'), e('.ukryty'), e('etc', 'dir')], more: 0 }],
    ['/home', { status: 'ok', entries: [e('ala', 'dir'), e('plik', 'file', 10)], more: 2 }],
    ['/home/ala', { status: 'loading' }],
    ['/etc', { status: 'error', error: 'brak uprawnień' }],
  ]);

  it('spłaszcza rozwinięte katalogi z wierszami stanu', () => {
    const r = rows(dirs, new Set(['/', '/home', '/home/ala', '/etc']), false);
    expect(r.map((x) => `${x.depth} ${x.type} ${x.type === 'entry' ? x.path : x.text ?? x.count ?? ''}`)).toEqual([
      '0 entry /',
      '1 entry /etc',
      '2 error brak uprawnień',
      '1 entry /home',
      '2 entry /home/ala',
      '3 loading ',
      '2 entry /home/plik',
      '2 more 2',
    ]);
  });

  it('pokazuje pliki ukryte na życzenie, a zwinięty korzeń nie ma dzieci', () => {
    expect(rows(dirs, new Set(['/']), true).map((x) => x.type === 'entry' && x.name)).toEqual(['/', 'etc', 'home', '.ukryty']);
    expect(rows(dirs, new Set(), false)).toHaveLength(1);
  });

  it('pomija powtórzone, puste i niemożliwe nazwy (unikalne ścieżki wierszy)', () => {
    const d = new Map<string, DirState>([
      ['/', { status: 'ok', entries: [e('a'), e('a', 'dir'), e(''), e('b/c'), e('b', 'dir')], more: 0 }],
    ]);
    const paths = rows(d, new Set(['/']), false).map((x) => x.path);
    expect(paths).toEqual(['/', '/b', '/a']);
  });

  it('pusty katalog ma wiersz informacyjny', () => {
    const d = new Map<string, DirState>([['/', { status: 'ok', entries: [e('.tylko-ukryty')], more: 0 }]]);
    expect(rows(d, new Set(['/']), false).map((x) => x.type)).toEqual(['entry', 'empty']);
  });
});

describe('odświeżanie', () => {
  it('openDirs podaje widoczne rozwinięte katalogi, rodzica przed dziećmi', () => {
    const dirs = new Map<string, DirState>([
      ['/', { status: 'ok', entries: [e('home', 'dir'), e('etc', 'dir'), e('.cache', 'dir')], more: 0 }],
      ['/home', { status: 'ok', entries: [e('ala', 'dir')], more: 0 }],
      ['/home/ala', { status: 'ok', entries: [], more: 0 }],
      ['/home/ola', { status: 'ok', entries: [], more: 0 }],
    ]);
    // `/home/ola` zniknął z listy rodzica, `/.cache` jest ukryty, a `/etc` nie jest rozwinięty.
    const expanded = new Set(['/', '/home', '/home/ala', '/home/ola', '/.cache']);
    expect(openDirs(rows(dirs, expanded, false))).toEqual(['/', '/home', '/home/ala']);
    expect(openDirs(rows(dirs, expanded, true))).toEqual(['/', '/.cache', '/home', '/home/ala']);
    expect(openDirs(rows(dirs, new Set(), false))).toEqual([]);
  });

  it('sameListing porównuje nazwy, rodzaje i rozmiary bez względu na kolejność', () => {
    const a = { entries: [e('a', 'file', 1), e('b', 'dir')], more: 0 };
    expect(sameListing(a, { entries: [e('b', 'dir'), e('a', 'file', 1)], more: 0 })).toBe(true);
    expect(sameListing(a, { entries: [e('a', 'file', 2), e('b', 'dir')], more: 0 })).toBe(false);
    expect(sameListing(a, { entries: [e('a', 'file', 1), e('b', 'file')], more: 0 })).toBe(false);
    expect(sameListing(a, { entries: [e('a', 'file', 1), e('c', 'dir')], more: 0 })).toBe(false);
    expect(sameListing(a, { entries: [e('a', 'file', 1)], more: 0 })).toBe(false);
    expect(sameListing(a, { entries: [e('a', 'file', 1), e('b', 'dir')], more: 3 })).toBe(false);
    // Powtórzona nazwa nie może udawać innej pozycji.
    expect(sameListing({ entries: [e('a'), e('a')], more: 0 }, { entries: [e('a'), e('b')], more: 0 })).toBe(false);
  });

  it('refreshOrder przy limicie zaczyna od drogi do bieżącego katalogu terminala', () => {
    const open = ['/', '/etc', '/home', '/home/ala', '/var'];
    expect(refreshOrder(open, '/home/ala')).toEqual(open);
    expect(refreshOrder(open, '/home/ala', 4)).toEqual(['/', '/home', '/home/ala', '/etc']);
    expect(refreshOrder(open, null, 2)).toEqual(['/', '/etc']);
  });
});

describe('decodeOsc7', () => {
  it('czyta ścieżkę z adresu file://', () => {
    expect(decodeOsc7('file://serwer/home/ala/moje%20pliki')).toBe('/home/ala/moje pliki');
    expect(decodeOsc7('file:///tmp/')).toBe('/tmp');
    expect(decodeOsc7('file://h/')).toBe('/');
    expect(decodeOsc7('file://h/%C5%BC%C3%B3%C5%82w')).toBe('/żółw');
  });

  it('odrzuca inne treści i znaki sterujące', () => {
    expect(decodeOsc7('http://h/x')).toBeNull();
    expect(decodeOsc7('/bez/schematu')).toBeNull();
    expect(decodeOsc7('file://h/a%0Ab')).toBeNull();
    expect(decodeOsc7('file://h/%E0%A4%A')).toBeNull();
  });

  it('przyjmuje tylko ścieżkę kanoniczną o ograniczonej długości', () => {
    expect(decodeOsc7('file://h//usr//bin/')).toBe('/usr/bin');
    expect(decodeOsc7('file://h/usr/bin/./.')).toBeNull();
    expect(decodeOsc7('file://h/tmp/../etc')).toBeNull();
    expect(decodeOsc7(`file://h${'/proc/self/root'.repeat(30)}`)).toBeNull();
    expect(decodeOsc7(`file://h/${'a'.repeat(5000)}`)).toBeNull();
    expect(decodeOsc7(`file://h${'/a'.repeat(64)}`)).toBe('/a'.repeat(64));
  });
});

describe('displayName', () => {
  it('pokazuje niewidoczne znaki sterujące i znaki kierunku tekstu', () => {
    expect(displayName('raport.pdf')).toBe('raport.pdf');
    expect(displayName('zażółć gęślą')).toBe('zażółć gęślą');
    expect(displayName('faktura\u202efdp.exe')).toBe('faktura\\u202Efdp.exe');
    expect(displayName('a\u2066b\u2069\u200f')).toBe('a\\u2066b\\u2069\\u200F');
    expect(displayName('deploy.sh\x1b[201~x\r')).toBe('deploy.sh\\u001B[201~x\\u000D');
    expect(displayName('/srv/a\nb')).toBe('/srv/a\\u000Ab');
  });
});
