import { describe, expect, it } from 'vitest';
import { setLanguage } from './i18n/index.svelte';
import { changeText, diffCount, diffGroups, diffIntro, diffIsEmpty, extraLines, type DiffItem, type DocDiff } from './syncDiff';

// The expected texts here are in Polish (also the Polish plural forms), and the default language is
// English.
setLanguage('pl');

const item = (over: Partial<DiffItem>): DiffItem => ({
  id: 'x', name: 'db', path: 'Company', address: '10.0.0.5', protocol: 'ssh', side: 'changed', changes: [], ...over,
});
const empty: DocDiff = { folders: [], hosts: [], defaults: [], trusted_local_only: 0, trusted_remote_only: 0, settings_differ: false, mfa_differ: false, snippets_differ: false };

describe('changeText', () => {
  it('gives both values where they are not a secret', () => {
    expect(changeText({ kind: 'name', local: 'db', remote: 'database' })).toBe('nazwa: u Ciebie „db”, w folderze „database”');
    expect(changeText({ kind: 'address', local: '10.0.0.5', remote: '10.0.0.50' })).toBe('adres: u Ciebie „10.0.0.5”, w folderze „10.0.0.50”');
    expect(changeText({ kind: 'protocol', local: 'ssh', remote: 'rdp' })).toBe('protokół: u Ciebie „SSH”, w folderze „RDP”');
    expect(changeText({ kind: 'location', local: 'Company / Production', remote: '' }))
      .toBe('położenie: u Ciebie „Company / Production”, w folderze „najwyższy poziom”');
  });
  it('gives only the name for fields with sensitive values', () => {
    expect(changeText({ kind: 'part', part: 'passwords' })).toBe('hasło');
    expect(changeText({ kind: 'part', part: 'ssh_keys' })).toBe('klucz prywatny SSH');
    expect(changeText({ kind: 'part', part: 'login_command' })).toBe('polecenie po zalogowaniu');
    expect(changeText({ kind: 'notes' })).toBe('notatki');
    expect(changeText({ kind: 'favorite' })).toBe('oznaczenie ulubionego');
    const forward = { kind: 'remote' as const, bind: '0.0.0.0', port: 2222, host: 'localhost', host_port: 22, enabled: true };
    expect(changeText({ kind: 'forwards', local: [], remote: [forward, { ...forward, port: 2223, enabled: false }] })).toBe(
      'przekierowania portów: u Ciebie brak; w folderze R 0.0.0.0:2222 → localhost:22, R 0.0.0.0:2223 → localhost:22 (wyłączone)');
  });
});

describe('diffGroups', () => {
  it('groups by side, folders before hosts, without empty groups', () => {
    const d: DocDiff = {
      ...empty,
      folders: [item({ id: 'f', name: 'Test', side: 'remote_only', address: null, protocol: null })],
      hosts: [item({ id: 'a', side: 'remote_only' }), item({ id: 'b', side: 'changed' })],
    };
    const g = diffGroups(d);
    expect(g.map((x) => x.title)).toEqual(['Tylko w folderze', 'Różnią się']);
    expect(g[0].rows.map((r) => [r.type, r.id])).toEqual([['folder', 'f'], ['host', 'a']]);
    expect(g[1].rows.map((r) => r.id)).toEqual(['b']);
    expect(diffGroups(empty)).toEqual([]);
  });
});

describe('summaries', () => {
  it('other differences', () => {
    expect(extraLines(empty)).toEqual([]);
    expect(extraLines({ ...empty, defaults: ['options', 'passwords'], trusted_local_only: 1, trusted_remote_only: 2, settings_differ: true })).toEqual([
      'Ustawienia domyślne drzewa: opcje połączenia, hasło.',
      'Zaufane klucze i certyfikaty: 1 tylko u Ciebie, 2 tylko w folderze.',
      'Ustawienia programu różnią się.',
    ]);
  });
  it('empty result', () => {
    expect(diffIsEmpty(empty)).toBe(true);
    expect(diffIsEmpty({ ...empty, settings_differ: true })).toBe(false);
    expect(diffIsEmpty({ ...empty, mfa_differ: true })).toBe(false);
    expect(extraLines({ ...empty, mfa_differ: true })).toEqual(['Różni się wymóg dodatkowego składnika przy otwieraniu pliku.']);
    expect(diffIsEmpty({ ...empty, snippets_differ: true })).toBe(false);
    expect(extraLines({ ...empty, snippets_differ: true })).toEqual(['Różnią się fragmenty komend.']);
    expect(diffIsEmpty({ ...empty, hosts: [item({})] })).toBe(false);
  });
  it('number of entries with plural forms', () => {
    expect(diffCount({ ...empty, hosts: [item({})], folders: [] })).toBe('1 host i 0 katalogów');
    expect(diffCount({ ...empty, hosts: [item({}), item({}), item({})], folders: [item({}), item({})] })).toBe('3 hosty i 2 katalogi');
  });
  it('the description of the effect depends on the state', () => {
    expect(diffIntro('remote_changes')).toMatch('pobierze wersję z folderu');
    expect(diffIntro('local_changes')).toMatch('wyśle Twoją wersję');
    expect(diffIntro('conflict')).toMatch('kopia konfliktu');
    expect(diffIntro('in_sync')).toBe('');
    expect(diffIntro(null)).toBe('');
  });
});
