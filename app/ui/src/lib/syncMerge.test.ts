import { describe, expect, it } from 'vitest';
import { setLanguage } from './i18n/index.svelte';
import { choicesFor, conflictTitle, editsText, keyId, planSummary, type MergeConflict } from './syncMerge';

// The expected texts here are in Polish (also the Polish plural forms), and the default language is
// English.
setLanguage('pl');

const conflict = (over: Partial<MergeConflict>): MergeConflict => ({
  key: { kind: 'host', id: 'h1' }, local: 'changed', remote: 'changed', item: null, parts: [], ...over,
});

describe('keyId', () => {
  it('is stable and different for every kind of item', () => {
    const ids = [
      keyId({ kind: 'host', id: 'a' }),
      keyId({ kind: 'folder', id: 'a' }),
      keyId({ kind: 'defaults' }),
      keyId({ kind: 'settings' }),
      keyId({ kind: 'mfa' }),
      keyId({ kind: 'trusted', protocol: 'ssh', host: 'srv', port: 22 }),
      keyId({ kind: 'trusted', protocol: 'rdp', host: 'srv', port: 22 }),
      keyId({ kind: 'trusted', protocol: 'ssh', host: 'srv', port: 22, via: 'gw:22' }),
      keyId({ kind: 'snippet', id: 'a' }),
    ];
    expect(new Set(ids).size).toBe(ids.length);
    expect(keyId({ kind: 'host', id: 'a' })).toBe('host:a');
  });
});

describe('texts', () => {
  it('names the items that are not folders or hosts', () => {
    expect(conflictTitle(conflict({ key: { kind: 'trusted', protocol: 'ssh', host: 'srv', port: 2222 } })))
      .toBe('Zaufany klucz SSH srv:2222');
    expect(conflictTitle(conflict({ key: { kind: 'trusted', protocol: 'ssh', host: 'srv', port: 22, via: 'gw:22' } })))
      .toBe('Zaufany klucz SSH srv:22 (przez gw:22)');
    expect(conflictTitle(conflict({ key: { kind: 'defaults' }, parts: ['passwords', 'options'] })))
      .toBe('Domyślne ustawienia drzewa: hasło, opcje połączenia');
    expect(conflictTitle(conflict({ key: { kind: 'settings' } }))).toBe('Ustawienia programu');
    expect(conflictTitle(conflict({ key: { kind: 'snippet', id: 'a' }, name: 'uptime' }))).toBe('Fragment „uptime”');
  });
  it('says what each side did', () => {
    expect(editsText(conflict({ local: 'removed', remote: 'changed' }))).toBe('usunięty tutaj, zmieniony w folderze');
  });
  it('summarizes the plan with plural forms', () => {
    expect(planSummary({ conflicts: [], from_local: 1, from_remote: 5, kept: 0 })).toEqual([
      'Połączone bez pytania: 1 zmiana z tego komputera i 5 zmian z folderu.',
      'Nic nie zmieniono po obu stronach.',
    ]);
    expect(planSummary({ conflicts: [conflict({}), conflict({})], from_local: 0, from_remote: 0, kept: 2 })).toEqual([
      '2 elementy usunięte po jednej stronie zostają, bo druga strona nadal ich używa.',
      '2 elementy zmieniono po obu stronach: wybierz wersję każdego.',
    ]);
  });
});

describe('choicesFor', () => {
  it('needs a choice for every conflict', () => {
    const cs = [conflict({}), conflict({ key: { kind: 'settings' } })];
    expect(choicesFor(cs, { 'host:h1': 'remote' })).toBeNull();
    expect(choicesFor(cs, { 'host:h1': 'remote', settings: 'local' })).toEqual([
      { key: { kind: 'host', id: 'h1' }, pick: 'remote' },
      { key: { kind: 'settings' }, pick: 'local' },
    ]);
  });
});
