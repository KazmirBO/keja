import { afterEach, describe, expect, it, vi } from 'vitest';
import { en } from './en';
import { DEFAULT_LANG, isLang, language, LANGS, resolveLanguage, setLanguage, systemLanguage, t, tn } from './index.svelte';
import { pl } from './pl';
import type { Plural } from './types';

const params = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
const forms = (entry: string | Plural) => (typeof entry === 'string' ? [entry] : Object.values(entry) as string[]);

afterEach(() => {
  setLanguage(DEFAULT_LANG);
  vi.unstubAllGlobals();
});

describe('słowniki', () => {
  const keys = Object.keys(en) as (keyof typeof en)[];

  it('polski ma dokładnie te same klucze co angielski', () => {
    expect(Object.keys(pl).sort()).toEqual([...keys].sort());
  });

  it('żaden tekst nie jest pusty, a oba języki mają ten sam rodzaj wpisu', () => {
    for (const key of keys) {
      const a: string | Plural = pl[key];
      const b: string | Plural = en[key];
      expect(typeof b, key).toBe(typeof a);
      for (const text of [...forms(a), ...forms(b)]) expect(text.trim(), key).not.toBe('');
    }
  });

  it('parametry w obu językach są takie same', () => {
    for (const key of keys) {
      const a: string | Plural = pl[key];
      const b: string | Plural = en[key];
      const wanted = [...new Set(forms(a).flatMap(params))].sort();
      for (const text of forms(b)) {
        // Forma liczby pojedynczej może pominąć liczbę ("1 host" albo "one host").
        const got = params(text);
        expect(got.every((p) => wanted.includes(p)), `${key}: ${text}`).toBe(true);
      }
      expect([...new Set(forms(b).flatMap(params))].sort(), key).toEqual(wanted);
    }
  });

  it('teksty zależne od liczby mają formy wymagane przez język', () => {
    for (const key of keys) {
      const a: string | Plural = pl[key];
      const b: string | Plural = en[key];
      if (typeof a === 'string' || typeof b === 'string') continue;
      // Polski: 1, 2-4, 5 i więcej; `other` obejmuje ułamki.
      expect(Object.keys(a).sort(), key).toEqual(['few', 'many', 'one', 'other']);
      expect(Object.keys(b).sort(), key).toEqual(['one', 'other']);
    }
  });

  it('klucz zaczyna się od nazwy obszaru', () => {
    for (const key of keys) expect(key, key).toMatch(/^[a-z]+(\.[a-z0-9_]+)+$/);
  });
});

describe('wybór języka', () => {
  it('domyślnie angielski, nieznana wartość wraca do angielskiego', () => {
    expect(language()).toBe('en');
    setLanguage('pl');
    expect(language()).toBe('pl');
    setLanguage('de');
    expect(language()).toBe('en');
    setLanguage('pl');
    setLanguage(null);
    expect(language()).toBe('en');
    expect(isLang('en')).toBe(true);
    expect(isLang('EN')).toBe(false);
    expect(LANGS.map((l) => l.id)).toEqual(['en', 'pl']);
  });

  it('język systemu to polski tylko wtedy, gdy pierwszy język okna jest polski', () => {
    const system = (languages: string[] | undefined, single?: string) => {
      vi.stubGlobal('navigator', { languages, language: single });
      return systemLanguage();
    };
    expect(system(['pl-PL', 'en'])).toBe('pl');
    expect(system(['pl'])).toBe('pl');
    expect(system(['PL-pl'])).toBe('pl');
    expect(system(['en-US', 'pl'])).toBe('en');
    expect(system(['de-DE'])).toBe('en');
    // Kod zaczynający się od tych samych liter to inny język.
    expect(system(['pla'])).toBe('en');
    expect(system(undefined, 'pl-PL')).toBe('pl');
    expect(system([], 'pl-PL')).toBe('pl');
    expect(system(undefined, undefined)).toBe('en');
    vi.stubGlobal('navigator', undefined);
    expect(systemLanguage()).toBe('en');
  });

  it('zapisany wybór ma pierwszeństwo, bez niego obowiązuje język systemu', () => {
    vi.stubGlobal('navigator', { languages: ['pl-PL'] });
    expect(resolveLanguage('en')).toBe('en');
    expect(resolveLanguage('pl')).toBe('pl');
    expect(resolveLanguage(null)).toBe('pl');
    expect(resolveLanguage(undefined)).toBe('pl');
    expect(resolveLanguage('de')).toBe('pl');
    vi.stubGlobal('navigator', { languages: ['fr-FR'] });
    expect(resolveLanguage(null)).toBe('en');
    expect(resolveLanguage('pl')).toBe('pl');
  });

  it('t zwraca tekst w bieżącym języku i podstawia parametry', () => {
    expect(t('common.cancel')).toBe('Cancel');
    setLanguage('pl');
    expect(t('common.cancel')).toBe('Anuluj');
    expect(t('unlock.touch_key_step', { step: 2, of: 3 })).toBe('Dotknij klucza (2 z 3)...');
    setLanguage('en');
    expect(t('unlock.touch_key_step', { step: 2, of: 3 })).toBe('Touch the key (2 of 3)...');
    // Brak parametru zostawia znacznik, żeby pomyłka była widoczna.
    expect(t('unlock.touch_key_step', { step: 2 })).toBe('Touch the key (2 of {of})...');
  });
});

// `tn` jest sprawdzane na pierwszym tekście zależnym od liczby, jaki jest w słowniku.
describe('liczba mnoga', () => {
  const key = (Object.keys(pl) as (keyof typeof pl)[]).find((k) => typeof (pl[k] as string | Plural) !== 'string');

  it('wybiera formę według reguł języka', () => {
    if (!key) return;
    const a = pl[key] as unknown as Required<Plural>;
    const b = en[key] as unknown as Plural;
    const fill = (text: string, n: number) => text.replace('{n}', String(n));
    const call = tn as (k: string, n: number) => string;
    setLanguage('pl');
    expect(call(key, 1)).toBe(fill(a.one, 1));
    expect(call(key, 3)).toBe(fill(a.few, 3));
    expect(call(key, 5)).toBe(fill(a.many, 5));
    expect(call(key, 22)).toBe(fill(a.few, 22));
    setLanguage('en');
    expect(call(key, 1)).toBe(fill(b.one, 1));
    expect(call(key, 5)).toBe(fill(b.other, 5));
  });
});
