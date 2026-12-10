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

describe('dictionaries', () => {
  const keys = Object.keys(en) as (keyof typeof en)[];

  it('Polish has exactly the same keys as English', () => {
    expect(Object.keys(pl).sort()).toEqual([...keys].sort());
  });

  it('no text is empty, and both languages have the same kind of entry', () => {
    for (const key of keys) {
      const a: string | Plural = pl[key];
      const b: string | Plural = en[key];
      expect(typeof b, key).toBe(typeof a);
      for (const text of [...forms(a), ...forms(b)]) expect(text.trim(), key).not.toBe('');
    }
  });

  it('parameters are the same in both languages', () => {
    for (const key of keys) {
      const a: string | Plural = pl[key];
      const b: string | Plural = en[key];
      const wanted = [...new Set(forms(a).flatMap(params))].sort();
      for (const text of forms(b)) {
        // The singular form may leave out the number ("1 host" or "one host").
        const got = params(text);
        expect(got.every((p) => wanted.includes(p)), `${key}: ${text}`).toBe(true);
      }
      expect([...new Set(forms(b).flatMap(params))].sort(), key).toEqual(wanted);
    }
  });

  it('number-dependent texts have the forms the language requires', () => {
    for (const key of keys) {
      const a: string | Plural = pl[key];
      const b: string | Plural = en[key];
      if (typeof a === 'string' || typeof b === 'string') continue;
      // Polish: 1, 2-4, 5 and more; `other` covers fractions.
      expect(Object.keys(a).sort(), key).toEqual(['few', 'many', 'one', 'other']);
      expect(Object.keys(b).sort(), key).toEqual(['one', 'other']);
    }
  });

  it('a key starts with the area name', () => {
    for (const key of keys) expect(key, key).toMatch(/^[a-z]+(\.[a-z0-9_]+)+$/);
  });
});

describe('language choice', () => {
  it('English by default, an unknown value falls back to English', () => {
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

  it('the system language is Polish only when the first language of the window is Polish', () => {
    const system = (languages: string[] | undefined, single?: string) => {
      vi.stubGlobal('navigator', { languages, language: single });
      return systemLanguage();
    };
    expect(system(['pl-PL', 'en'])).toBe('pl');
    expect(system(['pl'])).toBe('pl');
    expect(system(['PL-pl'])).toBe('pl');
    expect(system(['en-US', 'pl'])).toBe('en');
    expect(system(['de-DE'])).toBe('en');
    // A code starting with the same letters is a different language.
    expect(system(['pla'])).toBe('en');
    expect(system(undefined, 'pl-PL')).toBe('pl');
    expect(system([], 'pl-PL')).toBe('pl');
    expect(system(undefined, undefined)).toBe('en');
    vi.stubGlobal('navigator', undefined);
    expect(systemLanguage()).toBe('en');
  });

  it('a saved choice takes precedence, without it the system language applies', () => {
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

  it('t returns the text in the current language and substitutes parameters', () => {
    expect(t('common.cancel')).toBe('Cancel');
    setLanguage('pl');
    expect(t('common.cancel')).toBe('Anuluj');
    expect(t('unlock.touch_key_step', { step: 2, of: 3 })).toBe('Dotknij klucza (2 z 3)...');
    setLanguage('en');
    expect(t('unlock.touch_key_step', { step: 2, of: 3 })).toBe('Touch the key (2 of 3)...');
    // A missing parameter leaves the marker, so that the mistake is visible.
    expect(t('unlock.touch_key_step', { step: 2 })).toBe('Touch the key (2 of {of})...');
  });
});

// `tn` is checked on the first number-dependent text found in the dictionary.
describe('plural', () => {
  const key = (Object.keys(pl) as (keyof typeof pl)[]).find((k) => typeof (pl[k] as string | Plural) !== 'string');

  it('picks the form by the rules of the language', () => {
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
