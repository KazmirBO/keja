// Interface language: the `en` and `pl` dictionaries and the `t` and `tn` functions that all fixed
// interface texts go through. The language choice is reactive state, so a template that calls `t`
// refreshes by itself after a language change.
//
// The scope is deliberately narrow: texts written in the interface code are translated. Messages
// that the backend sends as ready text (errors, trust questions, the diagnostic log) do not go
// through this module: the backend writes them in both languages itself (crate `lang`).
import { en } from './en';
import { pl } from './pl';
import type { Lang, Params, Plural, PluralKey, TextKey } from './types';

export type { Lang, Params, Plural, PluralKey, TextKey } from './types';

/**
 * Languages to choose from, each under its own name (the list does not depend on the current
 * language).
 */
export const LANGS: { id: Lang; name: string }[] = [
  { id: 'en', name: 'English' },
  { id: 'pl', name: 'Polski' },
];

const dicts: Record<Lang, Record<string, string | Plural>> = { en, pl };
const rules: Record<Lang, Intl.PluralRules> = {
  en: new Intl.PluralRules('en'),
  pl: new Intl.PluralRules('pl'),
};

/** Main language: applies when there is no user choice and the system is not in Polish. */
export const DEFAULT_LANG: Lang = 'en';

let current = $state<Lang>(DEFAULT_LANG);

export function isLang(value: unknown): value is Lang {
  return LANGS.some((l) => l.id === value);
}

/** Current interface language. */
export function language(): Lang {
  return current;
}

/** Date and time locale for the current language. */
export function dateLocale(): string {
  return current === 'pl' ? 'pl-PL' : 'en-GB';
}

/**
 * System language as the program understands it: Polish when the first language reported by the
 * window is Polish (`pl`, `pl-PL`), English in every other case.
 */
export function systemLanguage(): Lang {
  const nav = typeof navigator === 'undefined' ? undefined : navigator;
  const first = nav?.languages?.[0] ?? nav?.language ?? '';
  return /^pl(-|$)/i.test(first) ? 'pl' : DEFAULT_LANG;
}

/**
 * Language for a saved choice: the choice itself, and when there is none or it is unknown, the
 * system language.
 */
export function resolveLanguage(saved: unknown): Lang {
  return isLang(saved) ? saved : systemLanguage();
}

/** Changes the interface language; an unknown value gives the main language (English). */
export function setLanguage(value: unknown) {
  current = isLang(value) ? value : DEFAULT_LANG;
  if (typeof document !== 'undefined') document.documentElement.lang = current;
}

function fill(text: string, params?: Params): string {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in params ? String(params[name]) : whole));
}

/**
 * Splits the text into pieces at `{name}` markers, so that a template can put an element (bold, a
 * key) in place of a marker instead of text. A marker that was not given in the `t` parameters
 * stays in the text and arrives here as a separate piece.
 */
export function pieces(text: string): string[] {
  return text.split(/(\{\w+\})/);
}

/**
 * Text with the given key in the current language, with `{name}` parameters substituted from
 * `params`.
 */
export function t(key: TextKey, params?: Params): string {
  const entry = dicts[current][key];
  return fill(typeof entry === 'string' ? entry : key, params);
}

/**
 * Text that depends on a number: picks the form right for `count` in the current language (Polish
 * has three: "1 host", "2 hosty", "5 hostów") and substitutes the number for `{n}`.
 */
export function tn(key: PluralKey, count: number, params?: Params): string {
  const entry = dicts[current][key];
  if (typeof entry !== 'object') return key;
  const form = entry[rules[current].select(count) as keyof Plural] ?? entry.other;
  return fill(form, { n: count, ...params });
}
