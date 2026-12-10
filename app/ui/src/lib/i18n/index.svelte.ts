// Język interfejsu: słowniki `en` i `pl` oraz funkcje `t` i `tn`, przez które przechodzą wszystkie
// stałe teksty interfejsu. Wybór języka jest stanem reaktywnym, więc szablon, który woła `t`,
// odświeża się po zmianie języka sam.
//
// Zakres jest celowo wąski: tłumaczone są teksty zapisane w kodzie interfejsu. Komunikaty, które
// backend przysyła jako gotowy tekst (błędy, pytania o zaufanie, dziennik diagnostyczny), zostają
// po polsku i nie przechodzą przez ten moduł.
import { en } from './en';
import { pl } from './pl';
import type { Lang, Params, Plural, PluralKey, TextKey } from './types';

export type { Lang, Params, Plural, PluralKey, TextKey } from './types';

/** Języki do wyboru, każdy pod własną nazwą (lista nie zależy od bieżącego języka). */
export const LANGS: { id: Lang; name: string }[] = [
  { id: 'en', name: 'English' },
  { id: 'pl', name: 'Polski' },
];

const dicts: Record<Lang, Record<string, string | Plural>> = { en, pl };
const rules: Record<Lang, Intl.PluralRules> = {
  en: new Intl.PluralRules('en'),
  pl: new Intl.PluralRules('pl'),
};

/** Język główny: obowiązuje, gdy nie ma wyboru użytkownika, a system nie jest po polsku. */
export const DEFAULT_LANG: Lang = 'en';

let current = $state<Lang>(DEFAULT_LANG);

export function isLang(value: unknown): value is Lang {
  return LANGS.some((l) => l.id === value);
}

/** Bieżący język interfejsu. */
export function language(): Lang {
  return current;
}

/** Ustawienia regionalne daty i godziny dla bieżącego języka. */
export function dateLocale(): string {
  return current === 'pl' ? 'pl-PL' : 'en-GB';
}

/**
 * Język systemu w rozumieniu programu: polski, gdy pierwszy język zgłaszany przez okno jest polski
 * (`pl`, `pl-PL`), w każdym innym przypadku angielski.
 */
export function systemLanguage(): Lang {
  const nav = typeof navigator === 'undefined' ? undefined : navigator;
  const first = nav?.languages?.[0] ?? nav?.language ?? '';
  return /^pl(-|$)/i.test(first) ? 'pl' : DEFAULT_LANG;
}

/** Język dla zapisanego wyboru: sam wybór, a gdy go nie ma albo jest nieznany, język systemu. */
export function resolveLanguage(saved: unknown): Lang {
  return isLang(saved) ? saved : systemLanguage();
}

/** Zmienia język interfejsu; nieznana wartość daje język główny (angielski). */
export function setLanguage(value: unknown) {
  current = isLang(value) ? value : DEFAULT_LANG;
  if (typeof document !== 'undefined') document.documentElement.lang = current;
}

function fill(text: string, params?: Params): string {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in params ? String(params[name]) : whole));
}

/**
 * Rozbija tekst na kawałki w miejscach znaczników `{nazwa}`, żeby szablon mógł w miejscu znacznika
 * wstawić element (pogrubienie, klawisz) zamiast tekstu. Znacznik, którego nie podano w
 * parametrach `t`, zostaje w tekście i trafia tu jako osobny kawałek.
 */
export function pieces(text: string): string[] {
  return text.split(/(\{\w+\})/);
}

/** Tekst o podanym kluczu w bieżącym języku, z parametrami `{nazwa}` podstawionymi z `params`. */
export function t(key: TextKey, params?: Params): string {
  const entry = dicts[current][key];
  return fill(typeof entry === 'string' ? entry : key, params);
}

/**
 * Tekst zależny od liczby: wybiera formę właściwą dla `count` w bieżącym języku (po polsku
 * "1 host", "2 hosty", "5 hostów") i podstawia liczbę pod `{n}`.
 */
export function tn(key: PluralKey, count: number, params?: Params): string {
  const entry = dicts[current][key];
  if (typeof entry !== 'object') return key;
  const form = entry[rules[current].select(count) as keyof Plural] ?? entry.other;
  return fill(form, { n: count, ...params });
}
