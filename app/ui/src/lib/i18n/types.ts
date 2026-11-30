// Typy słowników. Polski słownik jest wzorcem: jego klucze wyznaczają, co musi mieć angielski.
import type { pl } from './pl';

export type Lang = 'pl' | 'en';
export type Params = Record<string, string | number>;

/** Formy liczby mnogiej. Polski używa czterech (`one`, `few`, `many`, `other`), angielski dwóch. */
export interface Plural { one: string; few?: string; many?: string; other: string }

export type Dict = typeof pl;
export type Key = keyof Dict;
/** Klucze zwykłych tekstów (dla `t`). */
export type TextKey = { [K in Key]: Dict[K] extends string ? K : never }[Key];
/** Klucze tekstów zależnych od liczby (dla `tn`). */
export type PluralKey = Exclude<Key, TextKey>;
/** Kształt słownika innego języka: te same klucze, tekst tam, gdzie tekst, formy tam, gdzie formy. */
export type Translation = { [K in Key]: Dict[K] extends string ? string : Plural };
