// Dictionary types. The English dictionary is the reference: its keys determine what the Polish one
// must have.
import type { en } from './en';

export type Lang = 'en' | 'pl';
export type Params = Record<string, string | number>;

/** Plural forms. Polish uses four (`one`, `few`, `many`, `other`), English two. */
export interface Plural { one: string; few?: string; many?: string; other: string }

export type Dict = typeof en;
export type Key = keyof Dict;
/** Keys of plain texts (for `t`). */
export type TextKey = { [K in Key]: Dict[K] extends string ? K : never }[Key];
/** Keys of texts that depend on a number (for `tn`). */
export type PluralKey = Exclude<Key, TextKey>;
/**
 * Shape of a dictionary of another language: the same keys, text where there is text, forms where
 * there are forms.
 */
export type Translation = { [K in Key]: Dict[K] extends string ? string : Plural };
