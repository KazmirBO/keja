import type { TrustedKey } from './api';

/** Stały identyfikator wpisu na liście (zaznaczenie przeżywa ponowne wczytanie listy). */
export function keyId(k: TrustedKey): string {
  return [k.protocol, k.host.toLowerCase(), k.port, k.algorithm, k.fingerprint].join('\n');
}

/** Wpisy pasujące do tekstu: adres z portem, algorytm albo odcisk, bez rozróżniania wielkości liter. */
export function filterKeys(keys: TrustedKey[], query: string): TrustedKey[] {
  const q = query.trim().toLowerCase();
  if (!q) return keys;
  return keys.filter((k) => `${k.host}:${k.port}`.toLowerCase().includes(q) || k.algorithm.toLowerCase().includes(q) || k.fingerprint.toLowerCase().includes(q));
}

/** Zaznaczenie ograniczone do wpisów, które nadal są na liście. */
export function keepSelected(selected: ReadonlySet<string>, keys: TrustedKey[]): Set<string> {
  const ids = new Set(keys.map(keyId));
  return new Set([...selected].filter((id) => ids.has(id)));
}
