import type { TrustedKey } from './api';

/** Stable identifier of an entry on the list (the selection survives reloading the list). */
export function keyId(k: TrustedKey): string {
  return [k.protocol, k.host.toLowerCase(), k.port, k.algorithm, k.fingerprint, k.via ?? ''].join('\n');
}

/** Entries matching the text: address with port, bastion, algorithm or fingerprint, case-insensitive. */
export function filterKeys(keys: TrustedKey[], query: string): TrustedKey[] {
  const q = query.trim().toLowerCase();
  if (!q) return keys;
  return keys.filter((k) => `${k.host}:${k.port}`.toLowerCase().includes(q) || k.algorithm.toLowerCase().includes(q) || k.fingerprint.toLowerCase().includes(q) || (k.via ?? '').includes(q));
}

/** Selection limited to the entries that are still on the list. */
export function keepSelected(selected: ReadonlySet<string>, keys: TrustedKey[]): Set<string> {
  const ids = new Set(keys.map(keyId));
  return new Set([...selected].filter((id) => ids.has(id)));
}
