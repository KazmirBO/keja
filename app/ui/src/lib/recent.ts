import type { HostView, Id } from './api';
import { compareText, matches } from './tree';

// Ostatnio używane hosty: lista identyfikatorów na tej maszynie (pamięć lokalna, jak rozwinięte
// katalogi), a nie w zaszyfrowanym pliku. Zapis w pliku zmieniałby go przy każdym połączeniu, więc
// rotowałby kopie zapasowe i wysyłał plik do folderu synchronizacji. Lista niesie same
// identyfikatory, bez nazw i adresów.

const KEY = 'mrm.recent';
/** Tyle hostów pamięta lista i tyle wierszy pokazuje szybkie łączenie. */
export const MAX_RECENT = 8;
/** Górna granica długości identyfikatora w zapisie; dłuższy wpis to uszkodzony zapis. */
const MAX_ID_LENGTH = 128;

/** Lista z `id` na początku, bez powtórzeń, najwyżej `max` pozycji. */
export function pushRecent(list: readonly Id[], id: Id, max: number = MAX_RECENT): Id[] {
  return [id, ...list.filter((x) => x !== id)].slice(0, Math.max(0, max));
}

/** Zamienia zapis z pamięci lokalnej na listę; zapis niepoprawny daje pustą listę. */
export function parseRecent(text: string | null): Id[] {
  if (!text) return [];
  try {
    const value: unknown = JSON.parse(text);
    if (!Array.isArray(value)) return [];
    const ids = value.filter((x): x is Id => typeof x === 'string' && x.length > 0 && x.length <= MAX_ID_LENGTH);
    return [...new Set(ids)].slice(0, MAX_RECENT);
  } catch {
    return [];
  }
}

/** Odczytuje listę z pamięci lokalnej; brak pamięci albo zapisu daje pustą listę. */
export function loadRecent(): Id[] {
  try {
    return parseRecent(localStorage.getItem(KEY));
  } catch {
    return [];
  }
}

/** Zapisuje listę; brak pamięci lokalnej jest cichy (lista działa wtedy do zamknięcia programu). */
export function saveRecent(list: readonly Id[]) {
  try {
    localStorage.setItem(KEY, JSON.stringify(list));
  } catch {
    /* brak pamięci lokalnej */
  }
}

/**
 * Wiersze szybkiego łączenia. Bez zapytania najpierw idą ostatnio używane hosty (od najnowszego),
 * potem reszta: ulubione, dalej według nazwy. Z zapytaniem kolejność nie zależy od historii, żeby
 * ten sam tekst dawał zawsze ten sam pierwszy wynik. Identyfikatory hostów, których już nie ma
 * (usunięte albo z innego pliku), są pomijane.
 */
export function quickResults(hosts: readonly HostView[], query: string, recent: readonly Id[], limit: number = MAX_RECENT): HostView[] {
  const byName = (a: HostView, b: HostView) => Number(b.favorite) - Number(a.favorite) || compareText(a.name, b.name);
  if (query.trim()) return hosts.filter((h) => matches(h, query)).sort(byName).slice(0, limit);
  const byId = new Map(hosts.map((h) => [h.id, h]));
  const first = recent.map((id) => byId.get(id)).filter((h): h is HostView => h !== undefined);
  const seen = new Set(first.map((h) => h.id));
  return [...first, ...hosts.filter((h) => !seen.has(h.id)).sort(byName)].slice(0, limit);
}
