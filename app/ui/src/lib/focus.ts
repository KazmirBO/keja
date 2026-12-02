// Wybór elementu początkowego fokusu w oknie modalnym, wydzielony z komponentu, żeby dał się
// sprawdzić bez DOM. Kandydaci są w kolejności dokumentu; wyłączone kontrolki nie przyjmują fokusu
// (`focus()` jest wtedy bez skutku), więc je pomijamy. Brak wyniku oznacza: fokus na samo okno.
export interface FocusCandidate {
  disabled: boolean;
}

export function initialFocusIndex(candidates: readonly FocusCandidate[]): number | null {
  const i = candidates.findIndex((c) => !c.disabled);
  return i < 0 ? null : i;
}

/**
 * Widok sesji, który przestał być kartą z fokusem, oddaje fokus DOM, jeśli go ma. W podziale ekranu
 * pozostaje widoczny, więc przeglądarka sama fokusu nie zdejmie, a klawisze, wklejanie i fokus schowka
 * RDP trafiałyby wtedy do sesji, której obramowanie fokusu nie pokazuje (np. gdy fokus przechodzi
 * na panel RDP bez połączenia, który kanwie fokusu nie daje). Zwraca, czy fokus został zdjęty.
 */
export function releaseFocusInside<T extends { blur(): void }>(
  container: { contains(node: NoInfer<T>): boolean } | null | undefined,
  focused: T | null | undefined,
): boolean {
  if (!container || !focused || !container.contains(focused)) return false;
  focused.blur();
  return true;
}
