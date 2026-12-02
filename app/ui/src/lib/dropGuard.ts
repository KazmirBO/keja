// Okno ma `dragDropEnabled: false`, więc upuszczenia obsługuje sam WebView. Upuszczony plik albo link,
// którego żadne miejsce interfejsu nie przyjęło, WebView otwiera w głównym oknie: obca strona zastępuje
// interfejs, a przeładowanie zamyka wszystkie sesje. Ochrona na poziomie okna odrzuca takie upuszczenia.
// Miejsca, które przyjmują upuszczenie (drzewo hostów, karty, terminal, panel plików), wołają
// `preventDefault` same, więc ich zdarzenia zostają nietknięte.

type Target = { tagName?: string; isContentEditable?: boolean; classList?: { contains(c: string): boolean } } | null;

/** Pole tekstowe, do którego przeciągnięty tekst wstawia się zwykłą drogą (bez pola terminala xterm). */
function editable(t: Target): boolean {
  if (!t) return false;
  if (t.classList?.contains('xterm-helper-textarea')) return false;
  return t.isContentEditable === true || t.tagName === 'INPUT' || t.tagName === 'TEXTAREA';
}

type DragLike = {
  defaultPrevented: boolean;
  target: unknown;
  dataTransfer: { types: ArrayLike<string> | Iterable<string>; dropEffect: string } | null;
  preventDefault(): void;
};

/**
 * Zdarzenie `dragover` albo `drop`, które dotarło do okna: zatrzymuje domyślną akcję WebView (otwarcie
 * pliku albo linku), chyba że zdarzenie obsłużyło już inne miejsce albo to tekst nad polem tekstowym.
 */
export function guardDrop(e: DragLike, kind: 'dragover' | 'drop'): void {
  if (e.defaultPrevented) return;
  const files = !!e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files');
  if (!files && editable(e.target as Target)) return;
  e.preventDefault();
  // Wskaźnik pokazuje, że tu nie wolno upuścić; `drop` wtedy w ogóle nie przychodzi.
  if (kind === 'dragover' && e.dataTransfer) e.dataTransfer.dropEffect = 'none';
}

/** Włącza ochronę w oknie (faza bąbelkowania, więc obsługi elementów działają pierwsze). */
export function installDropGuard(w: Window): void {
  w.addEventListener('dragover', (e) => guardDrop(e, 'dragover'));
  w.addEventListener('drop', (e) => guardDrop(e, 'drop'));
}
