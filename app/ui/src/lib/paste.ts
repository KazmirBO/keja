// Tekst wklejany do terminala pochodzi ze schowka, a ten bywa niezaufany (schowek zdalnego pulpitu,
// ścieżka złożona z nazw z serwera). xterm otacza wklejkę znacznikami trybu bracketed paste, ale
// znaków sterujących nie usuwa, więc `ESC[201~` w tekście kończyłby wklejanie przed czasem, a reszta
// trafiłaby do powłoki jak wpisana z klawiatury.

/** Znaki sterujące C0 poza tabulacją, końcem wiersza i powrotem karetki, DEL oraz C1 (w tym CSI 0x9b). */
const CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

/** Tekst do wklejenia bez ESC i pozostałych znaków sterujących (jak w VTE, kitty i iTerm2). */
export function sanitizePaste(text: string): string {
  return text.replace(CONTROL, '');
}

/** Czy tekst ma znak sterujący (także koniec wiersza), którego nie widać w interfejsie. */
export function hasControl(text: string): boolean {
  return /[\x00-\x1f\x7f-\x9f]/.test(text);
}
