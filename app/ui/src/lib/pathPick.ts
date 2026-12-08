// Składanie ścieżek z wyniku systemowego okna wyboru (`api.pickPath`). Okno zwraca ścieżkę
// systemu, na którym działa program, więc separator bierzemy z niej samej.

/** Separator ścieżki: `\` dla ścieżek Windows (litera dysku albo udział sieciowy), inaczej `/`. */
function separator(path: string): '/' | '\\' {
  return /^[A-Za-z]:|^\\\\/.test(path.trim()) ? '\\' : '/';
}

/** Ostatni człon ścieżki (nazwa pliku); pusty, gdy ścieżka jest pusta albo kończy się separatorem. */
export function lastSegment(path: string): string {
  const text = path.trim();
  const cut = separator(text) === '\\' ? Math.max(text.lastIndexOf('\\'), text.lastIndexOf('/')) : text.lastIndexOf('/');
  return text.slice(cut + 1);
}

/**
 * Ścieżka pliku w folderze wskazanym w oknie wyboru: nazwa zostaje ta z pola (`current`), a gdy
 * pole jej nie ma, `fallback`.
 */
export function inFolder(folder: string, current: string, fallback = ''): string {
  const sep = separator(folder);
  const base = folder.endsWith(sep) ? folder : folder + sep;
  return base + (lastSegment(current) || fallback);
}
