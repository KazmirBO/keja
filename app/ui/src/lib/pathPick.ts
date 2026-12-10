// Building paths from the result of the system picker (`api.pickPath`). The picker returns a path
// of the system the program runs on, so we take the separator from the path itself.

/** Path separator: `\` for Windows paths (drive letter or network share), otherwise `/`. */
function separator(path: string): '/' | '\\' {
  return /^[A-Za-z]:|^\\\\/.test(path.trim()) ? '\\' : '/';
}

/** Last part of the path (file name); empty when the path is empty or ends with a separator. */
export function lastSegment(path: string): string {
  const text = path.trim();
  const cut = separator(text) === '\\' ? Math.max(text.lastIndexOf('\\'), text.lastIndexOf('/')) : text.lastIndexOf('/');
  return text.slice(cut + 1);
}

/**
 * Path of a file in the folder picked in the picker: the name stays the one from the field
 * (`current`), and when the field has none, `fallback`.
 */
export function inFolder(folder: string, current: string, fallback = ''): string {
  const sep = separator(folder);
  const base = folder.endsWith(sep) ? folder : folder + sep;
  return base + (lastSegment(current) || fallback);
}
