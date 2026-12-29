/** What a terminal needs to take part in clearing the glyph atlas (`Terminal` from xterm.js). */
export interface AtlasOwner {
  clearTextureAtlas(): void;
}

/**
 * Terminals of the open tabs. The WebGL addon of xterm.js shares one glyph atlas between terminals
 * with the same font, size and colors, and every terminal keeps its own model with the positions
 * of glyphs in that atlas. `clearTextureAtlas` on one terminal empties the shared atlas but clears
 * only its own model: another terminal then draws its cells with the old positions, at which other
 * glyphs now lie (scrambled text after switching back to the tab). That is why the atlas is
 * cleared for all terminals at once.
 */
const owners = new Set<AtlasOwner>();

/** Registers a terminal; the returned function removes it (before `dispose`). */
export function trackAtlasOwner(owner: AtlasOwner): () => void {
  owners.add(owner);
  return () => {
    owners.delete(owner);
  };
}

/**
 * Clears the glyph atlas of every registered terminal in one go. The first call empties a shared
 * atlas, the next ones find it empty (xterm then skips the clearing) and only clear the model of
 * their terminal. Everything happens before the next frame, so no terminal draws from stale
 * positions in between.
 */
export function clearAllGlyphAtlases(): void {
  for (const owner of owners) owner.clearTextureAtlas();
}

/**
 * Makes a terminal measure its cell again after its font has loaded. xterm measures only when the font
 * option changes or the number of columns or rows does, so a terminal opened with the fallback font
 * would keep the cell of that font: with a narrower font the text stays spaced out and fewer columns
 * fit.
 */
export function measureCell(term: { options: { fontFamily?: string } }): void {
  const font = term.options.fontFamily;
  term.options.fontFamily = 'monospace';
  term.options.fontFamily = font;
}

// A character from a file of the font that is not loaded yet starts the loading and goes to the atlas
// in the fallback font. This covers what `FONT_SAMPLE` leaves out and the second family of the stack.
globalThis.document?.fonts?.addEventListener('loadingdone', clearAllGlyphAtlases);

/**
 * The bundled JetBrains Mono comes in files by script, and `FontFaceSet` without a text means only the
 * Latin one. One character of each script used in terminals: basic Latin, Latin with diacritics
 * (Polish letters), Cyrillic, Greek.
 */
export const FONT_SAMPLE = 'aąжΩ';

/**
 * The regular and the bold face of the first family of the stack are already available, so
 * waiting for the font and clearing the atlas are not needed. `FontFaceSet.check` also gives
 * `true` for a font that has no face to load (system or generic family), and Chromium also when only
 * the file with the Latin letters is there; the rest then reports itself with `loadingdone`.
 */
export function fontReady(fontFamily: string, fontSize: number, fonts: FontFaceSet | undefined = globalThis.document?.fonts): boolean {
  const first = fontFamily.split(',')[0].trim();
  if (!fonts || !first) return true;
  try {
    return fonts.check(`${fontSize}px ${first}`, FONT_SAMPLE) && fonts.check(`bold ${fontSize}px ${first}`, FONT_SAMPLE);
  } catch {
    return false;
  }
}
