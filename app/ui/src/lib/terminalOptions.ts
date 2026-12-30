import { defaultSettings, type CursorShape, type FolderView, type HostView, type Settings, type TerminalFont } from './api';
import { FONT_SAMPLE } from './glyphAtlas';
import { inherited } from './tree';
import { validFontFamily } from './validation';

export const FONT_STACKS: Record<Exclude<TerminalFont, 'custom'>, string> = {
  bundled: "'JetBrains Mono', ui-monospace, monospace",
  system: 'monospace',
  // Faces in `fonts/iosevka-term-nerd/iosevka-term-nerd.css`; the name differs from the installed
  // "IosevkaTerm Nerd Font Mono", so a system copy in another version does not replace the subset.
  iosevka: "'Keja Iosevka Term', 'JetBrains Mono', ui-monospace, monospace",
};

/**
 * Font stack of the settings. A custom font goes in quotes before JetBrains Mono, which supplies the
 * characters it lacks; a missing or invalid name gives the bundled font.
 */
export function fontStack(s: Pick<Settings, 'terminal_font' | 'terminal_font_custom'>): string {
  if (s.terminal_font === 'custom') {
    return validFontFamily(s.terminal_font_custom) ? `'${s.terminal_font_custom}', ${FONT_STACKS.bundled}` : FONT_STACKS.bundled;
  }
  return FONT_STACKS[s.terminal_font] ?? FONT_STACKS.bundled;
}

/**
 * Loads the regular and the bold face of the first family of the stack, with the files for
 * the scripts of `FONT_SAMPLE`. The promise always resolves (a generic family such as `monospace` or a missing font gives nothing to load).
 */
export function loadTerminalFont(fontFamily: string, fontSize: number, fonts: FontFaceSet | undefined = globalThis.document?.fonts): Promise<void> {
  const first = fontFamily.split(',')[0].trim();
  if (!fonts || !first) return Promise.resolve();
  return Promise.all([fonts.load(`${fontSize}px ${first}`, FONT_SAMPLE), fonts.load(`bold ${fontSize}px ${first}`, FONT_SAMPLE)]).then(
    () => undefined,
    () => undefined,
  );
}

export interface TerminalOpts {
  fontFamily: string;
  fontSize: number;
  cursorStyle: CursorShape;
  cursorBlink: boolean;
  scrollback: number;
  scheme: string;
  copyOnSelect: boolean;
  pasteRightClick: boolean;
}

/** Size and scheme: host -> folders (inherited) -> Settings; the rest from Settings; no settings = defaultSettings(). */
export function terminalOptions(settings: Settings | undefined, host: HostView | undefined, folders: FolderView[]): TerminalOpts {
  const s = settings ?? defaultSettings();
  const fontSize =
    host?.fields.terminal_font_size ??
    (host ? (inherited(folders, host.folder, 'terminal_font_size')?.value as number | undefined) : undefined) ??
    s.terminal_font_size;
  const scheme =
    host?.fields.terminal_scheme ??
    (host ? (inherited(folders, host.folder, 'terminal_scheme')?.value as string | undefined) : undefined) ??
    s.terminal_scheme;
  return {
    fontFamily: fontStack(s),
    fontSize,
    cursorStyle: s.terminal_cursor,
    cursorBlink: s.terminal_cursor_blink,
    scrollback: s.terminal_scrollback,
    scheme,
    copyOnSelect: s.terminal_copy_on_select,
    pasteRightClick: s.terminal_paste_right_click,
  };
}
