// Command snippets sent to one or several terminal sessions (`model::snippet` keeps them in the
// hosts file). The pure part: which tabs take text and what exactly goes to each of them.

/** The fields of a tab that decide whether it takes text (`Tab` in `store.svelte.ts`). */
export interface TextTab { id: string; protocol: string; files?: boolean; live: boolean }

/** Where a snippet goes: the tab it was opened for, every pane of the screen split, or the
 *  sessions ticked in the window. */
export type SnippetTarget = 'tab' | 'panes' | 'chosen';

/** Tabs with a connected terminal (SSH, the CLI console too); a files tab has no shell. */
export function textTabs<T extends TextTab>(tabs: T[]): T[] {
  return tabs.filter((t) => t.protocol === 'ssh' && !t.files && t.live);
}

/** Identifiers of the tabs that get the snippet, in the order of the tab bar. */
export function targetTabs(
  target: SnippetTarget,
  tabs: TextTab[],
  tab: string | null,
  panes: string[],
  chosen: ReadonlySet<string>,
): string[] {
  const ok = textTabs(tabs);
  switch (target) {
    case 'tab':
      return ok.filter((t) => t.id === tab).map((t) => t.id);
    case 'panes':
      return ok.filter((t) => panes.includes(t.id)).map((t) => t.id);
    case 'chosen':
      return ok.filter((t) => chosen.has(t.id)).map((t) => t.id);
  }
}

/** Control characters other than tab and the line ends. */
const CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/;

/** Whether the text holds control characters, so it goes as typed (see `snippetSend`). */
export function hasControlChars(text: string): boolean {
  return CONTROL.test(text);
}

/** What the terminal sends for a snippet. */
export interface SnippetSend {
  /** `paste`: like a paste, in bracketed paste markers when the shell turned them on, so the
   *  lines do not run one by one. `raw`: as typed, for text with control characters (Ctrl+C, an
   *  escape sequence), which a paste would carry literally or which could end the paste early. */
  mode: 'paste' | 'raw';
  /** Line ends as the Enter key sends them (`\r`). */
  data: string;
  /** Enter pressed after the text. */
  enter: boolean;
}

export function snippetSend(text: string, enter: boolean): SnippetSend {
  // With Enter after the text one final line end would press it twice.
  const body = enter ? text.replace(/\r?\n$/, '') : text;
  const data = body.replace(/\r?\n/g, '\r');
  return { mode: hasControlChars(body) ? 'raw' : 'paste', data, enter };
}

/** One line for the list: the first line of the text with control characters written as `^C`
 *  (`^[` for ESC) and the 8-bit ones by their code, so an invisible character shows what it is. */
export function previewText(text: string): string {
  const first = text.split(/\r?\n/, 1)[0];
  return first.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, (c) => {
    const code = c.charCodeAt(0);
    if (code >= 0x80) return `\\x${code.toString(16)}`;
    return code === 0x7f ? '^?' : `^${String.fromCharCode(code + 64)}`;
  });
}

/** Snippets whose name or text contains the filter (case-insensitive), names first. */
export function filterSnippets<S extends { name: string; text: string }>(snippets: S[], filter: string): S[] {
  const f = filter.trim().toLowerCase();
  const sorted = [...snippets].sort((a, b) => a.name.localeCompare(b.name));
  if (!f) return sorted;
  const byName = sorted.filter((s) => s.name.toLowerCase().includes(f));
  const byText = sorted.filter((s) => !byName.includes(s) && s.text.toLowerCase().includes(f));
  return [...byName, ...byText];
}
