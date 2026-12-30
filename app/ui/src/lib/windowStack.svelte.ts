import { getContext, setContext, untrack } from 'svelte';

// Order of the open windows: modal windows (`Modal.svelte`) and quick connect. A window may open at
// any moment above another one (a question from a connection, quitting the program), so the one
// opened last is drawn on top and takes the keys. The place of a window in the document decides
// neither.

export interface OpenWindow {
  /** The window it was opened in; it stands inside the parent also in the document. */
  readonly parent: OpenWindow | null;
  /** The element that had focus before the window took it. */
  back: Element | null;
}

/** Layers for windows: above the session views and the hosts tree, below menus (70) and
 *  notifications (80). */
export const FIRST_LAYER = 50;
const LAST_LAYER = 69;

/** Open windows, the one opened last at the end. */
let open = $state.raw<readonly OpenWindow[]>([]);

export function enterWindow(parent: OpenWindow | null = null): OpenWindow {
  const w: OpenWindow = { parent, back: null };
  open = [...open, w];
  return w;
}

export function leaveWindow(w: OpenWindow): void {
  open = open.filter((x) => x !== w);
}

/** Only the top window reacts to keys. */
export function isTopWindow(w: OpenWindow): boolean {
  return open[open.length - 1] === w;
}

/**
 * The `z-index` of a window. A window cannot be drawn above what covers its parent, so a parent
 * goes as high as the last window opened in it.
 */
export function windowLayer(w: OpenWindow): number {
  let top = 0;
  open.forEach((x, i) => {
    for (let at: OpenWindow | null = x; at; at = at.parent) if (at === w) top = i;
  });
  return Math.min(FIRST_LAYER + top, LAST_LAYER);
}

/** Registers the window of the calling component for as long as the component lives. */
export function trackWindow(): OpenWindow {
  const w = untrack(() => enterWindow(getContext<OpenWindow | undefined>(trackWindow) ?? null));
  setContext(trackWindow, w);
  // `pre`: it runs at once, so also a window that goes away before the first paint is taken off.
  $effect.pre(() => () => leaveWindow(w));
  return w;
}

/**
 * Remembers where focus was before the window takes it. The returned function, called after the
 * window is gone, gives it back, unless something else took it over in the meantime (e.g. the
 * terminal after the connection is made).
 */
export function keepFocus(w: OpenWindow, element: { contains(other: Element): boolean }): () => void {
  w.back = document.activeElement;
  return () => {
    // A window opened above this one would return focus to an element that is no longer there.
    for (const x of open) if (x !== w && x.back && element.contains(x.back)) x.back = w.back;
    const now = document.activeElement;
    if (!now || now === document.body) (w.back as HTMLElement | null)?.focus?.();
  };
}
