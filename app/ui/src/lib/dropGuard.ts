// The window has `dragDropEnabled: false`, so drops are handled by the WebView itself. A dropped
// file or link that no place in the interface accepted is opened by the WebView in the main window:
// a foreign page replaces the interface, and the reload closes all sessions. The guard at window
// level rejects such drops. Places that accept a drop (hosts tree, tabs, terminal, files panel)
// call `preventDefault` themselves, so their events stay untouched.

type Target = { tagName?: string; isContentEditable?: boolean; classList?: { contains(c: string): boolean } } | null;

/**
 * A text field into which dragged text is inserted the usual way (excluding the xterm terminal field).
 */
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
 * A `dragover` or `drop` event that reached the window: stops the default WebView action (opening the
 * file or link), unless another place already handled the event or it is text over a text field.
 */
export function guardDrop(e: DragLike, kind: 'dragover' | 'drop'): void {
  if (e.defaultPrevented) return;
  const files = !!e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files');
  if (!files && editable(e.target as Target)) return;
  e.preventDefault();
  // The pointer shows that dropping is not allowed here; `drop` then does not arrive at all.
  if (kind === 'dragover' && e.dataTransfer) e.dataTransfer.dropEffect = 'none';
}

/** Turns on the guard in the window (bubbling phase, so element handlers run first). */
export function installDropGuard(w: Window): void {
  w.addEventListener('dragover', (e) => guardDrop(e, 'dragover'));
  w.addEventListener('drop', (e) => guardDrop(e, 'drop'));
}
