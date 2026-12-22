// Choice of the initial focus element in a modal window, split out of the component so that it can
// be checked without DOM. Candidates are in document order; disabled controls do not accept focus
// (`focus()` has no effect then), so we skip them. No result means: focus on the window itself.
export interface FocusCandidate {
  disabled: boolean;
}

export function initialFocusIndex(candidates: readonly FocusCandidate[]): number | null {
  const i = candidates.findIndex((c) => !c.disabled);
  return i < 0 ? null : i;
}

/**
 * A session view that stopped being the focused tab gives up DOM focus, if it has it. In a screen
 * split it stays visible, so the browser will not take focus away by itself, and keys, pasting and the
 * RDP clipboard focus would then go to a session whose focus outline is not shown (e.g. when focus
 * moves to an RDP pane without a connection, which gives no focus to the canvas). Returns whether
 * focus was taken away.
 */
export function releaseFocusInside<T extends { blur(): void }>(
  container: { contains(node: NoInfer<T>): boolean } | null | undefined,
  focused: T | null | undefined,
): boolean {
  if (!container || !focused || !container.contains(focused)) return false;
  focused.blur();
  return true;
}

/** Element as far as the choice below needs it (so that it can be checked without DOM). */
interface Focusable {
  matches(selector: string): boolean;
}

/**
 * Focus is in a field or an open menu outside the session view, so a session that has just connected
 * must not take it: the rest of the typed text would go to the server. The hidden field of a terminal
 * does not count, because its session gives up focus by itself.
 */
export function busyOutside<T extends Focusable>(
  container: { contains(node: NoInfer<T>): boolean } | null | undefined,
  focused: T | null | undefined,
): boolean {
  if (!focused || container?.contains(focused)) return false;
  return focused.matches('input, textarea, select, [contenteditable], [role^="menuitem"]') && !focused.matches('.xterm-helper-textarea');
}

/** Gives focus back to an element that may be gone by now (a removed row, a closed tab). */
export function returnFocus(to: { isConnected: boolean; focus(options?: { preventScroll?: boolean }): void } | null | undefined): void {
  if (to?.isConnected) to.focus({ preventScroll: true });
}
