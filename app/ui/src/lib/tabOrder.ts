/** Order of session tabs: pure functions for dragging and for moving by one place. */

/** List with the element moved from position `from` to position `to` (counted after taking it
 * out). Indexes outside the list and `from === to` return an unchanged copy. */
export function moveItem<T>(list: readonly T[], from: number, to: number): T[] {
  const out = [...list];
  if (from < 0 || from >= out.length || to < 0 || to >= out.length || from === to) return out;
  const [item] = out.splice(from, 1);
  out.splice(to, 0, item);
  return out;
}

/**
 * Target position (for `moveItem`) after dropping the element `from` before or after the element
 * `target`.
 */
export function dropIndex(from: number, target: number, after: boolean): number {
  // After the dragged element is taken out everything after it moves one place to the left.
  const shifted = target > from ? target - 1 : target;
  return shifted + (after && target !== from ? 1 : 0);
}
