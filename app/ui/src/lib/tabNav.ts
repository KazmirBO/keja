/**
 * Target index of a tab after a key press (ARIA tabs pattern), or `null` when the key is not for
 * navigation. Arrow keys wrap around at the ends of the list.
 */
export function tabKeyTarget(
  key: string, index: number, count: number, orientation: 'horizontal' | 'vertical',
): number | null {
  if (count <= 0) return null;
  const prev = orientation === 'horizontal' ? 'ArrowLeft' : 'ArrowUp';
  const next = orientation === 'horizontal' ? 'ArrowRight' : 'ArrowDown';
  switch (key) {
    case prev: return (index - 1 + count) % count;
    case next: return (index + 1) % count;
    case 'Home': return 0;
    case 'End': return count - 1;
    default: return null;
  }
}
