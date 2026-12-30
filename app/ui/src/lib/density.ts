/**
 * Calls `changed` when the ratio of physical to CSS pixels changes (the window moved to a screen
 * with another scale, or the setting changed), and returns a function that ends it. The size of an
 * element may stay the same then, so a `ResizeObserver` alone would miss it.
 */
export function followDensity(changed: () => void): () => void {
  let query: MediaQueryList | undefined;
  // A query matches one ratio, so each change needs a new one.
  const follow = () => {
    query?.removeEventListener('change', next);
    query = window.matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`);
    query.addEventListener('change', next);
  };
  const next = () => {
    follow();
    changed();
  };
  follow();
  return () => query?.removeEventListener('change', next);
}
