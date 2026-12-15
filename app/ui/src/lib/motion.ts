/**
 * Shared motion settings for Svelte transitions. CSS animations and transitions use the tokens
 * in `tokens.css` and are cut short by the reduced motion rule in `app.css`; JavaScript
 * transitions do not see that rule, so they take their duration from here.
 */

/** Durations in milliseconds, the same values as `--dur-fast`, `--dur` and `--dur-slow`. */
export const DUR_FAST = 120;
export const DUR = 180;
export const DUR_SLOW = 260;

const QUERY = '(prefers-reduced-motion: reduce)';

/** True when the system asks for reduced motion (false outside a browser). */
export function reducedMotion(): boolean {
  return typeof matchMedia === 'function' && matchMedia(QUERY).matches;
}

/** The duration to use for a transition: zero with reduced motion. */
export function duration(ms: number, reduced: boolean = reducedMotion()): number {
  return reduced ? 0 : ms;
}

/** Ease out (fast start, quiet stop), the same curve as `--ease-out`. */
export function easeOut(t: number): number {
  return 1 - Math.pow(1 - t, 3);
}
