/** Pixels of one notch in the engines that do not tell it otherwise. */
const NOTCH = 100;
/** Most notches of one event: a fast turn must not flood the session. */
const MOST = 5;

type Delta = Pick<WheelEvent, 'deltaX' | 'deltaY' | 'deltaMode'>;

/**
 * Wheel notches of an event from its delta on one axis. `ticks` is the older `wheelDelta`, 120 for a
 * notch: a mouse wheel is counted from it, because the pixels of a notch depend on the system (WebKitGTK
 * takes them from the height of the window: 44 at 300 px, 167 at 2160 px). Smooth scrolling (a touchpad)
 * has only pixels, and its remainder waits in `rest` for the next events.
 */
export function createWheel() {
  const rest = { x: 0, y: 0 };

  function notches(axis: 'x' | 'y', delta: number, mode: number, ticks: number): number {
    // A touchpad in Chromium and WebKit gives exactly three units for a pixel.
    if (ticks !== 0 && ticks % 120 === 0 && Math.abs(ticks) !== Math.abs(delta) * 3) {
      rest[axis] = 0;
      return Math.sign(delta) * Math.abs(ticks / 120);
    }
    // Lines and pages are converted to pixels.
    const px = mode === 1 ? delta * 40 : mode === 2 ? delta * 800 : delta;
    if (Math.abs(px) >= NOTCH / 2) {
      rest[axis] = 0;
      return Math.sign(px) * Math.max(1, Math.round(Math.abs(px) / NOTCH));
    }
    rest[axis] += px;
    if (Math.abs(rest[axis]) < NOTCH / 2) return 0;
    const step = Math.sign(rest[axis]);
    rest[axis] = 0;
    return step;
  }

  const limited = (n: number) => Math.max(-MOST, Math.min(MOST, n));

  /** Notches to the right (`x`) and down (`y`). */
  return (e: Delta & { wheelDeltaX?: number; wheelDeltaY?: number }) => ({
    x: limited(notches('x', e.deltaX, e.deltaMode, e.wheelDeltaX ?? 0)),
    y: limited(notches('y', e.deltaY, e.deltaMode, e.wheelDeltaY ?? 0)),
  });
}
