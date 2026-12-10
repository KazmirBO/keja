import type { Size } from './rdpSize';

/** Position of the RDP session panel: distances (in pixels) from the nearer edges of the view.
 * Anchoring in the nearer corner makes the panel stay at it when the window changes size. */
export interface BarPos { h: 'left' | 'right'; x: number; v: 'top' | 'bottom'; y: number }

/** Default position: top right corner. */
export const DEFAULT_BAR: BarPos = { h: 'right', x: 8, v: 'top', y: 8 };

const KEY = 'mrm.rdpBar';
/** Upper limit of a saved distance; a larger value is a damaged value, not a position. */
const MAX_OFFSET = 100_000;

/** Top left corner of the panel limited so that the whole panel stays in the view. */
export function clampBar(left: number, top: number, bar: Size, box: Size): { left: number; top: number } {
  const side = (v: number, max: number) => Math.round(Math.min(Math.max(0, max), Math.max(0, v)));
  return { left: side(left, box.width - bar.width), top: side(top, box.height - bar.height) };
}

/** Turns the position of the top left corner into distances from the nearer edges of the view. */
export function anchorBar(left: number, top: number, bar: Size, box: Size): BarPos {
  const p = clampBar(left, top, bar, box);
  const right = Math.max(0, box.width - bar.width - p.left);
  const bottom = Math.max(0, box.height - bar.height - p.top);
  return {
    h: p.left <= right ? 'left' : 'right',
    x: Math.min(p.left, right),
    v: p.top <= bottom ? 'top' : 'bottom',
    y: Math.min(p.top, bottom),
  };
}

/** CSS style of the panel. The distance is limited by the view size, so the panel does not leave
 * a window that has shrunk since the position was saved. */
export function barStyle(pos: BarPos, bar: Size): string {
  const side = (offset: number, size: number) => `max(0px, min(${offset}px, calc(100% - ${size}px)))`;
  return `${pos.h}: ${side(pos.x, bar.width)}; ${pos.v}: ${side(pos.y, bar.height)};`;
}

/** Reads the saved position; no value or an invalid value gives the default position. */
export function parseBarPos(raw: string | null): BarPos {
  try {
    const p = JSON.parse(raw ?? 'null') as Partial<BarPos> | null;
    const offset = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= MAX_OFFSET;
    if (p && (p.h === 'left' || p.h === 'right') && (p.v === 'top' || p.v === 'bottom') && offset(p.x) && offset(p.y)) {
      return { h: p.h, x: Math.round(p.x), v: p.v, y: Math.round(p.y) };
    }
  } catch { /* the stored value is not valid JSON */ }
  return { ...DEFAULT_BAR };
}

/**
 * Position of the panel remembered on this machine (local storage of the view, like expanded
 * folders).
 */
export function loadBarPos(): BarPos {
  try { return parseBarPos(localStorage.getItem(KEY)); } catch { return { ...DEFAULT_BAR }; }
}

export function saveBarPos(pos: BarPos) {
  try { localStorage.setItem(KEY, JSON.stringify(pos)); } catch { /* no local storage */ }
}
