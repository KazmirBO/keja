/** Largest side of a remote cursor that the interface accepts. There are two limits: the RDP process
 * accepts shapes up to 384 px, but the application passes at most 128 px to the interface; larger ones it
 * replaces with the default cursor. */
export const MAX_POINTER_SIDE = 128;

export interface PointerShape { width: number; height: number; hot_x: number; hot_y: number; rgba: number[] }

/** Checks cursor data from the RDP process; `null` means invalid data (then the default cursor).
 * A hotspot outside the bitmap is clamped to its edge. */
export function validPointer(p: PointerShape): PointerShape | null {
  const side = (n: number) => Number.isInteger(n) && n > 0 && n <= MAX_POINTER_SIDE;
  if (!side(p.width) || !side(p.height)) return null;
  if (!Array.isArray(p.rgba) || p.rgba.length !== p.width * p.height * 4) return null;
  const clamp = (n: number, max: number) => (Number.isFinite(n) ? Math.max(0, Math.min(max - 1, Math.trunc(n))) : 0);
  return { ...p, hot_x: clamp(p.hot_x, p.width), hot_y: clamp(p.hot_y, p.height) };
}
