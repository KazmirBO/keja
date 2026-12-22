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

/** CSS cursor of a remote pointer: its pixels are physical like those of the desktop, so on a scaled
 * screen the picture has to be drawn `ratio` times denser. `bitmap` gives the picture as a URL,
 * reduced by the given factor; it is reduced only when the engine does not know `image-set` in a
 * cursor (`imageSet`). */
export function pointerCss(p: PointerShape, ratio: number, imageSet: boolean, bitmap: (reduce: number) => string): string {
  if (ratio === 1) return `url(${bitmap(1)}) ${p.hot_x} ${p.hot_y}, default`;
  const x = Math.floor(p.hot_x / ratio);
  const y = Math.floor(p.hot_y / ratio);
  return imageSet ? `image-set(url(${bitmap(1)}) ${ratio}x) ${x} ${y}, default` : `url(${bitmap(ratio)}) ${x} ${y}, default`;
}
