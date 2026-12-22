/** Size in pixels. */
export interface Size { width: number; height: number }

/** Desktop we ask the server for given the room in the window (CSS pixels) and the ratio of
 * physical to CSS pixels: the size in physical pixels, a multiple of 4 in the range accepted by the
 * RDP process (200-8192), and the scale of the screen in percent, so that the server draws text and
 * controls at the size used on this computer. Without the scaling mode one pixel of the desktop is
 * one pixel of the screen, so it is the desktop resolution, not the image scale, that follows the
 * window size. */
export function desktopFor(boxWidth: number, boxHeight: number, ratio: number): Size & { scale: number } {
  const r = Number.isFinite(ratio) && ratio > 0 ? ratio : 1;
  // The addition covers products such as 115 * 1.2, which come out just below the whole number.
  const side = (v: number) => Math.min(8192, Math.max(200, Math.floor((v * r) / 4 + 1e-6) * 4));
  return {
    width: side(boxWidth),
    height: side(boxHeight),
    // The range of the protocol; a server has nothing below 100%.
    scale: Math.min(500, Math.max(100, Math.round(r * 100))),
  };
}

/** Size on the screen of a desktop scaled to the room (the scaling mode): as large as fits, with
 * the proportions kept, in whole pixels and at least 1 px; an empty room or desktop gives no
 * size. */
export function fittedSize(desk: Size, box: Size): Size | null {
  if (desk.width <= 0 || desk.height <= 0 || box.width <= 0 || box.height <= 0) return null;
  const scale = Math.min(box.width / desk.width, box.height / desk.height);
  return {
    width: Math.max(1, Math.floor(desk.width * scale)),
    height: Math.max(1, Math.floor(desk.height * scale)),
  };
}
