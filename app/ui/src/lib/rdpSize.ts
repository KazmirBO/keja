/** Size in pixels. */
export interface Size { width: number; height: number }

/** Desktop size we ask the server for given the room in the window: a multiple of 4 in the range
 * accepted by the RDP process (200-8192). The image is always drawn 1:1, so it is the desktop
 * resolution, not the image scale, that follows the window size. */
export function desktopSize(boxWidth: number, boxHeight: number): Size {
  const side = (v: number) => Math.min(8192, Math.max(200, Math.floor(v / 4) * 4));
  return { width: side(boxWidth), height: side(boxHeight) };
}
