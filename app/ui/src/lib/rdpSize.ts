/** Size in pixels. */
export interface Size { width: number; height: number }

/** Desktop size we ask the server for given the room in the window: a multiple of 4 in the range
 * accepted by the RDP process (200-8192). Without scaling the image is drawn 1:1, so it is the
 * desktop resolution, not the image scale, that follows the window size. */
export function desktopSize(boxWidth: number, boxHeight: number): Size {
  const side = (v: number) => Math.min(8192, Math.max(200, Math.floor(v / 4) * 4));
  return { width: side(boxWidth), height: side(boxHeight) };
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
