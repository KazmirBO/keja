/**
 * Follows selecting text in the terminal with the left button: `drag` while the mouse moves with the
 * button down, `done` after it is released. A selection often ends outside the terminal, so the
 * release is awaited in the whole document. The other buttons mean pasting or a menu and leave an
 * older selection in place, which must not count as a new one. The returned function stops it.
 */
export function watchSelection(el: EventTarget, doc: EventTarget, on: { drag: () => void; done: () => void }): () => void {
  const onMove = (e: Event) => { if ((e as MouseEvent).buttons & 1) on.drag(); };
  const onUp = (e: Event) => {
    if ((e as MouseEvent).button !== 0) return;
    release();
    on.done();
  };
  const onDown = (e: Event) => {
    if ((e as MouseEvent).button !== 0) return;
    doc.addEventListener('mousemove', onMove);
    doc.addEventListener('mouseup', onUp);
  };
  const release = () => {
    doc.removeEventListener('mousemove', onMove);
    doc.removeEventListener('mouseup', onUp);
  };
  el.addEventListener('mousedown', onDown, { capture: true });
  return () => {
    el.removeEventListener('mousedown', onDown, { capture: true });
    release();
  };
}
