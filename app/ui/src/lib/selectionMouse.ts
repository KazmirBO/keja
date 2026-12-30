import { isMac } from './platform';

/**
 * Follows selecting text in the terminal with the left button: `drag` while the mouse moves with the
 * button down, `done` after it is released. A selection often ends outside the terminal, so the
 * release is awaited in the whole document. The other buttons mean pasting or a menu and leave an
 * older selection in place, which must not count as a new one. The returned function stops it.
 *
 * WebKitGTK reports the side buttons ("back", "forward") as the left one, but without its bit in
 * `buttons`. Such a press must not reach the terminal: it would select text (and copy it), or click in
 * a program that uses the mouse. Not on macOS: there `buttons` tells the state from the moment the event
 * is read, and a quick click may be over by then.
 */
export function watchSelection(el: EventTarget, doc: EventTarget, on: { drag: () => void; done: () => void }, mac: boolean = isMac()): () => void {
  const onMove = (e: Event) => { if ((e as MouseEvent).buttons & 1) on.drag(); };
  const onUp = (e: Event) => {
    if ((e as MouseEvent).button !== 0) return;
    release();
    on.done();
  };
  const onDown = (e: Event) => {
    const { button, buttons } = e as MouseEvent;
    if (button !== 0) return;
    if (!mac && !(buttons & 1)) {
      e.preventDefault();
      e.stopImmediatePropagation();
      return;
    }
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
