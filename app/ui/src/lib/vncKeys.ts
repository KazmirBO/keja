// Keys of a VNC session: RFB sends X11 keysyms, not scancodes. Keys that do not type a character
// are mapped by their name, the others by the character they type in the local layout, so the
// remote side gets the character the user sees on the key.

/** Modifiers by their position, because the left and the right key have different keysyms. */
const BY_CODE: Record<string, number> = {
  ShiftLeft: 0xffe1, ShiftRight: 0xffe2,
  ControlLeft: 0xffe3, ControlRight: 0xffe4,
  AltLeft: 0xffe9, AltRight: 0xffea,
  MetaLeft: 0xffeb, MetaRight: 0xffec,
  NumpadEnter: 0xff8d,
};

/** Keys without a character, by `KeyboardEvent.key`. */
const BY_KEY: Record<string, number> = {
  Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, Pause: 0xff13, ScrollLock: 0xff14, Escape: 0xff1b,
  Home: 0xff50, ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54,
  PageUp: 0xff55, PageDown: 0xff56, End: 0xff57, PrintScreen: 0xff61, Insert: 0xff63,
  ContextMenu: 0xff67, NumLock: 0xff7f, CapsLock: 0xffe5, Delete: 0xffff,
  Shift: 0xffe1, Control: 0xffe3, Alt: 0xffe9, Meta: 0xffeb, AltGraph: 0xfe03,
};
for (let n = 1; n <= 24; n++) BY_KEY[`F${n}`] = 0xffbe + n - 1;

/** Keysym of a key, `null` when it has none (a dead key, an unknown key, a control character). */
export function keysymFor(code: string, key: string): number | null {
  // AltGraph first: on layouts with it the right Alt types characters and is not a plain Alt.
  if (key === 'AltGraph') return BY_KEY.AltGraph;
  const byCode = BY_CODE[code];
  if (byCode !== undefined) return byCode;
  const named = BY_KEY[key];
  if (named !== undefined) return named;
  const chars = Array.from(key);
  if (chars.length !== 1) return null;
  const cp = chars[0].codePointAt(0)!;
  if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0)) return null;
  // Latin-1 characters are their own keysyms, the others use the Unicode range of X11.
  return cp < 0x100 ? cp : 0x01000000 + cp;
}

/**
 * Pressed keys of a session by `KeyboardEvent.code`: a key is released with the keysym it was
 * pressed with, even when a modifier changed the character in between (Shift released before the
 * letter).
 */
export function createKeyTracker() {
  const pressed = new Map<string, number>();
  return {
    /** Keysym to send for the event, `null` when the key is not sent. */
    event(code: string, key: string, down: boolean): number | null {
      if (down) {
        const keysym = pressed.get(code) ?? keysymFor(code, key);
        if (keysym !== null) pressed.set(code, keysym);
        return keysym;
      }
      const keysym = pressed.get(code) ?? keysymFor(code, key);
      pressed.delete(code);
      return keysym;
    },
    /** Keysyms of every pressed key, emptied (for releasing them when focus is lost). */
    releaseAll(): number[] {
      const all = [...pressed.values()];
      pressed.clear();
      return all;
    },
  };
}

/** RFB button mask from `MouseEvent.buttons` (left, middle and right are bits 0, 1 and 2). */
export function buttonMask(buttons: number): number {
  return (buttons & 1 ? 1 : 0) | (buttons & 4 ? 2 : 0) | (buttons & 2 ? 4 : 0);
}

/** Bit of a wheel notch in the RFB mask: up 3, down 4, left 5, right 6. */
export function wheelBit(vertical: boolean, positive: boolean): number {
  return vertical ? (positive ? 1 << 4 : 1 << 3) : positive ? 1 << 6 : 1 << 5;
}

/** Ctrl+Alt+Del as keysyms, pressed in order and released backwards. */
export const CTRL_ALT_DEL = [0xffe3, 0xffe9, 0xffff];
