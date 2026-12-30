// Keys of a VNC session: RFB sends X11 keysyms, not scancodes. Keys that do not type a character
// are mapped by their name, the others by the character they type in the local layout, so the
// remote side gets the character the user sees on the key.
import { isLocalKey, isModifier, isTap, lostReleases } from './keyEvents';
import type { System } from './platform';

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

/** Keys that WebKitGTK does not name ("Unidentified"): F13 to F24, Tab with Shift and the 5 of the
 *  numeric pad without Num Lock ("Clear" in Chromium), by their position. */
const UNNAMED: Record<string, number> = { Tab: BY_KEY.Tab, Numpad5: 0xff9d };
for (let n = 13; n <= 24; n++) UNNAMED[`F${n}`] = BY_KEY[`F${n}`];

/**
 * ISO 8859-2 from 0xa1 on. The letters it adds to Latin-1 have keysyms older than the Unicode range
 * (0x100 + the code in the table), and these stand in the keyboard layouts: wayvnc and QEMU look a
 * keysym up in the layout and drop one that is not there.
 */
const LATIN2 =
  'Ą˘Ł¤ĽŚ§¨ŠŞŤŹ\u00adŽŻ°ą˛ł´ľśˇ¸šşťź˝žżŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙';
const EURO = 0x20ac;

/** Keysym of a character with a code above Latin-1. */
function unicodeKeysym(cp: number, char: string): number {
  // The keysym of the euro sign is equal to its code.
  if (cp === EURO) return EURO;
  const at = LATIN2.indexOf(char);
  return at >= 0 ? 0x1a1 + at : 0x01000000 + cp;
}

/** Keysym of a key, `null` when it has none (a dead key, an unknown key, a control character). */
export function keysymFor(code: string, key: string): number | null {
  // AltGraph first: on layouts with it the right Alt types characters and is not a plain Alt.
  if (key === 'AltGraph') return BY_KEY.AltGraph;
  const byCode = BY_CODE[code];
  if (byCode !== undefined) return byCode;
  const named = BY_KEY[key] ?? (key === 'Unidentified' || key === 'Clear' ? UNNAMED[code] : undefined);
  if (named !== undefined) return named;
  const chars = Array.from(key);
  if (chars.length !== 1) return null;
  const cp = chars[0].codePointAt(0)!;
  if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0)) return null;
  // Latin-1 characters are their own keysyms.
  return cp < 0x100 ? cp : unicodeKeysym(cp, chars[0]);
}

export interface KeyMessage { keysym: number; down: boolean }

/** Longest time in ms between the two events of AltGr on Windows, as in noVNC. */
const ALTGR_GAP = 50;
/** Time in ms after which a held left Ctrl is sent (`flush`) when no other key follows. */
export const CTRL_HOLD = 100;

/** The parts of a keyboard event that the tracker needs besides the key itself. */
type Modifiers = Partial<Pick<KeyboardEvent, 'shiftKey' | 'metaKey'>>;

/**
 * Character of a dead key. Only the tilde (Shift and the key left of 1, as in the Polish
 * programmer's layout): the event does not say which character it is, and the other places have
 * different ones in different layouts.
 */
const deadChar = (code: string, shift: boolean): string | null => (code === 'Backquote' && shift ? '~' : null);

const press = (keysym: number): KeyMessage => ({ keysym, down: true });
const release = (keysym: number): KeyMessage => ({ keysym, down: false });

/**
 * Pressed keys of a session by `KeyboardEvent.code`: a key is released with the keysym it was
 * pressed with, even when a modifier changed the character in between (Shift released before the
 * letter).
 *
 * Windows reports AltGr as the left Ctrl followed at once by the right Alt. Sent like that, every
 * letter typed with AltGr would be a Ctrl shortcut on the remote side, so there the left Ctrl is
 * held back until it is known whether AltGr comes (the caller calls `flush` after `CTRL_HOLD`).
 * A dead key is not composed outside a text field: its character goes out before the next key, and
 * instead of it when that one is a space.
 *
 * On macOS Option types characters like AltGr, so it is held back too, and goes out only before a
 * key without a character or the mouse. For the keys without a release see `keyEvents.ts`.
 */
export function createKeyTracker(system: System = 'other') {
  const pressed = new Map<string, number>();
  /** Time of the left Ctrl that is held back. */
  let held: number | null = null;
  /** Option keys that are held back (macOS). */
  const options = new Set<string>();
  /** Character of a dead key that waits for the next key. */
  let dead: string | null = null;
  /** Keys whose press was not sent, so neither is their release. */
  const unsent = new Set<string>();

  /** Records a press and gives its message. */
  function pressAs(code: string, keysym: number): KeyMessage {
    pressed.set(code, keysym);
    return press(keysym);
  }

  function flushCtrl(): KeyMessage[] {
    if (held === null) return [];
    held = null;
    return [pressAs('ControlLeft', BY_CODE.ControlLeft)];
  }

  function flushOptions(): KeyMessage[] {
    const out = [...options].map((code) => pressAs(code, BY_CODE[code]));
    options.clear();
    return out;
  }

  const shortcut = (codes: string[]) => codes.some((code) => pressed.has(code));

  /** The waiting dead key, typed before the key that ends its waiting. */
  function typeDead(key: string): KeyMessage[] {
    if (dead === null) return [];
    const char = dead;
    dead = null;
    // A shortcut, not typing.
    if (shortcut(['ControlLeft', 'ControlRight', 'AltLeft', 'MetaLeft', 'MetaRight'])) return [];
    // The engine composed the character itself (without AltGr no key gives another letter outside
    // ASCII here), so it comes with this key and must not come twice.
    if (key === char || (key.length === 1 && key > '\u007f' && !pressed.has('AltRight'))) return [];
    const keysym = char.charCodeAt(0);
    return [press(keysym), release(keysym)];
  }

  return {
    /**
     * Messages to send for the event at `time` (ms), `null` when the key is not sent and stays with
     * the interface.
     */
    event(code: string, key: string, down: boolean, time = 0, modifiers: Modifiers = {}): KeyMessage[] | null {
      if (isLocalKey(code, system)) return null;
      if (system === 'windows' && down && code === 'ControlLeft' && !pressed.has(code)) {
        held ??= time;
        return [];
      }
      if (held !== null && down && code === 'AltRight' && time - held <= ALTGR_GAP) held = null;
      const before = flushCtrl();
      if (system === 'mac' && (code === 'AltLeft' || code === 'AltRight')) {
        if (down && !pressed.has(code)) {
          options.add(code);
          return before;
        }
        if (options.delete(code)) return before;
      }
      if (!down && unsent.delete(code)) return before;
      if (down && !isModifier(code)) {
        unsent.delete(code);
        const typed = Array.from(key).length === 1 && !modifiers.metaKey && !shortcut(['ControlLeft', 'ControlRight']);
        if (!typed && key !== 'Dead') before.push(...flushOptions());
        const char = system === 'windows' && key === 'Dead' && !shortcut(['ControlLeft', 'ControlRight', 'AltLeft']) ? deadChar(code, !!modifiers.shiftKey) : null;
        const waited = dead !== null;
        const composed = typeDead(key);
        before.push(...composed);
        if (char !== null) {
          unsent.add(code);
          // The second of two dead keys types both.
          if (waited) before.push(press(char.charCodeAt(0)), release(char.charCodeAt(0)));
          else dead = char;
          return before;
        }
        if (key === ' ' && composed.length) {
          unsent.add(code);
          return before;
        }
      }
      const own = pressed.get(code);
      if (system === 'windows' && !down && code === 'ControlLeft' && own === undefined) return before;
      const keysym = own ?? keysymFor(code, key);
      if (keysym === null) return before.length ? before : null;
      // Read one by one: the fields of a DOM event are getters, which a spread does not copy.
      const e = { code, shiftKey: modifiers.shiftKey, metaKey: modifiers.metaKey };
      if (isTap(e, down, system)) return [...before, press(keysym), release(keysym)];
      for (const lost of lostReleases(e, down, system, pressed.keys())) {
        before.push(release(pressed.get(lost)!));
        pressed.delete(lost);
      }
      if (down) pressed.set(code, keysym);
      else pressed.delete(code);
      return [...before, { keysym, down }];
    },
    /** Whether the press of the key was sent and its release was not. */
    has: (code: string) => pressed.has(code),
    /** Whether the left Ctrl waits for `flush`. */
    holding: () => held !== null,
    /** Sends the modifiers held back: no AltGr came, or the mouse is used with them. */
    flush: () => [...flushCtrl(), ...flushOptions()],
    /** Releases of every pressed key, emptied (for releasing them when focus is lost). */
    releaseAll(): KeyMessage[] {
      held = null;
      dead = null;
      options.clear();
      unsent.clear();
      const all = [...pressed.values()].map(release);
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
