// Lock keys (Caps, Num and Scroll Lock) of an RDP session. The server keeps its own state, which
// changes only with the keys it gets, so a lock key pressed in another window would leave the two
// computers different until the end of the session.

export interface Locks { caps: boolean; num: boolean; scroll: boolean }

/** The parts of a keyboard event that say something about the lock keys. */
type KeyInfo = Pick<KeyboardEvent, 'code' | 'key' | 'shiftKey' | 'getModifierState'>;
/** Keyboard and mouse events carry the state of the locks. */
type Modifiers = Pick<MouseEvent, 'getModifierState'>;

const LOCK_KEYS = new Set(['CapsLock', 'NumLock', 'ScrollLock']);
/** Keys of the numeric pad that Num Lock switches between a character and a movement. */
const NUM_KEYS = /^Numpad(\d|Decimal)$/;

/** State of Num Lock seen in a key of the numeric pad; `null` when the key says nothing. */
export function numFromKey(e: KeyInfo): boolean | null {
  // Shift reverses the meaning of these keys on some systems.
  if (!NUM_KEYS.test(e.code) || e.shiftKey || e.key === 'Unidentified') return null;
  return e.key.length === 1;
}

/**
 * Decides when the server has to be told about the lock keys: once after the session gets focus
 * (`refresh`), before the first input. `numReadable`: whether `getModifierState('NumLock')` works;
 * WebKit always says that Num Lock is off, so there it is read from the keys of the numeric pad, and
 * until one of them is pressed it is taken as on.
 */
export class LockTracker {
  private stale = true;
  private num = true;

  constructor(private readonly numReadable: boolean) {}

  /** The session got focus or was connected: the locks may have changed in the meantime. */
  refresh() {
    this.stale = true;
  }

  /** State to send before this key press, or `null`. A lock key itself goes to the server like any
   *  other key and switches its state there; the engines do not agree whether its event carries the
   *  state from before or after the press, so it is never read from it. */
  beforeKey(e: KeyInfo & Pick<KeyboardEvent, 'repeat'>): Locks | null {
    if (LOCK_KEYS.has(e.code)) {
      if (e.code === 'NumLock' && !e.repeat) this.num = !this.num;
      return null;
    }
    const seen = this.numReadable ? null : numFromKey(e);
    if (seen !== null && seen !== this.num) {
      this.num = seen;
      this.stale = true;
    }
    return this.beforeMouse(e);
  }

  /** State to send before this mouse event, or `null`. */
  beforeMouse(e: Modifiers): Locks | null {
    if (!this.stale) return null;
    this.stale = false;
    return {
      caps: e.getModifierState('CapsLock'),
      num: this.numReadable ? e.getModifierState('NumLock') : this.num,
      scroll: e.getModifierState('ScrollLock'),
    };
  }
}
