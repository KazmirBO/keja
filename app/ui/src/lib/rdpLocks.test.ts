import { describe, expect, it } from 'vitest';
import { LockTracker, numFromKey } from './rdpLocks';

const key = (code: string, k: string, on: string[] = [], more: { shiftKey?: boolean; repeat?: boolean } = {}) => ({
  code, key: k, shiftKey: false, repeat: false, ...more, getModifierState: (m: string) => on.includes(m),
});

describe('LockTracker', () => {
  it('gives the state once after focus, before the first key', () => {
    const l = new LockTracker(true);
    expect(l.beforeKey(key('KeyA', 'A', ['CapsLock']))).toEqual({ caps: true, num: false, scroll: false });
    expect(l.beforeKey(key('KeyB', 'B', ['CapsLock']))).toBeNull();
    l.refresh();
    expect(l.beforeMouse(key('', '', ['NumLock', 'ScrollLock']))).toEqual({ caps: false, num: true, scroll: true });
    expect(l.beforeKey(key('KeyA', 'a', ['NumLock']))).toBeNull();
  });
  it('a lock key as the first one waits for the next key, whose state is certain', () => {
    const l = new LockTracker(true);
    expect(l.beforeKey(key('CapsLock', 'CapsLock'))).toBeNull();
    expect(l.beforeKey(key('KeyA', 'A', ['CapsLock']))).toEqual({ caps: true, num: false, scroll: false });
  });
  it('WebKit: Num Lock is on until the numeric pad says otherwise', () => {
    const l = new LockTracker(false);
    expect(l.beforeKey(key('KeyA', 'a'))?.num).toBe(true);
    expect(l.beforeKey(key('Numpad7', '7'))).toBeNull();
    expect(l.beforeKey(key('Numpad7', 'Home'))).toEqual({ caps: false, num: false, scroll: false });
    expect(l.beforeKey(key('Numpad4', 'ArrowLeft'))).toBeNull();
    // Switched in the session: the server switched too, so there is nothing to send.
    expect(l.beforeKey(key('NumLock', 'NumLock'))).toBeNull();
    expect(l.beforeKey(key('NumLock', 'NumLock', [], { repeat: true }))).toBeNull();
    expect(l.beforeKey(key('Numpad4', '4'))).toBeNull();
    l.refresh();
    expect(l.beforeKey(key('KeyA', 'a'))?.num).toBe(true);
  });
});

describe('numFromKey', () => {
  it('reads only keys that Num Lock switches', () => {
    expect(numFromKey(key('NumpadDecimal', ','))).toBe(true);
    expect(numFromKey(key('NumpadDecimal', 'Delete'))).toBe(false);
    expect(numFromKey(key('Numpad5', 'Clear'))).toBe(false);
    expect(numFromKey(key('NumpadAdd', '+'))).toBeNull();
    expect(numFromKey(key('Numpad1', 'End', [], { shiftKey: true }))).toBeNull();
    expect(numFromKey(key('Digit1', '1'))).toBeNull();
  });
});
