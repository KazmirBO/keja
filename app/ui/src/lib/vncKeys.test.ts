import { describe, expect, it } from 'vitest';
import { buttonMask, createKeyTracker, keysymFor, wheelBit } from './vncKeys';

describe('keysymFor', () => {
  it('maps keys without a character by name', () => {
    expect(keysymFor('Enter', 'Enter')).toBe(0xff0d);
    expect(keysymFor('Escape', 'Escape')).toBe(0xff1b);
    expect(keysymFor('ArrowDown', 'ArrowDown')).toBe(0xff54);
    expect(keysymFor('F1', 'F1')).toBe(0xffbe);
    expect(keysymFor('F12', 'F12')).toBe(0xffc9);
    // The numeric keypad without Num Lock gives the names of the navigation keys.
    expect(keysymFor('Numpad7', 'Home')).toBe(0xff50);
  });

  it('tells the left modifier from the right one', () => {
    expect(keysymFor('ShiftLeft', 'Shift')).toBe(0xffe1);
    expect(keysymFor('ShiftRight', 'Shift')).toBe(0xffe2);
    expect(keysymFor('ControlRight', 'Control')).toBe(0xffe4);
    expect(keysymFor('AltRight', 'AltGraph')).toBe(0xfe03);
    expect(keysymFor('NumpadEnter', 'Enter')).toBe(0xff8d);
  });

  it('maps characters through Latin-1 or the Unicode range', () => {
    expect(keysymFor('KeyA', 'a')).toBe(0x61);
    expect(keysymFor('KeyA', 'A')).toBe(0x41);
    expect(keysymFor('Space', ' ')).toBe(0x20);
    expect(keysymFor('KeyO', 'ó')).toBe(0xf3);
    expect(keysymFor('KeyL', 'ł')).toBe(0x01000142);
    expect(keysymFor('KeyE', '€')).toBe(0x010020ac);
    expect(keysymFor('KeyX', '\u{1f600}')).toBe(0x0101f600);
  });

  it('gives nothing for dead keys, unknown keys and control characters', () => {
    expect(keysymFor('BracketLeft', 'Dead')).toBeNull();
    expect(keysymFor('', 'Unidentified')).toBeNull();
    expect(keysymFor('KeyA', '\u0007')).toBeNull();
    expect(keysymFor('KeyA', '\u0085')).toBeNull();
  });
});

describe('createKeyTracker', () => {
  it('releases a key with the keysym it was pressed with', () => {
    const keys = createKeyTracker();
    expect(keys.event('ShiftLeft', 'Shift', true)).toBe(0xffe1);
    expect(keys.event('KeyA', 'A', true)).toBe(0x41);
    expect(keys.event('ShiftLeft', 'Shift', false)).toBe(0xffe1);
    // Shift already released: the browser reports "a", the server must get the "A" it got before.
    expect(keys.event('KeyA', 'a', false)).toBe(0x41);
    expect(keys.releaseAll()).toEqual([]);
  });

  it('lists the pressed keys once for releasing', () => {
    const keys = createKeyTracker();
    keys.event('ControlLeft', 'Control', true);
    keys.event('KeyC', 'c', true);
    keys.event('KeyC', 'c', true);
    expect(keys.releaseAll().sort()).toEqual([0x63, 0xffe3].sort());
    expect(keys.releaseAll()).toEqual([]);
  });
});

describe('mouse', () => {
  it('reorders the buttons for RFB', () => {
    expect(buttonMask(0)).toBe(0);
    expect(buttonMask(1)).toBe(1);
    expect(buttonMask(2)).toBe(4);
    expect(buttonMask(4)).toBe(2);
    expect(buttonMask(1 | 2 | 4 | 8)).toBe(7);
  });

  it('gives the wheel bits', () => {
    expect(wheelBit(true, false)).toBe(8);
    expect(wheelBit(true, true)).toBe(16);
    expect(wheelBit(false, false)).toBe(32);
    expect(wheelBit(false, true)).toBe(64);
  });
});
