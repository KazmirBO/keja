import { describe, expect, it } from 'vitest';
import { buttonMask, createKeyTracker, keysymFor, wheelBit } from './vncKeys';

const press = (keysym: number) => ({ keysym, down: true });
const release = (keysym: number) => ({ keysym, down: false });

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
    expect(keysymFor('KeyX', 'Ω')).toBe(0x010003a9);
    expect(keysymFor('KeyX', '\u{1f600}')).toBe(0x0101f600);
  });

  it('gives Latin-2 letters and the euro the keysyms of the keyboard layouts', () => {
    const polish = {
      ą: 0x1b1, ć: 0x1e6, ę: 0x1ea, ł: 0x1b3, ń: 0x1f1, ś: 0x1b6, ź: 0x1bc, ż: 0x1bf,
      Ą: 0x1a1, Ć: 0x1c6, Ę: 0x1ca, Ł: 0x1a3, Ń: 0x1d1, Ś: 0x1a6, Ź: 0x1ac, Ż: 0x1af,
    };
    for (const [char, keysym] of Object.entries(polish)) expect(keysymFor('KeyX', char)).toBe(keysym);
    expect(keysymFor('KeyE', '€')).toBe(0x20ac);
    // The ends of the table and a letter it shares with Latin-1.
    expect(keysymFor('KeyX', '˙')).toBe(0x1ff);
    expect(keysymFor('KeyX', 'ř')).toBe(0x1f8);
    expect(keysymFor('KeyX', 'ä')).toBe(0xe4);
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
    expect(keys.event('ShiftLeft', 'Shift', true)).toEqual([press(0xffe1)]);
    expect(keys.event('KeyA', 'A', true)).toEqual([press(0x41)]);
    expect(keys.event('ShiftLeft', 'Shift', false)).toEqual([release(0xffe1)]);
    // Shift already released: the browser reports "a", the server must get the "A" it got before.
    expect(keys.event('KeyA', 'a', false)).toEqual([release(0x41)]);
    expect(keys.event('BracketLeft', 'Dead', true)).toBeNull();
    expect(keys.releaseAll()).toEqual([]);
  });

  it('lists the pressed keys once for releasing', () => {
    const keys = createKeyTracker();
    keys.event('ControlLeft', 'Control', true);
    keys.event('KeyC', 'c', true);
    keys.event('KeyC', 'c', true);
    expect(keys.releaseAll()).toEqual([release(0xffe3), release(0x63)]);
    expect(keys.releaseAll()).toEqual([]);
  });
});

describe('AltGr on Windows', () => {
  it('drops the left Ctrl that comes with AltGr, also when the key repeats', () => {
    const keys = createKeyTracker(true);
    expect(keys.event('ControlLeft', 'Control', true, 1000)).toEqual([]);
    expect(keys.holding()).toBe(true);
    expect(keys.event('AltRight', 'AltGraph', true, 1000)).toEqual([press(0xfe03)]);
    expect(keys.holding()).toBe(false);
    expect(keys.event('ControlLeft', 'Control', true, 1500)).toEqual([]);
    expect(keys.event('AltRight', 'AltGraph', true, 1501)).toEqual([press(0xfe03)]);
    expect(keys.event('KeyA', 'ą', true, 1600)).toEqual([press(0x1b1)]);
    expect(keys.event('KeyA', 'ą', false, 1700)).toEqual([release(0x1b1)]);
    expect(keys.event('ControlLeft', 'Control', false, 1800)).toEqual([]);
    expect(keys.event('AltRight', 'AltGraph', false, 1800)).toEqual([release(0xfe03)]);
    expect(keys.releaseAll()).toEqual([]);
  });

  it('sends a real left Ctrl before the next key, when it is released or after the wait', () => {
    const keys = createKeyTracker(true);
    keys.event('ControlLeft', 'Control', true, 0);
    expect(keys.event('KeyC', 'c', true, 20)).toEqual([press(0xffe3), press(0x63)]);
    keys.event('KeyC', 'c', false, 30);
    expect(keys.event('ControlLeft', 'Control', false, 40)).toEqual([release(0xffe3)]);

    keys.event('ControlLeft', 'Control', true, 100);
    expect(keys.event('ControlLeft', 'Control', false, 120)).toEqual([press(0xffe3), release(0xffe3)]);

    keys.event('ControlLeft', 'Control', true, 200);
    expect(keys.flush()).toEqual([press(0xffe3)]);
    expect(keys.flush()).toEqual([]);
    // A repeat of a Ctrl already sent, then Ctrl and the right Alt pressed one after the other.
    expect(keys.event('ControlLeft', 'Control', true, 700)).toEqual([press(0xffe3)]);
    expect(keys.event('AltRight', 'AltGraph', true, 720)).toEqual([press(0xfe03)]);
  });

  it('forgets a held Ctrl when the focus is lost', () => {
    const keys = createKeyTracker(true);
    keys.event('ControlLeft', 'Control', true, 0);
    expect(keys.releaseAll()).toEqual([]);
    expect(keys.holding()).toBe(false);
  });

  it('sends the left Ctrl at once on other systems', () => {
    expect(createKeyTracker().event('ControlLeft', 'Control', true, 0)).toEqual([press(0xffe3)]);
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
