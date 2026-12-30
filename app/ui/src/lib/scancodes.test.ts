import { describe, expect, it } from 'vitest';
import { SCANCODES, scancodeFor } from './scancodes';

describe('scancodeFor', () => {
  it('maps ordinary and extended keys', () => {
    expect(scancodeFor('KeyA')).toEqual({ scancode: 0x1e, extended: false });
    expect(scancodeFor('ArrowUp')).toEqual({ scancode: 0x48, extended: true });
    expect(scancodeFor('NumpadEnter')).toEqual({ scancode: 0x1c, extended: true });
    expect(scancodeFor('Delete')).toEqual({ scancode: 0x53, extended: true });
    expect(scancodeFor('PrintScreen')).toEqual({ scancode: 0x37, extended: true });
    expect(scancodeFor('F13')).toEqual({ scancode: 0x64, extended: false });
    expect(scancodeFor('F24')).toEqual({ scancode: 0x76, extended: false });
    expect(scancodeFor('IntlRo')).toEqual({ scancode: 0x73, extended: false });
  });
  it('an unknown key returns null', () => {
    expect(scancodeFor('LaunchMail')).toBeNull();
  });
  it('every pair (code, extended) is unique', () => {
    const seen = new Set<string>();
    for (const [name, [c, e]] of Object.entries(SCANCODES)) {
      const key = `${c}:${e}`;
      expect(seen.has(key), `${name} duplicates ${key}`).toBe(false);
      seen.add(key);
    }
  });
});
