import { describe, expect, it } from 'vitest';
import { isLocalKey, isTap, lostReleases } from './keyEvents';
import { system } from './platform';
import { scancodeFor } from './scancodes';

describe('system', () => {
  it('tells the three systems apart', () => {
    expect(system('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0')).toBe('windows');
    expect(system('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)')).toBe('mac');
    expect(system('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15')).toBe('other');
  });
});

describe('isTap', () => {
  it('concerns only the events that come without their pair', () => {
    expect(isTap({ code: 'KeyC', metaKey: true }, true, 'mac')).toBe(true);
    expect(isTap({ code: 'MetaLeft', metaKey: true }, true, 'mac')).toBe(false);
    expect(isTap({ code: 'KeyC', metaKey: false }, true, 'mac')).toBe(false);
    expect(isTap({ code: 'CapsLock' }, false, 'mac')).toBe(true);
    for (const system of ['windows', 'other'] as const) {
      for (const down of [true, false]) {
        for (const code of ['KeyC', 'CapsLock', 'PrintScreen']) expect(isTap({ code, metaKey: true }, down, system)).toBe(false);
      }
    }
  });
});

describe('isLocalKey', () => {
  it('leaves PrintScreen to Windows, which takes its own screenshot', () => {
    expect(isLocalKey('PrintScreen', 'windows')).toBe(true);
    expect(isLocalKey('PrintScreen', 'other')).toBe(false);
    expect(isLocalKey('F13', 'windows')).toBe(false);
  });
  it('sends the Windows key of WebKitGTK only with the keys captured', () => {
    for (const code of ['OSLeft', 'OSRight']) {
      expect(isLocalKey(code, 'other')).toBe(true);
      expect(isLocalKey(code, 'other', true)).toBe(false);
      expect(scancodeFor(code)).toEqual(scancodeFor(code.replace('OS', 'Meta')));
    }
  });
});

describe('lostReleases', () => {
  const pressed = ['ShiftLeft', 'ShiftRight', 'MetaLeft', 'KeyC'];
  it('gives the other Shift on Windows and the keys held with Cmd on macOS', () => {
    expect(lostReleases({ code: 'ShiftRight', shiftKey: false }, false, 'windows', pressed)).toEqual(['ShiftLeft']);
    expect(lostReleases({ code: 'ShiftRight', shiftKey: true }, false, 'windows', pressed)).toEqual([]);
    expect(lostReleases({ code: 'ShiftRight', shiftKey: false }, true, 'windows', pressed)).toEqual([]);
    expect(lostReleases({ code: 'MetaLeft' }, false, 'mac', pressed)).toEqual(['KeyC']);
    expect(lostReleases({ code: 'ShiftRight', shiftKey: false }, false, 'other', pressed)).toEqual([]);
    expect(lostReleases({ code: 'MetaLeft' }, false, 'other', pressed)).toEqual([]);
  });
});
