import { describe, expect, it } from 'vitest';
import { createSerialQueue, grabActive, grabWanted, keyRoute, parseRelease } from './rdpKeys';
import { ACTIONS, binding, comboFromEvent, findConflict, hasScancode, matchAction, matchAppAction, validCombo } from './shortcuts';
import { validPointer } from './rdpPointer';
import { defaultSettings } from './api';

describe('parseRelease', () => {
  it('turns the default shortcut into a scancode and modifiers', () => {
    expect(parseRelease('Ctrl+Shift+F12')).toEqual({ scancode: 0x58, extended: false, ctrl: true, alt: false, shift: true, meta: false });
  });
  it('handles extended keys, letters and characters', () => {
    expect(parseRelease('Ctrl+PageDown')).toMatchObject({ scancode: 0x51, extended: true, ctrl: true });
    expect(parseRelease('Alt+Meta+K')).toMatchObject({ scancode: 0x25, extended: false, alt: true, meta: true, ctrl: false });
    expect(parseRelease('Ctrl+,')).toMatchObject({ scancode: 0x33, ctrl: true });
  });
  it('an unknown key gives null', () => {
    expect(parseRelease('Ctrl+Unknown')).toBeNull();
    expect(parseRelease('')).toBeNull();
  });
  it('every default shortcut can be converted', () => {
    // Actions without a default shortcut (empty text) have nothing to convert.
    for (const a of ACTIONS.filter((x) => x.default)) expect(parseRelease(a.default), a.id).not.toBeNull();
  });
});

describe('grabWanted', () => {
  it('follows from the setting', () => {
    expect(grabWanted('never', null, true)).toBe(false);
    expect(grabWanted('always', null, false)).toBe(true);
    expect(grabWanted('fullscreen', null, false)).toBe(false);
    expect(grabWanted('fullscreen', null, true)).toBe(true);
  });
  it('a manual choice takes precedence', () => {
    expect(grabWanted('always', false, true)).toBe(false);
    expect(grabWanted('never', true, false)).toBe(true);
  });
});

describe('grabActive', () => {
  const ok = { connected: true, tabActive: true, focused: true, modal: false };
  it('requires all conditions', () => {
    expect(grabActive(true, ok)).toBe(true);
    expect(grabActive(false, ok)).toBe(false);
    for (const k of ['connected', 'tabActive', 'focused'] as const) expect(grabActive(true, { ...ok, [k]: false })).toBe(false);
    expect(grabActive(true, { ...ok, modal: true })).toBe(false);
  });
});

describe('keyRoute', () => {
  it('outside the mode application shortcuts stay local, and release_keys goes to the session', () => {
    expect(keyRoute('quick_connect', false)).toBe('app');
    expect(keyRoute('release_keys', false)).toBe('remote');
    expect(keyRoute(null, false)).toBe('remote');
  });
  it('in the mode everything except release_keys goes to the session', () => {
    expect(keyRoute('quick_connect', true)).toBe('remote');
    expect(keyRoute('next_tab', true)).toBe('remote');
    expect(keyRoute(null, true)).toBe('remote');
    expect(keyRoute('release_keys', true)).toBe('release');
  });
});

describe('release_keys action', () => {
  const settings = (shortcuts: Record<string, string>) => ({
    ...defaultSettings(), theme: 'dark' as const, shortcuts,
  });
  const ev = { ctrlKey: true, metaKey: false, altKey: false, shiftKey: true, code: 'F12' };
  it('has a default shortcut and is editable', () => {
    expect(matchAction(settings({}), ev)).toBe('release_keys');
    expect(matchAction(settings({ release_keys: 'Alt+F12' }), ev)).toBeNull();
    expect(matchAction(settings({ release_keys: 'Alt+F12' }), { ...ev, ctrlKey: false, shiftKey: false, altKey: true })).toBe('release_keys');
    expect(comboFromEvent(ev)).toBe('Ctrl+Shift+F12');
    expect(validCombo('Ctrl+Shift+F12')).toBe(true);
    expect(findConflict(settings({}), 'release_keys', 'Ctrl+Shift+K')).toBe('quick_connect');
    expect(findConflict(settings({}), 'quick_connect', 'Ctrl+Shift+F12')).toBe('release_keys');
  });
  it('the global shortcut handler skips the context action, but ordinary shortcuts stay', () => {
    expect(matchAppAction(settings({}), ev)).toBeNull();
    expect(matchAppAction(settings({}), { ...ev, code: 'KeyK' })).toBe('quick_connect');
  });
  it('a value without a scancode is replaced by the default shortcut, also in the hint and in matching', () => {
    const bad = settings({ release_keys: 'Ctrl+Pause' });
    expect(hasScancode('Ctrl+Pause')).toBe(false);
    expect(hasScancode('Ctrl+LaunchMail')).toBe(false);
    expect(hasScancode('Ctrl+PrintScreen')).toBe(true);
    expect(hasScancode('Ctrl+Shift+F12')).toBe(true);
    expect(binding(bad, 'release_keys')).toBe('Ctrl+Shift+F12');
    expect(matchAction(bad, ev)).toBe('release_keys');
    expect(parseRelease(binding(bad, 'release_keys'))).not.toBeNull();
    expect(binding(settings({ release_keys: 'Alt+F11' }), 'release_keys')).toBe('Alt+F11');
    // For other actions the saved value stays unchanged.
    expect(binding(settings({ lock: 'Ctrl+F13' }), 'lock')).toBe('Ctrl+F13');
  });
});

describe('createSerialQueue', () => {
  it('runs tasks one after another, also when an earlier one takes longer or fails', async () => {
    const q = createSerialQueue();
    const log: string[] = [];
    const slow = q(async () => { await new Promise((r) => setTimeout(r, 20)); log.push('on'); return 1; });
    const failing = q(async () => { log.push('boom'); throw new Error('x'); });
    const last = q(async () => { log.push('off'); return 3; });
    expect(await slow).toBe(1);
    await expect(failing).rejects.toThrow();
    expect(await last).toBe(3);
    expect(log).toEqual(['on', 'boom', 'off']);
  });
});

describe('validPointer', () => {
  const ptr = (w: number, h: number, extra: Partial<{ hot_x: number; hot_y: number; len: number }> = {}) => ({
    width: w, height: h, hot_x: extra.hot_x ?? 0, hot_y: extra.hot_y ?? 0, rgba: new Array(extra.len ?? w * h * 4).fill(0),
  });
  it('accepts a valid cursor', () => {
    expect(validPointer(ptr(32, 32, { hot_x: 5, hot_y: 6 }))).toMatchObject({ width: 32, hot_x: 5, hot_y: 6 });
    expect(validPointer(ptr(128, 128))).not.toBeNull();
  });
  it('rejects a wrong array size and sides out of range', () => {
    expect(validPointer(ptr(2, 2, { len: 15 }))).toBeNull();
    expect(validPointer(ptr(0, 4))).toBeNull();
    expect(validPointer(ptr(4, 0))).toBeNull();
    expect(validPointer(ptr(129, 1))).toBeNull();
    expect(validPointer(ptr(1.5, 2, { len: 12 }))).toBeNull();
  });
  it('clamps the hotspot to the bitmap', () => {
    expect(validPointer(ptr(4, 4, { hot_x: 99, hot_y: -3 }))).toMatchObject({ hot_x: 3, hot_y: 0 });
  });
});
