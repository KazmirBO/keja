import { describe, expect, it } from 'vitest';
import { ACTIONS, allowedWithModal, binding, comboFromEvent, findConflict, isReloadKey, matchAction, validCombo, OFF, REQUIRED_ACTIONS, tabNumber, matchAppAction, repeatable } from './shortcuts';
import { defaultSettings, type Settings } from './api';

const ev = (code: string, mods: Partial<Record<'ctrlKey' | 'metaKey' | 'altKey' | 'shiftKey', boolean>> = {}) => ({
  ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, code, ...mods,
});
const settings = (shortcuts: Record<string, string>): Settings => ({
  ...defaultSettings(), theme: 'dark', shortcuts,
});

describe('isReloadKey', () => {
  it('recognises the reload keys of the web view only', () => {
    expect(isReloadKey(ev('F5'))).toBe(true);
    expect(isReloadKey(ev('F5', { ctrlKey: true }))).toBe(true);
    expect(isReloadKey(ev('KeyR', { ctrlKey: true }))).toBe(true);
    expect(isReloadKey(ev('KeyR', { ctrlKey: true, shiftKey: true }))).toBe(true);
    expect(isReloadKey(ev('F5', { shiftKey: true }))).toBe(true);
    expect(isReloadKey(ev('BrowserRefresh'))).toBe(true);
    expect(isReloadKey(ev('KeyR'))).toBe(false);
    expect(isReloadKey(ev('F5', { altKey: true }))).toBe(false);
    expect(isReloadKey(ev('F6'))).toBe(false);
  });
});

describe('repeatable', () => {
  it('only moving between tabs and panes repeats while the key is held', () => {
    expect(ACTIONS.map((a) => a.id).filter(repeatable)).toEqual(['next_tab', 'prev_tab', 'move_tab_left', 'move_tab_right', 'next_pane', 'prev_pane']);
  });
});

describe('comboFromEvent', () => {
  it('builds the canonical combination', () => {
    expect(comboFromEvent(ev('KeyK', { ctrlKey: true }))).toBe('Ctrl+K');
    expect(comboFromEvent(ev('KeyW', { ctrlKey: true, shiftKey: true }))).toBe('Ctrl+Shift+W');
    expect(comboFromEvent(ev('Comma', { ctrlKey: true }))).toBe('Ctrl+,');
    expect(comboFromEvent(ev('Digit1', { altKey: true }))).toBe('Alt+1');
    expect(comboFromEvent(ev('PageDown', { ctrlKey: true }))).toBe('Ctrl+PageDown');
  });
  it('a modifier alone is not a combination', () => {
    expect(comboFromEvent(ev('ControlLeft', { ctrlKey: true }))).toBeNull();
    expect(comboFromEvent(ev('ShiftRight', { shiftKey: true }))).toBeNull();
  });
});

describe('validCombo', () => {
  it('requires a modifier other than Shift', () => {
    expect(validCombo('Ctrl+K')).toBe(true);
    expect(validCombo('Alt+Shift+X')).toBe(true);
    expect(validCombo('Shift+K')).toBe(false);
    expect(validCombo('K')).toBe(false);
    expect(validCombo('F5')).toBe(true);
  });
  it('rejects Ctrl+Alt, which is AltGr on Windows', () => {
    expect(validCombo('Ctrl+Alt+L')).toBe(false);
    expect(validCombo('Ctrl+Alt+Shift+L')).toBe(false);
    expect(validCombo('Ctrl+Alt+Meta+L')).toBe(true);
    expect(validCombo('Alt+L')).toBe(true);
  });
});

describe('bindings', () => {
  it('uses the default and the overridden ones', () => {
    expect(binding(settings({}), 'quick_connect')).toBe('Ctrl+Shift+K');
    expect(binding(settings({ quick_connect: 'Ctrl+P' }), 'quick_connect')).toBe('Ctrl+P');
    expect(binding(settings({ quick_connect: '' }), 'quick_connect')).toBe('Ctrl+Shift+K');
  });
  it('recognizes the action and conflicts', () => {
    const s = settings({ lock: 'Alt+Shift+L' });
    expect(matchAction(s, ev('KeyL', { altKey: true, shiftKey: true }))).toBe('lock');
    expect(matchAction(s, ev('KeyL', { ctrlKey: true, shiftKey: true }))).toBeNull();
    expect(findConflict(s, 'lock', 'Ctrl+Shift+K')).toBe('quick_connect');
    expect(findConflict(s, 'lock', 'Alt+Shift+L')).toBeNull();
  });
  it('AltGr does not trigger a shortcut, even one saved earlier as Ctrl+Alt', () => {
    const s = settings({ lock: 'Ctrl+Alt+L' });
    const altGr = { ...ev('KeyL', { ctrlKey: true, altKey: true }), getModifierState: (k: string) => k === 'AltGraph' };
    expect(matchAction(s, altGr)).toBeNull();
    expect(matchAction(s, ev('KeyL', { ctrlKey: true, altKey: true }))).toBe('lock');
  });
  it('with a window open only the file lock works', () => {
    expect(allowedWithModal('lock')).toBe(true);
    for (const a of ACTIONS.filter((x) => x.id !== 'lock')) expect(allowedWithModal(a.id), a.id).toBe(false);
  });
  it('default shortcuts are unique and valid', () => {
    const withDefault = ACTIONS.filter((a) => a.default);
    const seen = new Set(withDefault.map((a) => a.default));
    expect(seen.size).toBe(withDefault.length);
    for (const a of withDefault) expect(validCombo(a.default), a.id).toBe(true);
  });
  it('an action without a default shortcut works only after one is assigned', () => {
    expect(binding(settings({}), 'duplicate_tab')).toBe('');
    expect(matchAction(settings({}), ev('KeyD', { ctrlKey: true, shiftKey: true }))).toBeNull();
    const s = settings({ duplicate_tab: 'Ctrl+Shift+D', tab_3: 'Alt+3' });
    expect(matchAction(s, ev('KeyD', { ctrlKey: true, shiftKey: true }))).toBe('duplicate_tab');
    expect(matchAction(s, ev('Digit3', { altKey: true }))).toBe('tab_3');
    expect(tabNumber('tab_3')).toBe(3);
    expect(tabNumber('next_tab')).toBeNull();
  });
  it('a turned-off shortcut does not work and does not clash, and releasing keys cannot be turned off', () => {
    const s = settings({ quick_connect: OFF, release_keys: OFF });
    expect(binding(s, 'quick_connect')).toBe('');
    expect(matchAction(s, ev('KeyK', { ctrlKey: true, shiftKey: true }))).toBeNull();
    expect(findConflict(s, 'lock', 'Ctrl+Shift+K')).toBeNull();
    expect(binding(s, 'release_keys')).toBe('Ctrl+Shift+F12');
    expect(REQUIRED_ACTIONS.has('release_keys')).toBe(true);
  });
  it('copying in the terminal is a context action', () => {
    const copy = ev('KeyC', { ctrlKey: true, shiftKey: true });
    expect(matchAction(settings({}), copy)).toBe('copy_terminal');
    expect(matchAppAction(settings({}), copy)).toBeNull();
  });
  it('default shortcuts do not take the shell\'s control keys', () => {
    // Ctrl+letter goes to the remote shell (e.g. Ctrl+K in bash and nano), so it cannot be a
    // default shortcut.
    for (const a of ACTIONS) expect(a.default, a.id).not.toMatch(/^Ctrl\+[A-Z]$/);
    expect(matchAction(settings({}), ev('KeyK', { ctrlKey: true }))).toBeNull();
    expect(matchAction(settings({}), ev('KeyK', { ctrlKey: true, shiftKey: true }))).toBe('quick_connect');
  });
  it('terminal search has no default shortcut, and once assigned it is an ordinary application action', () => {
    expect(binding(settings({}), 'find_terminal')).toBe('');
    const s = settings({ find_terminal: 'Ctrl+Shift+F' });
    const find = ev('KeyF', { ctrlKey: true, shiftKey: true });
    expect(matchAction(settings({}), find)).toBeNull();
    // The terminal hands the combination to the application (`matchAppAction`), so it does not
    // reach the shell.
    expect(matchAppAction(s, find)).toBe('find_terminal');
    expect(allowedWithModal('find_terminal')).toBe(false);
  });
  it('screen split actions have no default shortcuts and do not work with a modal window', () => {
    // Every assigned key stops reaching the remote shell, so the user decides.
    for (const id of ['split_right', 'split_down', 'next_pane', 'prev_pane', 'zoom_pane', 'end_split']) {
      expect(ACTIONS.find((a) => a.id === id)?.default, id).toBe('');
      expect(binding(settings({}), id), id).toBe('');
      expect(allowedWithModal(id), id).toBe(false);
    }
  });
});
