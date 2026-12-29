import { describe, expect, it } from 'vitest';
import { defaultSettings, emptyFields, type FolderView, type HostView } from './api';
import { FONT_SAMPLE } from './glyphAtlas';
import { FONT_STACKS, fontStack, loadTerminalFont, terminalOptions } from './terminalOptions';

const folder = (id: string, parent: string | null, patch: Partial<ReturnType<typeof emptyFields>> = {}): FolderView => ({
  id, name: id, parent, fields: { ...emptyFields(), ...patch },
});
const host = (folderId: string | null, patch: Partial<ReturnType<typeof emptyFields>> = {}): HostView => ({
  id: 'h', name: 'h', address: 'h', protocol: 'ssh', folder: folderId, favorite: false, notes: '', fields: { ...emptyFields(), ...patch },
});

describe('terminalOptions', () => {
  it('gives the defaults without settings', () => {
    const o = terminalOptions(undefined, undefined, []);
    expect(o.fontSize).toBe(13);
    expect(o.scrollback).toBe(5000);
    expect(o.cursorStyle).toBe('block');
    expect(o.cursorBlink).toBe(true);
    expect(o.fontFamily).toBe(FONT_STACKS.bundled);
    expect(o.scheme).toBe('default');
  });

  it('size: host before folder before settings', () => {
    const s = { ...defaultSettings(), terminal_font_size: 14 };
    const folders = [folder('a', null, { terminal_font_size: 18 }), folder('b', 'a')];
    expect(terminalOptions(s, host('b'), folders).fontSize).toBe(18);
    expect(terminalOptions(s, host('b', { terminal_font_size: 20 }), folders).fontSize).toBe(20);
    expect(terminalOptions(s, host(null), folders).fontSize).toBe(14);
  });

  it('the scheme inherits from a folder, the rest from the settings', () => {
    const s = { ...defaultSettings(), terminal_font: 'system' as const, terminal_cursor: 'bar' as const, terminal_cursor_blink: false, terminal_scrollback: 0 };
    const o = terminalOptions(s, host('a'), [folder('a', null, { terminal_scheme: 'solarized' })]);
    expect(o.scheme).toBe('solarized');
    expect(o.fontFamily).toBe('monospace');
    expect(o.cursorStyle).toBe('bar');
    expect(o.cursorBlink).toBe(false);
    expect(o.scrollback).toBe(0);
  });

  it('the Iosevka choice gives the bundled family first, with JetBrains Mono as the fallback', () => {
    const o = terminalOptions({ ...defaultSettings(), terminal_font: 'iosevka' }, undefined, []);
    expect(o.fontFamily).toBe(FONT_STACKS.iosevka);
    expect(o.fontFamily.startsWith("'Keja Iosevka Term'")).toBe(true);
    expect(o.fontFamily).toContain("'JetBrains Mono'");
  });
});

describe('fontStack', () => {
  it('puts a custom font in quotes before the bundled fallback', () => {
    expect(fontStack({ terminal_font: 'custom', terminal_font_custom: 'FiraCode Nerd Font' })).toBe(`'FiraCode Nerd Font', ${FONT_STACKS.bundled}`);
  });
  it('gives the bundled font for an empty or invalid custom name', () => {
    expect(fontStack({ terminal_font: 'custom', terminal_font_custom: '' })).toBe(FONT_STACKS.bundled);
    expect(fontStack({ terminal_font: 'custom', terminal_font_custom: "x', serif" })).toBe(FONT_STACKS.bundled);
  });
  it('ignores the custom name for the other choices', () => {
    expect(fontStack({ terminal_font: 'iosevka', terminal_font_custom: 'FiraCode Nerd Font' })).toBe(FONT_STACKS.iosevka);
  });
});

describe('loadTerminalFont', () => {
  const fakeFonts = (fail = false) => {
    const asked: string[] = [];
    const set = { load: (font: string, text?: string) => (asked.push(text === FONT_SAMPLE ? font : `${font} without the sample`), fail ? Promise.reject(new Error('x')) : Promise.resolve([])) };
    return { asked, set: set as unknown as FontFaceSet };
  };

  it('loads the regular and the bold face of the first family', async () => {
    const f = fakeFonts();
    await loadTerminalFont(FONT_STACKS.iosevka, 14, f.set);
    expect(f.asked).toEqual(["14px 'Keja Iosevka Term'", "bold 14px 'Keja Iosevka Term'"]);
  });

  it('resolves without a font set and after a failed load', async () => {
    await expect(loadTerminalFont(FONT_STACKS.iosevka, 14, undefined)).resolves.toBeUndefined();
    await expect(loadTerminalFont(FONT_STACKS.iosevka, 14, fakeFonts(true).set)).resolves.toBeUndefined();
  });
});
