import { beforeEach, describe, expect, it, vi } from 'vitest';
import { enterWindow, FIRST_LAYER, isTopWindow, keepFocus, leaveWindow, windowLayer, type OpenWindow } from './windowStack.svelte';

let opened: OpenWindow[] = [];
const enter = (parent: OpenWindow | null = null) => {
  const w = enterWindow(parent);
  opened.push(w);
  return w;
};
beforeEach(() => {
  opened.forEach(leaveWindow);
  opened = [];
});

describe('order of the open windows', () => {
  it('the window opened last is on top and takes the keys', () => {
    const quick = enter();
    const trust = enter();
    const quit = enter();
    expect([quick, trust, quit].map(isTopWindow)).toEqual([false, false, true]);
    expect([quick, trust, quit].map(windowLayer)).toEqual([FIRST_LAYER, FIRST_LAYER + 1, FIRST_LAYER + 2]);
    leaveWindow(quit);
    expect(isTopWindow(trust)).toBe(true);
  });

  it('a window that goes away from the middle leaves the others in order', () => {
    const settings = enter();
    const trust = enter();
    const quit = enter();
    leaveWindow(trust);
    expect(isTopWindow(quit)).toBe(true);
    expect(windowLayer(quit)).toBeGreaterThan(windowLayer(settings));
  });

  it('a window opened inside another one takes its parent above the windows in between', () => {
    const settings = enter();
    const trust = enter();
    expect(windowLayer(trust)).toBeGreaterThan(windowLayer(settings));
    const question = enter(settings);
    expect(isTopWindow(question)).toBe(true);
    expect(windowLayer(settings)).toBeGreaterThan(windowLayer(trust));
    leaveWindow(question);
    expect(windowLayer(trust)).toBeGreaterThan(windowLayer(settings));
  });

  it('stays below the menus and notifications', () => {
    for (let i = 0; i < 40; i++) enter();
    expect(windowLayer(opened[39])).toBeLessThan(70);
  });
});

describe('focus after closing a window', () => {
  const element = (name: string, inside: unknown[] = []) => ({ name, focus: vi.fn(), contains: (x: unknown) => inside.includes(x) });
  const body = element('body');
  const page = { body, activeElement: body as unknown };
  vi.stubGlobal('document', page);

  it('goes back to where it was', () => {
    const field = element('field');
    page.activeElement = field;
    const close = keepFocus(enter(), element('window'));
    page.activeElement = body;
    close();
    expect(field.focus).toHaveBeenCalledOnce();
  });

  it('stays where something else has taken it', () => {
    const field = element('field');
    page.activeElement = field;
    const close = keepFocus(enter(), element('window'));
    page.activeElement = element('terminal');
    close();
    expect(field.focus).not.toHaveBeenCalled();
  });

  it('goes back past a window that went away under this one', () => {
    const terminal = element('terminal');
    const button = element('button');
    page.activeElement = terminal;
    const trust = enter();
    const closeTrust = keepFocus(trust, element('trust', [button]));
    page.activeElement = button;
    const closeQuit = keepFocus(enter(), element('quit'));
    // The question expires on its own while the upper window has focus.
    page.activeElement = element('quit button');
    leaveWindow(trust);
    closeTrust();
    page.activeElement = body;
    closeQuit();
    expect(button.focus).not.toHaveBeenCalled();
    expect(terminal.focus).toHaveBeenCalledOnce();
  });
});
