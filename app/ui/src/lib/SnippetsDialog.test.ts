import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./api', () => ({ api: {} }));
const { default: SnippetsDialog } = await import('./SnippetsDialog.svelte');
const { ui } = await import('./store.svelte');

const tab = (id: string, protocol: 'ssh' | 'rdp') => ({ id, hostId: id, protocol, title: id, generation: 0, live: true, seq: 1 });
const pane = (id: string) => ({ kind: 'pane' as const, tab: id });
const show = () => render(SnippetsDialog, { props: { tabId: 'a', onclose: () => {}, onmanage: () => {} } }).body;

beforeEach(() => {
  ui.tabs = [tab('a', 'ssh'), tab('b', 'ssh'), tab('c', 'rdp')];
  ui.activeTab = 'a';
  ui.zoomed = false;
  ui.layout = { kind: 'split', dir: 'row', ratio: 0.5, a: pane('a'), b: { kind: 'split', dir: 'row', ratio: 0.5, a: pane('b'), b: pane('c') } } as never;
});

describe('SnippetsDialog', () => {
  it('counts only the panes that take text', () => {
    expect(show()).toContain('All 2 terminals on the screen');
  });

  it('does not offer the panes hidden behind an enlarged one', () => {
    ui.zoomed = true;
    expect(show()).not.toContain('on the screen');
  });
});
