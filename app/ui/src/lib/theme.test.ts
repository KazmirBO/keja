import { expect, it, vi } from 'vitest';
import type { Settings } from './api';

vi.mock('./api', () => ({ api: {} }));
const dataset: { theme?: string } = {};
vi.stubGlobal('document', { documentElement: { dataset } });
let systemLight = false;
vi.stubGlobal('matchMedia', () => ({ matches: systemLight }));
const stored = new Map<string, string>();
vi.stubGlobal('localStorage', { getItem: (k: string) => stored.get(k) ?? null, setItem: (k: string, v: string) => stored.set(k, v) });

const { applyTheme } = await import('./store.svelte');
const settings = (theme: Settings['theme']) => ({ theme }) as Settings;

it('shows the unlock screen in the theme used last, and without one in the theme of the system', () => {
  systemLight = true;
  applyTheme(undefined);
  expect(dataset.theme).toBe('light');
  systemLight = false;
  applyTheme(undefined);
  expect(dataset.theme).toBeUndefined();

  applyTheme(settings('light'));
  delete dataset.theme;
  applyTheme(undefined);
  expect(dataset.theme).toBe('light');

  systemLight = true;
  applyTheme(settings('dark'));
  applyTheme(undefined);
  expect(dataset.theme).toBeUndefined();
  applyTheme(settings('system'));
  expect(dataset.theme).toBe('light');
});
