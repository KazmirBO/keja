import { expect, it, vi } from 'vitest';

const config = { check_updates: false, language: 'en', hardware_acceleration: true, reset: { kept: 'config.json.bad' } };
vi.mock('./api', () => ({
  api: {
    getLocalConfig: async () => config,
    uiLanguage: async () => {},
    vaultState: async () => 'locked',
    getDoc: async () => ({ hosts: [], folders: [], settings: { theme: 'light' } }),
    syncStatus: async () => null,
  },
}));
vi.stubGlobal('document', { documentElement: { dataset: {} } });

const { afterUnlock, init, ui } = await import('./store.svelte');

it('says once, after the unlock, that the settings went back to the defaults', async () => {
  await init();
  expect(ui.history).toEqual([]);
  await afterUnlock();
  expect(ui.history.map((n) => n.text)).toEqual([expect.stringContaining('config.json.bad')]);
  await afterUnlock();
  expect(ui.history).toHaveLength(1);
});
