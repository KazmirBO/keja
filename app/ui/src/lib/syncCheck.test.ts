import { beforeEach, expect, it, vi } from 'vitest';

const answers: ((status: string) => void)[] = [];
const syncStatus = vi.fn(async () => {
  const status = await new Promise<string>((resolve) => answers.push(resolve));
  return { folder: '/sync', status, error: null };
});
const oldCopies = vi.fn();
vi.mock('./api', () => ({ api: { syncStatus, oldCopies } }));

const { offerOldCopies, refreshSync, ui } = await import('./store.svelte');

beforeEach(() => {
  ui.phase = 'unlocked';
  ui.oldCopies = null;
  ui.notice = null;
});

it('checks during a check add up to one, asked after it', async () => {
  const first = refreshSync();
  const later = [refreshSync(), refreshSync(), refreshSync()];
  expect(syncStatus).toHaveBeenCalledTimes(1);
  answers.shift()!('local_changes');
  await first;
  expect(ui.sync?.status).toBe('local_changes');
  await vi.waitFor(() => expect(syncStatus).toHaveBeenCalledTimes(2));
  answers.shift()!('in_sync');
  await Promise.all(later);
  expect(ui.sync?.status).toBe('in_sync');
  expect(syncStatus).toHaveBeenCalledTimes(2);
  // And the next one starts at once.
  void refreshSync();
  expect(syncStatus).toHaveBeenCalledTimes(3);
  answers.shift()!('in_sync');
});

it('a folder that was not checked does not hide the local copies', async () => {
  const copies = [{ name: 'hosts.mrm.bak1', remote: false }];
  oldCopies.mockResolvedValue({ copies, folder_error: 'no answer' });
  await offerOldCopies();
  expect(ui.oldCopies).toEqual({ copies, folder_error: 'no answer' });
});

it('the check for older copies says that there are none only when asked', async () => {
  oldCopies.mockResolvedValue({ copies: [], folder_error: null });
  await offerOldCopies();
  expect(ui.notice).toBeNull();
  await offerOldCopies(true);
  expect(ui.oldCopies).toBeNull();
  expect(ui.noticeError).toBe(false);
  oldCopies.mockResolvedValue({ copies: [], folder_error: 'no answer' });
  await offerOldCopies(true);
  expect(ui.noticeError).toBe(true);
  expect(ui.notice).toContain('no answer');
});

it('copies found after a lock stay off the unlock screen', async () => {
  let found = (_: unknown) => {};
  oldCopies.mockReturnValue(new Promise((resolve) => (found = resolve)));
  const offered = offerOldCopies(true);
  ui.phase = 'locked';
  found({ copies: [{ name: 'hosts.mrm.bak1', remote: false }], folder_error: null });
  await offered;
  expect([ui.oldCopies, ui.notice]).toEqual([null, null]);
});
