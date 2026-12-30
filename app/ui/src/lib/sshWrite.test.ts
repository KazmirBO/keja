import { describe, expect, it, vi } from 'vitest';

const invoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({ invoke, Channel: class {} }));
const { sshWrite } = await import('./api');

describe('sshWrite', () => {
  it('tells only about input the server had no room for', async () => {
    invoke.mockResolvedValueOnce(undefined);
    expect(await sshWrite('s', new Uint8Array([1]))).toBe(true);
    invoke.mockRejectedValueOnce('WRITE_BACKLOG:the server is not reading terminal data');
    expect(await sshWrite('s', new Uint8Array([1]))).toBe(false);
    // A session that has just ended: the view shows it.
    invoke.mockRejectedValueOnce('No such session');
    expect(await sshWrite('s', new Uint8Array([1]))).toBe(true);
  });
});
