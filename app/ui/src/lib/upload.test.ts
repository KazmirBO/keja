import { describe, expect, it } from 'vitest';
import { CHUNK, existingName, formatSize, runUploads, type Conflict, type Source, type UploadDeps } from './upload';

function source(name: string, size: number): Source {
  return {
    name,
    size,
    read: async (offset, length) => new Uint8Array(Math.max(0, Math.min(length, size - offset))).fill(offset % 251),
  };
}

/**
 * Stand-in for the backend: records the sequence of calls, `existing` are names of files already on the
 * server.
 */
function fakeDeps(opts: { existing?: string[]; answers?: Conflict[]; failChunk?: string; cancelAfter?: number } = {}) {
  const log: string[] = [];
  const stored = new Map<string, number>();
  const answers = [...(opts.answers ?? [])];
  let chunks = 0;
  let next = 0;
  const open = new Map<string, string>();
  const deps: UploadDeps = {
    start: async (name, size, overwrite) => {
      log.push(`start ${name} ${size} ${overwrite}`);
      if (!overwrite && (opts.existing ?? []).includes(name)) throw `EXISTS:${name}`;
      const id = `u${next++}`;
      open.set(id, name);
      stored.set(name, 0);
      return id;
    },
    chunk: async (id, data) => {
      chunks++;
      const name = open.get(id)!;
      if (name === opts.failChunk) throw 'SFTP: write: no space left';
      stored.set(name, stored.get(name)! + data.length);
    },
    finish: async (id) => {
      log.push(`finish ${open.get(id)}`);
      open.delete(id);
    },
    cancel: async (id) => {
      log.push(`cancel ${open.get(id)}`);
      open.delete(id);
    },
    askConflict: async (name) => {
      const a = answers.shift() ?? 'cancel';
      log.push(`ask ${name} ${a}`);
      return a;
    },
    progress: () => {},
    cancelled: () => opts.cancelAfter !== undefined && chunks >= opts.cancelAfter,
  };
  return { deps, log, stored };
}

describe('runUploads', () => {
  it('uploads files in chunks, also an empty one and one larger than a chunk', async () => {
    const { deps, log, stored } = fakeDeps();
    const progress: number[] = [];
    deps.progress = (p) => progress.push(p.totalSent);
    const res = await runUploads([source('a', CHUNK * 2 + 5), source('empty', 0)], deps);
    expect(res).toEqual({ sent: 2, skipped: 0, cancelled: false, error: null });
    expect(stored.get('a')).toBe(CHUNK * 2 + 5);
    expect(stored.get('empty')).toBe(0);
    expect(log).toEqual(['start a 2097157 false', 'finish a', 'start empty 0 false', 'finish empty']);
    expect(progress.at(-1)).toBe(CHUNK * 2 + 5);
  });

  it('asks about an existing file: replace, skip, replace all', async () => {
    const { deps, log } = fakeDeps({ existing: ['a', 'b', 'c', 'd'], answers: ['replace', 'skip', 'replace_all'] });
    const res = await runUploads(['a', 'b', 'c', 'd'].map((n) => source(n, 3)), deps);
    expect(res).toEqual({ sent: 3, skipped: 1, cancelled: false, error: null });
    expect(log).toEqual([
      'start a 3 false', 'ask a replace', 'start a 3 true', 'finish a',
      'start b 3 false', 'ask b skip',
      'start c 3 false', 'ask c replace_all', 'start c 3 true', 'finish c',
      // After "replace all" the next file overwrites right away, without a question.
      'start d 3 true', 'finish d',
    ]);
  });

  it('cancelling at the question ends the upload without further files', async () => {
    const { deps, log } = fakeDeps({ existing: ['a'], answers: ['cancel'] });
    const res = await runUploads([source('a', 3), source('b', 3)], deps);
    expect(res).toEqual({ sent: 0, skipped: 0, cancelled: true, error: null });
    expect(log).toEqual(['start a 3 false', 'ask a cancel']);
  });

  it('cancelling along the way aborts the current file', async () => {
    const { deps, log } = fakeDeps({ cancelAfter: 1 });
    const res = await runUploads([source('a', CHUNK * 3), source('b', 1)], deps);
    expect(res.cancelled).toBe(true);
    expect(res.sent).toBe(0);
    expect(log).toEqual(['start a 3145728 false', 'cancel a']);
  });

  it('a chunk error ends the upload and names the file', async () => {
    const { deps, log } = fakeDeps({ failChunk: 'b' });
    const res = await runUploads([source('a', 1), source('b', 1), source('c', 1)], deps);
    expect(res).toEqual({ sent: 1, skipped: 0, cancelled: false, error: { name: 'b', message: 'SFTP: write: no space left' } });
    expect(log).toEqual(['start a 1 false', 'finish a', 'start b 1 false', 'cancel b']);
  });

  it('an error at the start (other than an existing file) ends the upload', async () => {
    const { deps } = fakeDeps();
    deps.start = async () => { throw 'The target directory /x does not exist or is not a directory'; };
    const res = await runUploads([source('a', 1)], deps);
    expect(res.error).toEqual({ name: 'a', message: 'The target directory /x does not exist or is not a directory' });
  });
});

describe('helpers', () => {
  it('recognizes the existing file error', () => {
    expect(existingName('EXISTS:report 1.pdf')).toBe('report 1.pdf');
    expect(existingName('Permission denied')).toBeNull();
  });

  it('formats sizes', () => {
    expect(formatSize(0, 'pl-PL')).toBe('0 B');
    expect(formatSize(1023, 'en-GB')).toBe('1023 B');
    expect(formatSize(1536, 'pl-PL')).toBe('1,5 KiB');
    expect(formatSize(5 * 1024 * 1024, 'en-GB')).toBe('5.0 MiB');
    expect(formatSize(3 * 1024 ** 3, 'en-GB')).toBe('3.0 GiB');
  });
});
