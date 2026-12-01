import { describe, expect, it } from 'vitest';
import { CHUNK, existingName, formatSize, runUploads, type Conflict, type Source, type UploadDeps } from './upload';

function source(name: string, size: number): Source {
  return {
    name,
    size,
    read: async (offset, length) => new Uint8Array(Math.max(0, Math.min(length, size - offset))).fill(offset % 251),
  };
}

/** Atrapa backendu: zapisuje przebieg wywołań, `existing` to nazwy plików, które już są na serwerze. */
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
      if (name === opts.failChunk) throw 'SFTP: zapis: brak miejsca';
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
  it('wysyła pliki porcjami, także pusty i większy od porcji', async () => {
    const { deps, log, stored } = fakeDeps();
    const progress: number[] = [];
    deps.progress = (p) => progress.push(p.totalSent);
    const res = await runUploads([source('a', CHUNK * 2 + 5), source('pusty', 0)], deps);
    expect(res).toEqual({ sent: 2, skipped: 0, cancelled: false, error: null });
    expect(stored.get('a')).toBe(CHUNK * 2 + 5);
    expect(stored.get('pusty')).toBe(0);
    expect(log).toEqual(['start a 2097157 false', 'finish a', 'start pusty 0 false', 'finish pusty']);
    expect(progress.at(-1)).toBe(CHUNK * 2 + 5);
  });

  it('pyta o istniejący plik: zastąp, pomiń, zastąp wszystkie', async () => {
    const { deps, log } = fakeDeps({ existing: ['a', 'b', 'c', 'd'], answers: ['replace', 'skip', 'replace_all'] });
    const res = await runUploads(['a', 'b', 'c', 'd'].map((n) => source(n, 3)), deps);
    expect(res).toEqual({ sent: 3, skipped: 1, cancelled: false, error: null });
    expect(log).toEqual([
      'start a 3 false', 'ask a replace', 'start a 3 true', 'finish a',
      'start b 3 false', 'ask b skip',
      'start c 3 false', 'ask c replace_all', 'start c 3 true', 'finish c',
      // Po "zastąp wszystkie" kolejny plik od razu nadpisuje, bez pytania.
      'start d 3 true', 'finish d',
    ]);
  });

  it('anulowanie w pytaniu kończy wysyłkę bez dalszych plików', async () => {
    const { deps, log } = fakeDeps({ existing: ['a'], answers: ['cancel'] });
    const res = await runUploads([source('a', 3), source('b', 3)], deps);
    expect(res).toEqual({ sent: 0, skipped: 0, cancelled: true, error: null });
    expect(log).toEqual(['start a 3 false', 'ask a cancel']);
  });

  it('anulowanie w trakcie przerywa bieżący plik', async () => {
    const { deps, log } = fakeDeps({ cancelAfter: 1 });
    const res = await runUploads([source('a', CHUNK * 3), source('b', 1)], deps);
    expect(res.cancelled).toBe(true);
    expect(res.sent).toBe(0);
    expect(log).toEqual(['start a 3145728 false', 'cancel a']);
  });

  it('błąd porcji kończy wysyłkę i podaje plik', async () => {
    const { deps, log } = fakeDeps({ failChunk: 'b' });
    const res = await runUploads([source('a', 1), source('b', 1), source('c', 1)], deps);
    expect(res).toEqual({ sent: 1, skipped: 0, cancelled: false, error: { name: 'b', message: 'SFTP: zapis: brak miejsca' } });
    expect(log).toEqual(['start a 1 false', 'finish a', 'start b 1 false', 'cancel b']);
  });

  it('błąd na starcie (inny niż istniejący plik) kończy wysyłkę', async () => {
    const { deps } = fakeDeps();
    deps.start = async () => { throw 'Katalog docelowy /x nie istnieje albo nie jest katalogiem'; };
    const res = await runUploads([source('a', 1)], deps);
    expect(res.error).toEqual({ name: 'a', message: 'Katalog docelowy /x nie istnieje albo nie jest katalogiem' });
  });
});

describe('pomocnicze', () => {
  it('rozpoznaje błąd istniejącego pliku', () => {
    expect(existingName('EXISTS:raport 1.pdf')).toBe('raport 1.pdf');
    expect(existingName('Brak uprawnień')).toBeNull();
  });

  it('formatuje rozmiary', () => {
    expect(formatSize(0, 'pl-PL')).toBe('0 B');
    expect(formatSize(1023, 'en-GB')).toBe('1023 B');
    expect(formatSize(1536, 'pl-PL')).toBe('1,5 KiB');
    expect(formatSize(5 * 1024 * 1024, 'en-GB')).toBe('5.0 MiB');
    expect(formatSize(3 * 1024 ** 3, 'en-GB')).toBe('3.0 GiB');
  });
});
