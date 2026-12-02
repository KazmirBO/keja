import { describe, expect, it } from 'vitest';
import { guardDrop } from './dropGuard';

function ev(types: string[], target: unknown = { tagName: 'DIV' }, defaultPrevented = false) {
  const e = {
    defaultPrevented,
    target,
    dataTransfer: { types, dropEffect: 'copy' },
    prevented: false,
    preventDefault() {
      this.prevented = true;
    },
  };
  return e;
}

describe('guardDrop', () => {
  it('odrzuca plik i link upuszczone w nieobsługiwanym miejscu', () => {
    const file = ev(['Files']);
    guardDrop(file, 'dragover');
    expect(file.prevented).toBe(true);
    expect(file.dataTransfer.dropEffect).toBe('none');
    const link = ev(['text/uri-list', 'text/plain']);
    guardDrop(link, 'drop');
    expect(link.prevented).toBe(true);
  });

  it('nie rusza zdarzeń obsłużonych przez element', () => {
    const e = ev(['Files'], { tagName: 'DIV' }, true);
    guardDrop(e, 'dragover');
    expect(e.prevented).toBe(false);
    expect(e.dataTransfer.dropEffect).toBe('copy');
  });

  it('przepuszcza tekst nad polem tekstowym, ale nie nad polem terminala ani plik', () => {
    const input = ev(['text/plain'], { tagName: 'INPUT' });
    guardDrop(input, 'drop');
    expect(input.prevented).toBe(false);
    const xterm = ev(['text/plain'], { tagName: 'TEXTAREA', classList: { contains: (c: string) => c === 'xterm-helper-textarea' } });
    guardDrop(xterm, 'drop');
    expect(xterm.prevented).toBe(true);
    const file = ev(['Files'], { tagName: 'INPUT' });
    guardDrop(file, 'drop');
    expect(file.prevented).toBe(true);
  });
});
