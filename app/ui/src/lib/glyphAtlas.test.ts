import { describe, expect, it } from 'vitest';
import { clearAllGlyphAtlases, fontReady, trackAtlasOwner } from './glyphAtlas';

function owner() {
  const o = { cleared: 0, clearTextureAtlas: () => void o.cleared++ };
  return o;
}

describe('clearAllGlyphAtlases', () => {
  it('clears the atlas of every registered terminal', () => {
    const a = owner();
    const b = owner();
    const stopA = trackAtlasOwner(a);
    const stopB = trackAtlasOwner(b);
    clearAllGlyphAtlases();
    expect([a.cleared, b.cleared]).toEqual([1, 1]);
    stopA();
    stopB();
  });

  it('skips a terminal removed from the registry', () => {
    const a = owner();
    const b = owner();
    const stopA = trackAtlasOwner(a);
    const stopB = trackAtlasOwner(b);
    stopA();
    clearAllGlyphAtlases();
    expect([a.cleared, b.cleared]).toEqual([0, 1]);
    stopB();
  });
});

describe('fontReady', () => {
  const fonts = (ready: (font: string) => boolean) => {
    const asked: string[] = [];
    const set = {
      check: (font: string) => {
        asked.push(font);
        return ready(font);
      },
    } as unknown as FontFaceSet;
    return { set, asked };
  };

  it('checks the regular and the bold face of the first family', () => {
    const f = fonts(() => true);
    expect(fontReady("'Keja Iosevka Term', 'JetBrains Mono', monospace", 14, f.set)).toBe(true);
    expect(f.asked).toEqual(["14px 'Keja Iosevka Term'", "bold 14px 'Keja Iosevka Term'"]);
  });

  it('is not ready while the bold face is still missing', () => {
    expect(fontReady("'JetBrains Mono', monospace", 13, fonts((font) => !font.startsWith('bold')).set)).toBe(false);
  });

  it('treats an invalid font description as not ready', () => {
    const set = {
      check: () => {
        throw new SyntaxError('bad font');
      },
    } as unknown as FontFaceSet;
    expect(fontReady("'x', monospace", 13, set)).toBe(false);
  });

  it('is ready without a font set', () => {
    expect(fontReady("'JetBrains Mono'", 13, undefined)).toBe(true);
  });
});
