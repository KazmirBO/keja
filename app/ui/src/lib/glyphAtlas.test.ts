import { afterEach, describe, expect, it, vi } from 'vitest';
import { clearAllGlyphAtlases, FONT_SAMPLE, fontReady, measureCell, trackAtlasOwner } from './glyphAtlas';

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

describe('a file of the font loaded later', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  it('clears the atlases, because its characters were drawn in the fallback font', async () => {
    const fonts = new EventTarget();
    vi.stubGlobal('document', { fonts });
    vi.resetModules();
    const atlas = await import('./glyphAtlas');
    const a = owner();
    atlas.trackAtlasOwner(a);
    fonts.dispatchEvent(new Event('loadingdone'));
    expect(a.cleared).toBe(1);
  });
});

describe('fontReady', () => {
  const fonts = (ready: (font: string, text?: string) => boolean) => {
    const asked: string[] = [];
    const set = {
      check: (font: string, text?: string) => {
        asked.push(font);
        return ready(font, text);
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

  it('is not ready while the file with Polish letters is missing', () => {
    expect(FONT_SAMPLE).toContain('ą');
    expect(fontReady("'JetBrains Mono', monospace", 13, fonts((_font, text) => !text?.includes('ą')).set)).toBe(false);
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

describe('measureCell', () => {
  it('changes the font of the terminal and sets it back, because xterm measures only on a change', () => {
    const font = "'Keja Iosevka Term', monospace";
    let current = font;
    let measured = 0;
    const options = {
      get fontFamily() {
        return current;
      },
      // As in xterm: setting the same value does nothing.
      set fontFamily(value: string) {
        if (value !== current) measured++;
        current = value;
      },
    };
    measureCell({ options });
    expect(measured).toBeGreaterThan(0);
    expect(current).toBe(font);
  });
});
