import { describe, expect, it } from 'vitest';
import { COLOR_DARK, COLOR_LIGHT, DIM_BG, GRAY_DARK, GRAY_LIGHT } from './terminalThemes';

/** WCAG contrast between two `#rrggbb` colors. */
function contrast(a: string, b: string): number {
  const lum = (hex: string) => {
    const [r, g, bl] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
      .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const [x, y] = [lum(a), lum(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

// Terminal backgrounds from `tokens.css` (`--terminal` for the dark and the light theme).
const DARK_BG = '#0A0A0A';
const LIGHT_BG = '#FFFFFF';

describe('gray schemes', () => {
  it('text shades have a contrast of at least 4.5:1 with both backgrounds', () => {
    for (const bg of [DARK_BG, DIM_BG.dark]) GRAY_DARK.slice(1).forEach((c) => expect(contrast(c, bg), c).toBeGreaterThanOrEqual(4.5));
    for (const bg of [LIGHT_BG, DIM_BG.light]) GRAY_LIGHT.forEach((c) => expect(contrast(c, bg), c).toBeGreaterThanOrEqual(4.5));
  });

  it('red and green differ clearly in lightness', () => {
    for (const p of [GRAY_DARK, GRAY_LIGHT]) {
      expect(contrast(p[1], p[2])).toBeGreaterThanOrEqual(1.8);
      expect(contrast(p[9], p[10])).toBeGreaterThanOrEqual(1.8);
    }
  });
});

describe('color scheme', () => {
  it('has 16 colors each in #rrggbb notation', () => {
    for (const p of [COLOR_DARK, COLOR_LIGHT]) {
      expect(p).toHaveLength(16);
      for (const c of p) expect(c).toMatch(/^#[0-9a-f]{6}$/);
    }
  });

  it('text colors have a contrast of at least 4.5:1 with the terminal background', () => {
    // "black" on the dark background is dark by design, as in every terminal.
    COLOR_DARK.slice(1).forEach((c) => expect(contrast(c, DARK_BG), c).toBeGreaterThanOrEqual(4.5));
    COLOR_LIGHT.forEach((c) => expect(contrast(c, LIGHT_BG), c).toBeGreaterThanOrEqual(4.5));
  });
});
