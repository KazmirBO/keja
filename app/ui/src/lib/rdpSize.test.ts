import { describe, expect, it } from 'vitest';
import { desktopSize } from './rdpSize';

describe('desktopSize', () => {
  it('rounds down to a multiple of 4, so that the desktop fits in the window without scaling', () => {
    expect(desktopSize(1283, 721)).toEqual({ width: 1280, height: 720 });
    expect(desktopSize(1280, 720)).toEqual({ width: 1280, height: 720 });
  });
  it('keeps to the range accepted by the RDP process', () => {
    expect(desktopSize(50, 10)).toEqual({ width: 200, height: 200 });
    expect(desktopSize(20000, 9000)).toEqual({ width: 8192, height: 8192 });
  });
  it('the result is never larger than the window, as long as the window has at least 200 px', () => {
    for (const [w, h] of [[201, 203], [999, 777], [1366, 768], [3841, 2161]]) {
      const d = desktopSize(w, h);
      expect(d.width).toBeLessThanOrEqual(w);
      expect(d.height).toBeLessThanOrEqual(h);
      expect(d.width % 4).toBe(0);
      expect(d.height % 4).toBe(0);
    }
  });
});
