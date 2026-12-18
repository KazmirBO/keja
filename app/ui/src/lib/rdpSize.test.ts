import { describe, expect, it } from 'vitest';
import { desktopSize, fittedSize } from './rdpSize';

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

describe('fittedSize', () => {
  it('fills the room in one direction and keeps the proportions', () => {
    expect(fittedSize({ width: 1920, height: 1080 }, { width: 960, height: 1000 })).toEqual({ width: 960, height: 540 });
    expect(fittedSize({ width: 1280, height: 1024 }, { width: 2000, height: 512 })).toEqual({ width: 640, height: 512 });
  });
  it('also enlarges a desktop smaller than the room', () => {
    expect(fittedSize({ width: 800, height: 600 }, { width: 1600, height: 1600 })).toEqual({ width: 1600, height: 1200 });
  });
  it('never goes outside the room and gives no size for an empty room', () => {
    const f = fittedSize({ width: 1366, height: 768 }, { width: 1001, height: 333 })!;
    expect(f.width).toBeLessThanOrEqual(1001);
    expect(f.height).toBeLessThanOrEqual(333);
    expect(fittedSize({ width: 1366, height: 768 }, { width: 0, height: 333 })).toBeNull();
    expect(fittedSize({ width: 0, height: 0 }, { width: 10, height: 10 })).toBeNull();
  });
});
