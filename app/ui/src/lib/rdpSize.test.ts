import { describe, expect, it } from 'vitest';
import { desktopFor, fittedSize, pixelAt, shownSize } from './rdpSize';

describe('desktopFor', () => {
  it('rounds down to a multiple of 4, so that the desktop fits in the window without scaling', () => {
    expect(desktopFor(1283, 721, 1)).toEqual({ width: 1280, height: 720, scale: 100 });
    expect(desktopFor(1280, 720, 1)).toEqual({ width: 1280, height: 720, scale: 100 });
  });
  it('asks for physical pixels and gives the scale of the screen', () => {
    expect(desktopFor(1280, 720, 2)).toEqual({ width: 2560, height: 1440, scale: 200 });
    expect(desktopFor(1280, 720, 1.25)).toEqual({ width: 1600, height: 900, scale: 125 });
    expect(desktopFor(1120, 640, 1.15)).toEqual({ width: 1288, height: 736, scale: 115 });
  });
  it('keeps to the range accepted by the RDP process', () => {
    expect(desktopFor(50, 10, 1)).toEqual({ width: 200, height: 200, scale: 100 });
    expect(desktopFor(20000, 9000, 1)).toEqual({ width: 8192, height: 8192, scale: 100 });
    expect(desktopFor(1000, 800, 0.8)).toEqual({ width: 800, height: 640, scale: 100 });
    expect(desktopFor(400, 400, 6).scale).toBe(500);
    expect(desktopFor(400, 400, NaN)).toEqual({ width: 400, height: 400, scale: 100 });
  });
  it('the result is never larger than the window, as long as the window has at least 200 px', () => {
    for (const ratio of [1, 1.1, 1.25, 1.5, 1.75, 2]) {
      for (const [w, h] of [[201, 203], [999, 777], [1366, 768], [3841, 2161]]) {
        const d = desktopFor(w, h, ratio);
        expect(d.width / ratio).toBeLessThanOrEqual(w);
        expect(d.height / ratio).toBeLessThanOrEqual(h);
        expect(d.width % 4).toBe(0);
        expect(d.height % 4).toBe(0);
      }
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

describe('shownSize', () => {
  const desk = { width: 1920, height: 1080 };
  it('gives a pixel of the desktop one physical pixel in the actual size', () => {
    expect(shownSize(desk, { width: 500, height: 500 }, false, 1.5)).toEqual({ width: 1280, height: 720 });
    expect(shownSize(desk, { width: 500, height: 500 }, false, 1)).toBeNull();
    expect(shownSize({ width: 0, height: 0 }, { width: 500, height: 500 }, false, 2)).toBeNull();
  });
  it('fits the image to the room whatever the scale of the screen', () => {
    expect(shownSize(desk, { width: 960, height: 1000 }, true, 1.5)).toEqual({ width: 960, height: 540 });
  });
});

describe('pixelAt', () => {
  const row = (start: number, length: number, side: number, n: number) => Array.from({ length: n }, (_, x) => pixelAt(x, start, length, side));
  it('covers every pixel of an enlarged image evenly', () => {
    expect(row(0, 200, 100, 6)).toEqual([0, 0, 1, 1, 2, 2]);
    expect(row(0, 300, 100, 6)).toEqual([0, 0, 0, 1, 1, 1]);
    // A position with a fraction is taken as it is.
    expect(pixelAt(1.7, 0, 200, 100)).toBe(0);
    expect(pixelAt(2.2, 0, 200, 100)).toBe(1);
  });
  it('takes the nearest pixel of a desktop shown 1:1 or reduced', () => {
    expect(row(0, 100, 100, 3)).toEqual([0, 1, 2]);
    // 1:1 on a screen with the scale of 125%.
    expect(row(0, 80, 100, 5)).toEqual([0, 1, 3, 4, 5]);
    expect(row(0, 50, 100, 3)).toEqual([0, 2, 4]);
  });
  it('stays on the desktop', () => {
    expect(pixelAt(5, 10, 200, 100)).toBe(0);
    expect(pixelAt(900, 10, 200, 100)).toBe(99);
  });
});
