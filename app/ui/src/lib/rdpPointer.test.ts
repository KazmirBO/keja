import { describe, expect, it } from 'vitest';
import { MAX_POINTER_SIDE, pointerCss, validPointer } from './rdpPointer';

const shape = (w: number, h: number, patch: object = {}) => ({
  width: w, height: h, hot_x: 0, hot_y: 0, rgba: new Array(w * h * 4).fill(0), ...patch,
});

describe('validPointer', () => {
  it('accepts a shape up to 128 px', () => {
    expect(validPointer(shape(MAX_POINTER_SIDE, 1))).not.toBeNull();
    expect(validPointer(shape(1, MAX_POINTER_SIDE))).not.toBeNull();
  });
  it('rejects a side of 0 and one larger than 128', () => {
    expect(validPointer(shape(0, 4))).toBeNull();
    expect(validPointer(shape(MAX_POINTER_SIDE + 1, 1))).toBeNull();
  });
  it('rejects a mismatched rgba length', () => {
    expect(validPointer(shape(2, 2, { rgba: [0, 0, 0] }))).toBeNull();
  });
  it('clamps the hotspot to the bitmap', () => {
    const p = validPointer(shape(4, 3, { hot_x: 99, hot_y: -5 }));
    expect(p?.hot_x).toBe(3);
    expect(p?.hot_y).toBe(0);
  });
});

describe('pointerCss', () => {
  const p = { width: 64, height: 64, hot_x: 21, hot_y: 8, rgba: [] };
  const bitmap = (reduce: number) => `bitmap/${reduce}`;
  it('keeps the size of the pointer on the screen whatever the scale', () => {
    expect(pointerCss(p, 1, true, bitmap)).toBe('url(bitmap/1) 21 8, default');
    expect(pointerCss(p, 2, true, bitmap)).toBe('image-set(url(bitmap/1) 2x) 10 4, default');
    expect(pointerCss(p, 1.5, false, bitmap)).toBe('url(bitmap/1.5) 14 5, default');
  });
});
