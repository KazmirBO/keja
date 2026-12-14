import { describe, expect, it } from 'vitest';
import { DUR, duration, easeOut, reducedMotion } from './motion';

describe('motion', () => {
  it('drops the duration with reduced motion', () => {
    expect(duration(DUR, true)).toBe(0);
    expect(duration(DUR, false)).toBe(DUR);
  });

  it('reports no reduced motion outside a browser', () => {
    expect(reducedMotion()).toBe(false);
  });

  it('eases from 0 to 1', () => {
    expect(easeOut(0)).toBe(0);
    expect(easeOut(1)).toBe(1);
    expect(easeOut(0.5)).toBeGreaterThan(0.5);
  });
});
