import { describe, expect, it } from 'vitest';
import { createWheel } from './wheel';

const event = (deltaY: number, wheelDeltaY = 0, deltaMode = 0) => ({ deltaX: 0, deltaY, deltaMode, wheelDeltaX: 0, wheelDeltaY });

describe('createWheel', () => {
  it('gives one notch for one notch of a mouse, whatever its pixels are', () => {
    const wheel = createWheel();
    // WebKitGTK in a window 300, 800 and 2160 pixels high (measured), Chromium.
    for (const px of [44, 86, 167, 100]) {
      expect(wheel(event(px, -120)).y).toBe(1);
      expect(wheel(event(-px, 120)).y).toBe(-1);
    }
    expect(wheel({ deltaX: 245, deltaY: 0, deltaMode: 0, wheelDeltaX: -120, wheelDeltaY: 0 })).toEqual({ x: 1, y: 0 });
    expect(wheel(event(200, -240)).y).toBe(2);
    expect(wheel(event(3000, -3600)).y).toBe(5);
  });

  it('collects smooth scrolling', () => {
    const wheel = createWheel();
    expect([20, 20, 20, 20].map((px) => wheel(event(px, -px * 3)).y)).toEqual([0, 0, 1, 0]);
    // 40 px of a touchpad have the units of a notch.
    expect(createWheel()(event(40, -120)).y).toBe(0);
  });

  it('counts the pixels, lines and pages of an engine without wheelDelta', () => {
    const wheel = createWheel();
    expect(wheel({ deltaX: 0, deltaY: 100, deltaMode: 0 }).y).toBe(1);
    expect(wheel(event(3, 0, 1)).y).toBe(1);
    expect(wheel(event(-1, 0, 2)).y).toBe(-5);
  });
});
