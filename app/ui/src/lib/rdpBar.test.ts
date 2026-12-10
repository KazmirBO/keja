import { describe, expect, it } from 'vitest';
import { DEFAULT_BAR, anchorBar, barStyle, clampBar, parseBarPos } from './rdpBar';

const bar = { width: 120, height: 38 };
const box = { width: 1000, height: 600 };

describe('clampBar', () => {
  it('keeps a position that fits in the view', () => {
    expect(clampBar(300, 200, bar, box)).toEqual({ left: 300, top: 200 });
  });
  it('does not let the panel past any edge', () => {
    expect(clampBar(-50, -10, bar, box)).toEqual({ left: 0, top: 0 });
    expect(clampBar(5000, 5000, bar, box)).toEqual({ left: 880, top: 562 });
  });
  it('keeps the top left corner in a view smaller than the panel', () => {
    expect(clampBar(40, 40, bar, { width: 100, height: 20 })).toEqual({ left: 0, top: 0 });
  });
});

describe('anchorBar', () => {
  it('anchors in the nearer corner', () => {
    expect(anchorBar(10, 20, bar, box)).toEqual({ h: 'left', x: 10, v: 'top', y: 20 });
    expect(anchorBar(872, 8, bar, box)).toEqual({ h: 'right', x: 8, v: 'top', y: 8 });
    expect(anchorBar(30, 550, bar, box)).toEqual({ h: 'left', x: 30, v: 'bottom', y: 12 });
    expect(anchorBar(800, 500, bar, box)).toEqual({ h: 'right', x: 80, v: 'bottom', y: 62 });
  });
  it('brings a position outside the view to the edge', () => {
    expect(anchorBar(9999, -5, bar, box)).toEqual({ h: 'right', x: 0, v: 'top', y: 0 });
  });
  it('the default position comes back as the default position', () => {
    expect(anchorBar(box.width - bar.width - 8, 8, bar, box)).toEqual(DEFAULT_BAR);
  });
});

describe('barStyle', () => {
  it('limits the distance by the view size', () => {
    expect(barStyle({ h: 'right', x: 8, v: 'bottom', y: 40 }, bar)).toBe(
      'right: max(0px, min(8px, calc(100% - 120px))); bottom: max(0px, min(40px, calc(100% - 38px)));',
    );
  });
});

describe('parseBarPos', () => {
  it('reads a valid value', () => {
    expect(parseBarPos('{"h":"left","x":12.4,"v":"bottom","y":3}')).toEqual({ h: 'left', x: 12, v: 'bottom', y: 3 });
  });
  it('no value and an invalid value give the default position', () => {
    for (const raw of [null, '', 'x', '[]', '{}', '{"h":"up","x":1,"v":"top","y":1}', '{"h":"left","x":-1,"v":"top","y":1}',
      '{"h":"left","x":"1","v":"top","y":1}', '{"h":"left","x":1e9,"v":"top","y":1}']) {
      expect(parseBarPos(raw)).toEqual(DEFAULT_BAR);
    }
  });
  it('does not return the shared default position object', () => {
    expect(parseBarPos(null)).not.toBe(DEFAULT_BAR);
  });
});
