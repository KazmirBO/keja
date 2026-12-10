import { describe, expect, it } from 'vitest';
import { initialFocusIndex, releaseFocusInside } from './focus';

describe('initialFocusIndex', () => {
  it('takes the first candidate when it is active', () => {
    expect(initialFocusIndex([{ disabled: false }, { disabled: false }])).toBe(0);
  });
  it('skips disabled elements', () => {
    expect(initialFocusIndex([{ disabled: true }, { disabled: false }])).toBe(1);
  });
  it('returns null when everything is disabled (e.g. a lone primary button with a delay) or there are no candidates', () => {
    expect(initialFocusIndex([{ disabled: true }])).toBeNull();
    expect(initialFocusIndex([])).toBeNull();
  });
});

describe('releaseFocusInside', () => {
  /** Element with a `blur` counter and a container that contains only the given elements. */
  const el = () => ({ blurs: 0, blur() { this.blurs++; } });
  const box = (...inside: object[]) => ({ contains: (n: object) => inside.includes(n) });

  it('takes focus away from an element inside the view', () => {
    const term = el();
    expect(releaseFocusInside(box(term), term)).toBe(true);
    expect(term.blurs).toBe(1);
  });
  it('does not touch focus in another pane or on the tab bar', () => {
    const other = el();
    expect(releaseFocusInside(box(el()), other)).toBe(false);
    expect(other.blurs).toBe(0);
  });
  it('does nothing without focus or without a view', () => {
    expect(releaseFocusInside(box(), null)).toBe(false);
    expect(releaseFocusInside(undefined, el())).toBe(false);
  });
});
