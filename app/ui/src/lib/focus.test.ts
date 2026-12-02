import { describe, expect, it } from 'vitest';
import { initialFocusIndex, releaseFocusInside } from './focus';

describe('initialFocusIndex', () => {
  it('bierze pierwszego kandydata, gdy jest aktywny', () => {
    expect(initialFocusIndex([{ disabled: false }, { disabled: false }])).toBe(0);
  });
  it('pomija wyłączone elementy', () => {
    expect(initialFocusIndex([{ disabled: true }, { disabled: false }])).toBe(1);
  });
  it('zwraca null, gdy wszystko wyłączone (np. samotny przycisk główny z opóźnieniem) albo brak kandydatów', () => {
    expect(initialFocusIndex([{ disabled: true }])).toBeNull();
    expect(initialFocusIndex([])).toBeNull();
  });
});

describe('releaseFocusInside', () => {
  /** Element z licznikiem `blur` i kontener, który zawiera tylko wskazane elementy. */
  const el = () => ({ blurs: 0, blur() { this.blurs++; } });
  const box = (...inside: object[]) => ({ contains: (n: object) => inside.includes(n) });

  it('zdejmuje fokus z elementu wewnątrz widoku', () => {
    const term = el();
    expect(releaseFocusInside(box(term), term)).toBe(true);
    expect(term.blurs).toBe(1);
  });
  it('nie rusza fokusu w innym panelu ani na pasku kart', () => {
    const other = el();
    expect(releaseFocusInside(box(el()), other)).toBe(false);
    expect(other.blurs).toBe(0);
  });
  it('bez fokusu albo bez widoku nic nie robi', () => {
    expect(releaseFocusInside(box(), null)).toBe(false);
    expect(releaseFocusInside(undefined, el())).toBe(false);
  });
});
