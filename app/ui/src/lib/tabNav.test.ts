import { describe, expect, it } from 'vitest';
import { tabKeyTarget } from './tabNav';

describe('tabKeyTarget', () => {
  it('horizontal: left and right arrows with wrap-around', () => {
    expect(tabKeyTarget('ArrowRight', 0, 4, 'horizontal')).toBe(1);
    expect(tabKeyTarget('ArrowRight', 3, 4, 'horizontal')).toBe(0);
    expect(tabKeyTarget('ArrowLeft', 0, 4, 'horizontal')).toBe(3);
    expect(tabKeyTarget('ArrowLeft', 2, 4, 'horizontal')).toBe(1);
  });
  it('vertical: up and down arrows with wrap-around', () => {
    expect(tabKeyTarget('ArrowDown', 1, 3, 'vertical')).toBe(2);
    expect(tabKeyTarget('ArrowDown', 2, 3, 'vertical')).toBe(0);
    expect(tabKeyTarget('ArrowUp', 0, 3, 'vertical')).toBe(2);
  });
  it('arrows of the other axis do not work', () => {
    expect(tabKeyTarget('ArrowRight', 0, 3, 'vertical')).toBeNull();
    expect(tabKeyTarget('ArrowDown', 0, 3, 'horizontal')).toBeNull();
  });
  it('Home and End', () => {
    expect(tabKeyTarget('Home', 2, 5, 'horizontal')).toBe(0);
    expect(tabKeyTarget('End', 0, 5, 'vertical')).toBe(4);
  });
  it('other keys and an empty list give null', () => {
    expect(tabKeyTarget('Enter', 0, 3, 'horizontal')).toBeNull();
    expect(tabKeyTarget('Home', 0, 0, 'horizontal')).toBeNull();
  });
});
