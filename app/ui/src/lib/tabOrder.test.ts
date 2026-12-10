import { describe, expect, it } from 'vitest';
import { dropIndex, moveItem } from './tabOrder';

const tabs = ['a', 'b', 'c', 'd'];

describe('moveItem', () => {
  it('moves left and right', () => {
    expect(moveItem(tabs, 2, 1)).toEqual(['a', 'c', 'b', 'd']);
    expect(moveItem(tabs, 0, 3)).toEqual(['b', 'c', 'd', 'a']);
  });
  it('does not change the list for the same or a wrong index and does not touch the original', () => {
    for (const [from, to] of [[1, 1], [-1, 0], [0, 4], [9, 0]]) {
      expect(moveItem(tabs, from, to)).toEqual(tabs);
    }
    expect(tabs).toEqual(['a', 'b', 'c', 'd']);
  });
});

describe('dropIndex', () => {
  const drop = (from: number, target: number, after: boolean) => moveItem(tabs, from, dropIndex(from, target, after));
  it('a drop before a tab and after a tab on the right side', () => {
    expect(drop(0, 2, false)).toEqual(['b', 'a', 'c', 'd']);
    expect(drop(0, 2, true)).toEqual(['b', 'c', 'a', 'd']);
    expect(drop(0, 3, true)).toEqual(['b', 'c', 'd', 'a']);
  });
  it('a drop before a tab and after a tab on the left side', () => {
    expect(drop(3, 1, false)).toEqual(['a', 'd', 'b', 'c']);
    expect(drop(3, 1, true)).toEqual(['a', 'b', 'd', 'c']);
    expect(drop(3, 0, false)).toEqual(['d', 'a', 'b', 'c']);
  });
  it('a drop on itself or right next to it changes nothing', () => {
    expect(drop(1, 1, false)).toEqual(tabs);
    expect(drop(1, 1, true)).toEqual(tabs);
    expect(drop(1, 0, true)).toEqual(tabs);
    expect(drop(1, 2, false)).toEqual(tabs);
  });
});
