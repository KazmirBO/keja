import { describe, expect, it } from 'vitest';
import { MAX_RECENT, parseRecent, pushRecent, quickResults } from './recent';
import { emptyFields, type HostView } from './api';

const host = (id: string, name: string, favorite = false): HostView => ({
  id, name, address: `${name}.example`, protocol: 'ssh', folder: null, favorite, notes: '', fields: emptyFields(),
});

describe('pushRecent', () => {
  it('puts the host first and does not repeat it', () => {
    expect(pushRecent(['a', 'b', 'c'], 'b')).toEqual(['b', 'a', 'c']);
    expect(pushRecent([], 'a')).toEqual(['a']);
  });
  it('keeps at most as many entries as the limit', () => {
    const full = Array.from({ length: MAX_RECENT }, (_, i) => `h${i}`);
    const next = pushRecent(full, 'new');
    expect(next).toHaveLength(MAX_RECENT);
    expect(next[0]).toBe('new');
    expect(next).not.toContain(`h${MAX_RECENT - 1}`);
    expect(pushRecent(['a', 'b'], 'c', 2)).toEqual(['c', 'a']);
  });
});

describe('parseRecent', () => {
  it('reads a list of identifiers', () => {
    expect(parseRecent('["a","b"]')).toEqual(['a', 'b']);
  });
  it('no value and an invalid value give an empty list', () => {
    expect(parseRecent(null)).toEqual([]);
    expect(parseRecent('')).toEqual([]);
    expect(parseRecent('{nie json')).toEqual([]);
    expect(parseRecent('{"a":1}')).toEqual([]);
  });
  it('skips entries that are not identifiers, repeats and the excess', () => {
    expect(parseRecent(JSON.stringify(['a', 1, null, '', 'a', 'x'.repeat(200), 'b']))).toEqual(['a', 'b']);
    const many = Array.from({ length: MAX_RECENT + 5 }, (_, i) => `h${i}`);
    expect(parseRecent(JSON.stringify(many))).toHaveLength(MAX_RECENT);
  });
});

describe('quickResults', () => {
  const hosts = [host('1', 'zeta'), host('2', 'alpha'), host('3', 'beta', true), host('4', 'gamma')];

  it('without a query shows recently used first, then favorites and the rest by name', () => {
    expect(quickResults(hosts, '', ['4', '1']).map((h) => h.name)).toEqual(['gamma', 'zeta', 'beta', 'alpha']);
    expect(quickResults(hosts, '  ', []).map((h) => h.name)).toEqual(['beta', 'alpha', 'gamma', 'zeta']);
  });
  it('skips identifiers of hosts that no longer exist', () => {
    expect(quickResults(hosts, '', ['gone', '2']).map((h) => h.name)).toEqual(['alpha', 'beta', 'gamma', 'zeta']);
  });
  it('with a query the order does not depend on history', () => {
    expect(quickResults(hosts, 'a', ['1', '4']).map((h) => h.name)).toEqual(['beta', 'alpha', 'gamma', 'zeta']);
    expect(quickResults(hosts, 'gam', ['1']).map((h) => h.name)).toEqual(['gamma']);
  });
  it('limits the number of rows', () => {
    expect(quickResults(hosts, '', ['1'], 2).map((h) => h.name)).toEqual(['zeta', 'beta']);
  });
});
