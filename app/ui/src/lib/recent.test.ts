import { describe, expect, it } from 'vitest';
import { MAX_RECENT, parseRecent, pushRecent, quickResults } from './recent';
import { emptyFields, type HostView } from './api';

const host = (id: string, name: string, favorite = false): HostView => ({
  id, name, address: `${name}.example`, protocol: 'ssh', folder: null, favorite, notes: '', fields: emptyFields(),
});

describe('pushRecent', () => {
  it('stawia host na początku i nie powtarza go', () => {
    expect(pushRecent(['a', 'b', 'c'], 'b')).toEqual(['b', 'a', 'c']);
    expect(pushRecent([], 'a')).toEqual(['a']);
  });
  it('trzyma najwyżej tyle pozycji, ile wynosi limit', () => {
    const full = Array.from({ length: MAX_RECENT }, (_, i) => `h${i}`);
    const next = pushRecent(full, 'nowy');
    expect(next).toHaveLength(MAX_RECENT);
    expect(next[0]).toBe('nowy');
    expect(next).not.toContain(`h${MAX_RECENT - 1}`);
    expect(pushRecent(['a', 'b'], 'c', 2)).toEqual(['c', 'a']);
  });
});

describe('parseRecent', () => {
  it('czyta listę identyfikatorów', () => {
    expect(parseRecent('["a","b"]')).toEqual(['a', 'b']);
  });
  it('brak zapisu i zapis niepoprawny dają pustą listę', () => {
    expect(parseRecent(null)).toEqual([]);
    expect(parseRecent('')).toEqual([]);
    expect(parseRecent('{nie json')).toEqual([]);
    expect(parseRecent('{"a":1}')).toEqual([]);
  });
  it('pomija wpisy, które nie są identyfikatorami, powtórzenia i nadmiar', () => {
    expect(parseRecent(JSON.stringify(['a', 1, null, '', 'a', 'x'.repeat(200), 'b']))).toEqual(['a', 'b']);
    const many = Array.from({ length: MAX_RECENT + 5 }, (_, i) => `h${i}`);
    expect(parseRecent(JSON.stringify(many))).toHaveLength(MAX_RECENT);
  });
});

describe('quickResults', () => {
  const hosts = [host('1', 'zeta'), host('2', 'alfa'), host('3', 'beta', true), host('4', 'gamma')];

  it('bez zapytania pokazuje najpierw ostatnio używane, potem ulubione i resztę według nazwy', () => {
    expect(quickResults(hosts, '', ['4', '1']).map((h) => h.name)).toEqual(['gamma', 'zeta', 'beta', 'alfa']);
    expect(quickResults(hosts, '  ', []).map((h) => h.name)).toEqual(['beta', 'alfa', 'gamma', 'zeta']);
  });
  it('pomija identyfikatory hostów, których już nie ma', () => {
    expect(quickResults(hosts, '', ['brak', '2']).map((h) => h.name)).toEqual(['alfa', 'beta', 'gamma', 'zeta']);
  });
  it('z zapytaniem kolejność nie zależy od historii', () => {
    expect(quickResults(hosts, 'a', ['1', '4']).map((h) => h.name)).toEqual(['beta', 'alfa', 'gamma', 'zeta']);
    expect(quickResults(hosts, 'gam', ['1']).map((h) => h.name)).toEqual(['gamma']);
  });
  it('ogranicza liczbę wierszy', () => {
    expect(quickResults(hosts, '', ['1'], 2).map((h) => h.name)).toEqual(['zeta', 'beta']);
  });
});
