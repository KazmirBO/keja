import { describe, expect, it } from 'vitest';
import { fieldLabel, serverLines } from './serverText';

describe('text of the server\'s question', () => {
  it('splits into rows and skips empty ones', () => {
    expect(serverLines('Code from the app\r\n\r\n  second row \n')).toEqual(['Code from the app', 'second row']);
    expect(serverLines('')).toEqual([]);
  });
  it('shows control and text direction characters', () => {
    expect(serverLines('Pass\x1b[2Kword')).toEqual(['Pass\\u001B[2Kword']);
    expect(serverLines('code\u202Etxt')).toEqual(['code\\u202Etxt']);
  });
  it('a field label is a single row, and an empty one gets the fallback', () => {
    expect(fieldLabel('Verification code: ', 'Answer')).toBe('Verification code:');
    expect(fieldLabel('Password\nfor the account: ', 'Answer')).toBe('Password for the account:');
    expect(fieldLabel(' \n', 'Answer')).toBe('Answer');
  });
});
