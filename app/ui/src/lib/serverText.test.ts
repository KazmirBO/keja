import { describe, expect, it } from 'vitest';
import { fieldLabel, serverLines } from './serverText';

describe('tekst pytania serwera', () => {
  it('dzieli na wiersze i pomija puste', () => {
    expect(serverLines('Kod z aplikacji\r\n\r\n  drugi wiersz \n')).toEqual(['Kod z aplikacji', 'drugi wiersz']);
    expect(serverLines('')).toEqual([]);
  });
  it('pokazuje znaki sterujące i kierunku tekstu', () => {
    expect(serverLines('Has\x1b[2Kło')).toEqual(['Has\\u001B[2Kło']);
    expect(serverLines('kod‮txt')).toEqual(['kod\\u202Etxt']);
  });
  it('etykieta pola jest jednym wierszem, a pusta dostaje zastępczą', () => {
    expect(fieldLabel('Verification code: ', 'Odpowiedź')).toBe('Verification code:');
    expect(fieldLabel('Hasło\ndo konta: ', 'Odpowiedź')).toBe('Hasło do konta:');
    expect(fieldLabel(' \n', 'Odpowiedź')).toBe('Odpowiedź');
  });
});
