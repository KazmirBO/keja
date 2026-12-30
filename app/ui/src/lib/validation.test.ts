import { describe, expect, it } from 'vitest';
import { defaultSettings } from './api';
import { setLanguage } from './i18n/index.svelte';
import { backupCountError, fontSizeError, passwordChangeError, settingsError, validFontFamily, withoutHiddenFont } from './validation';

// The expected texts here are in Polish (also the Polish plural forms), and the default language is
// English.
setLanguage('pl');

describe('fontSizeError', () => {
  it('accepts integers from 9 to 32', () => {
    expect(fontSizeError(9)).toBeNull();
    expect(fontSizeError(13)).toBeNull();
    expect(fontSizeError(32)).toBeNull();
  });
  it('rejects values out of range, fractions and non-numbers', () => {
    const msg = 'Rozmiar czcionki terminala musi być liczbą od 9 do 32.';
    for (const v of [8, 33, 12.5, NaN, null, undefined, '12', '']) {
      expect(fontSizeError(v)).toBe(msg);
    }
  });
});

describe('passwordChangeError', () => {
  it('no password change means no error', () => {
    expect(passwordChangeError('', '', '')).toBeNull();
  });
  it('requires the current password', () => {
    expect(passwordChangeError('', 'long-phrase-1', 'long-phrase-1')).toBe('Podaj obecne hasło.');
  });
  it('requires at least 8 characters in the new password', () => {
    expect(passwordChangeError('old-one', 'abcdefg', 'abcdefg')).toBe('Nowe hasło musi mieć co najmniej 8 znaków.');
    expect(passwordChangeError('old-one', 'abcdefgh', 'abcdefgh')).toBeNull();
    expect(passwordChangeError('old-one', 'abcdefghi', 'abcdefghi')).toBeNull();
  });
  it('counts characters outside the BMP as one character', () => {
    const sevenEmoji = '😀'.repeat(7);
    const eightEmoji = '😀'.repeat(8);
    expect(passwordChangeError('old-one', sevenEmoji, sevenEmoji)).toBe('Nowe hasło musi mieć co najmniej 8 znaków.');
    expect(passwordChangeError('old-one', eightEmoji, eightEmoji)).toBeNull();
  });
  it('detects different new passwords', () => {
    expect(passwordChangeError('old-one', 'new-phrase-1', 'new-phrase-2')).toBe('Nowe hasła nie są takie same.');
  });
  it('a valid change gives null', () => {
    expect(passwordChangeError('old-one', 'new-phrase-1', 'new-phrase-1')).toBeNull();
  });
});

describe('backupCountError', () => {
  it('accepts 1-20', () => {
    expect(backupCountError(1)).toBeNull();
    expect(backupCountError(20)).toBeNull();
  });
  it('rejects the rest', () => {
    for (const v of [0, 21, 2.5, NaN, null, '5']) expect(backupCountError(v)).toBe('Liczba kopii zapasowych musi być liczbą od 1 do 20.');
  });
});

describe('settingsError', () => {
  const ok = () => defaultSettings();
  it('the default settings are valid, the limits pass', () => {
    expect(settingsError(ok())).toBeNull();
    expect(settingsError({ ...ok(), terminal_scrollback: 0, ssh_keepalive_secs: 3600, auto_lock_minutes: 1440 })).toBeNull();
    expect(settingsError({ ...ok(), terminal_scrollback: 100000 })).toBeNull();
  });
  it('points at the category of the error', () => {
    expect(settingsError({ ...ok(), terminal_font_size: 8 })?.category).toBe('terminal');
    expect(settingsError({ ...ok(), ssh_term: 'x y' })?.category).toBe('terminal');
    expect(settingsError({ ...ok(), ssh_term: '' })?.category).toBe('terminal');
    expect(settingsError({ ...ok(), terminal_font: 'custom' })?.category).toBe('terminal');
    expect(settingsError({ ...ok(), terminal_font_custom: 'a, monospace' })?.category).toBe('terminal');
    expect(settingsError({ ...ok(), terminal_font: 'custom', terminal_font_custom: 'FiraCode Nerd Font' })).toBeNull();
    expect(settingsError({ ...ok(), terminal_scrollback: 100001 })?.category).toBe('terminal');
    expect(settingsError({ ...ok(), ssh_keepalive_secs: 3601 })?.category).toBe('sessions');
    expect(settingsError({ ...ok(), auto_lock_minutes: 1441 })?.category).toBe('security');
    expect(settingsError({ ...ok(), auto_lock_minutes: 1441 })?.message).toBe('Czas automatycznej blokady musi być liczbą od 0 do 1440 minut.');
  });
});

describe('withoutHiddenFont', () => {
  it('drops an invalid custom name only when its field is hidden', () => {
    const bad = { ...defaultSettings(), terminal_font_custom: 'a, b' };
    expect(settingsError(withoutHiddenFont({ ...bad, terminal_font: 'bundled' }))).toBeNull();
    expect(withoutHiddenFont({ ...bad, terminal_font: 'bundled' }).terminal_font_custom).toBe('');
    expect(settingsError(withoutHiddenFont({ ...bad, terminal_font: 'custom' }))?.category).toBe('terminal');
    expect(withoutHiddenFont({ ...bad, terminal_font_custom: 'Fira Code' }).terminal_font_custom).toBe('Fira Code');
  });
});

describe('validFontFamily', () => {
  it('takes one family name', () => {
    for (const ok of ['FiraCode Nerd Font', 'Iosevka', 'Zażółć 2.0 (Mono)', 'ż'.repeat(64)]) expect(validFontFamily(ok)).toBe(true);
  });
  it('rejects what could leave the quotes or add a family', () => {
    for (const bad of ['', ' a', 'a ', "a'b", 'a"b', 'a\\b', 'a, monospace', 'a;b', 'a{b}', '<b>', 'a\nb', 'a'.repeat(65), null]) {
      expect(validFontFamily(bad)).toBe(false);
    }
  });
});
