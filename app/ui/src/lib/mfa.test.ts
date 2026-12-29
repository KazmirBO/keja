import { describe, expect, it } from 'vitest';
import { setLanguage } from './i18n/index.svelte';
import { afterRefusal, expiredCode, groupSecret, keyStep, looksLikeCode, looksLikeCodeGroup, pinMode, pinReady, touchLabel, unlockStep } from './mfa';

// The expected texts here are in Polish (also the Polish plural forms), and the default language is
// English.
setLanguage('pl');

describe('unlockStep', () => {
  it('recognizes backend replies by the prefix', () => {
    expect(unlockStep('NEEDS_TOTP:Enter the code from the authenticator app.'))
      .toEqual({ kind: 'needs_code', message: 'Enter the code from the authenticator app.' });
    expect(unlockStep('TOTP_BAD:Invalid code.')).toEqual({ kind: 'bad_code', message: 'Invalid code.' });
    expect(unlockStep('TOTP_EXPIRED:Too many wrong codes. Enter the master password again.'))
      .toEqual({ kind: 'start_over', message: 'Too many wrong codes. Enter the master password again.' });
  });
  it('recognizes the hardware key step', () => {
    expect(unlockStep('NEEDS_KEY:app')).toEqual({ kind: 'needs_key', message: 'app' });
    expect(unlockStep('NEEDS_KEY:system')).toEqual({ kind: 'needs_key', message: 'system' });
    expect(unlockStep('KEY_BAD:Wrong key PIN. Attempts left: 7.'))
      .toEqual({ kind: 'bad_key', message: 'Wrong key PIN. Attempts left: 7.' });
    expect(unlockStep('KEY_EXPIRED:Wrong master password or damaged file.'))
      .toEqual({ kind: 'start_over', message: 'Wrong master password or damaged file.' });
  });
  it('passes other errors on unchanged', () => {
    expect(unlockStep('Wrong master password or damaged file.'))
      .toEqual({ kind: 'error', message: 'Wrong master password or damaged file.' });
    expect(unlockStep(new Error('something')).kind).toBe('error');
    // A prefix in the middle of the text is not a backend reply.
    expect(unlockStep('Error: NEEDS_TOTP:x').kind).toBe('error');
  });
});

describe('groupSecret', () => {
  it('splits the secret into groups of four', () => {
    expect(groupSecret('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')).toBe('GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ');
    expect(groupSecret('ABCDE')).toBe('ABCD E');
    expect(groupSecret('AB CD')).toBe('ABCD');
    expect(groupSecret('')).toBe('');
  });
});

describe('looksLikeCode', () => {
  it('accepts six digits and a backup code in any notation', () => {
    for (const ok of ['123456', '123 456', ' 123456 ', 'AAAQE-AYEAU', 'aaaqe ayeau', 'AAAQEAYEAU']) expect(looksLikeCode(ok)).toBe(true);
  });
  it('rejects the rest', () => {
    for (const bad of ['', '12345', '1234567', '12345a', 'AAAQE', 'AAAQE-AYEA1', 'AAAQE-AYEAUX']) expect(looksLikeCode(bad)).toBe(false);
  });
});

describe('recovery code', () => {
  it('reads the key step with and without the code', () => {
    expect(keyStep('app')).toEqual({ pin: 'app', supported: true, recovery: false });
    expect(keyStep('system,recovery')).toEqual({ pin: 'system', supported: true, recovery: true });
    expect(keyStep('none,recovery')).toEqual({ pin: 'app', supported: false, recovery: true });
  });
  it('a typed code waits for the password to be corrected', () => {
    const wrongPassword = unlockStep('KEY_EXPIRED:Wrong master password or damaged file.');
    expect(afterRefusal('recovery', wrongPassword, true)).toEqual({ step: 'password', keepCode: true });
    expect(afterRefusal('password', unlockStep('NEEDS_KEY:system,recovery'), true)).toEqual({ step: 'recovery', keepCode: true });
    expect(afterRefusal('recovery', unlockStep('KEY_BAD:typo'), true)).toEqual({ step: 'recovery', keepCode: true });
  });
  it('the code goes away on every other way', () => {
    // Another file without a code, the one-time code after the recovery code, an error that is not about the password.
    expect(afterRefusal('password', unlockStep('NEEDS_KEY:system'), true)).toEqual({ step: 'key', keepCode: false });
    expect(afterRefusal('recovery', unlockStep('NEEDS_TOTP:x'), true)).toEqual({ step: 'code', keepCode: false });
    expect(afterRefusal('recovery', unlockStep('something'), true)).toEqual({ step: 'password', keepCode: false });
  });
  it('the ordinary steps without a typed code', () => {
    expect(afterRefusal('password', unlockStep('NEEDS_KEY:app,recovery'), false)).toEqual({ step: 'key', keepCode: false });
    expect(afterRefusal('password', unlockStep('NEEDS_KEY:none,recovery'), false)).toEqual({ step: 'recovery', keepCode: false });
    expect(afterRefusal('key', unlockStep('KEY_BAD:x'), false)).toEqual({ step: 'key', keepCode: false });
    expect(afterRefusal('key', unlockStep('KEY_EXPIRED:x'), false)).toEqual({ step: 'password', keepCode: false });
    expect(afterRefusal('code', unlockStep('TOTP_BAD:x'), false)).toEqual({ step: 'code', keepCode: false });
    expect(afterRefusal('code', unlockStep('TOTP_EXPIRED:x'), false)).toEqual({ step: 'password', keepCode: false });
  });
  it('tells an expired code from a mistyped group', () => {
    expect(expiredCode('CODE_EXPIRED:The code has expired.')).toBe('The code has expired.');
    expect(expiredCode('This is not the last group of the code.')).toBeNull();
  });
  it('recognizes one group', () => {
    for (const ok of ['CSE2', ' cse2 ', 'O1L0']) expect(looksLikeCodeGroup(ok)).toBe(true);
    for (const bad of ['', 'CSE', 'CSE22', 'CSU2']) expect(looksLikeCodeGroup(bad)).toBe(false);
  });
});

describe('hardware key', () => {
  it('PIN mode: an unknown value means a field in the program', () => {
    expect(pinMode('system')).toBe('system');
    expect(pinMode('app')).toBe('app');
    expect(pinMode('')).toBe('app');
    expect(pinMode(null)).toBe('app');
  });
  it('the PIN is needed only when the program asks for it', () => {
    expect(pinReady('app', '')).toBe(false);
    expect(pinReady('app', '1234')).toBe(true);
    expect(pinReady('system', '')).toBe(true);
  });
  it('the waiting label gives the touch number', () => {
    expect(touchLabel(null)).toBe('Dotknij klucza...');
    expect(touchLabel({ step: 1, of: 1 })).toBe('Dotknij klucza...');
    expect(touchLabel({ step: 2, of: 3 })).toBe('Dotknij klucza (2 z 3)...');
  });
});
