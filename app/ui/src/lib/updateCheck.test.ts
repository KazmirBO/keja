import { describe, expect, it } from 'vitest';
import { checkForUpdate, compareVersions, fetchUpdate, newerVersion, parseVersion, stillOffered, type Release } from './updateCheck';

const rel = (tag_name: string, prerelease = false, draft = false): Release => ({ tag_name, prerelease, draft });
const cmp = (a: string, b: string) => Math.sign(compareVersions(parseVersion(a)!, parseVersion(b)!));

describe('parseVersion', () => {
  it('reads a number with a suffix and with the letter v', () => {
    expect(parseVersion('0.1.0')).toEqual({ core: [0, 1, 0], pre: [] });
    expect(parseVersion('v0.1.1-rc1')).toEqual({ core: [0, 1, 1], pre: ['rc1'] });
    expect(parseVersion(' 1.2.3-rc.2+build5 ')).toEqual({ core: [1, 2, 3], pre: ['rc', '2'] });
  });
  it('rejects strings that are not a version number', () => {
    for (const bad of ['', 'latest', '1.2', 'v1', '1.2.3.4', '1.2.x']) expect(parseVersion(bad)).toBeNull();
  });
});

describe('compareVersions', () => {
  it('compares the number, and puts a pre-release before the final one', () => {
    expect(cmp('0.1.0', '0.1.1')).toBe(-1);
    expect(cmp('0.2.0', '0.1.9')).toBe(1);
    expect(cmp('1.0.0', '0.99.99')).toBe(1);
    expect(cmp('0.1.1-rc1', '0.1.1')).toBe(-1);
    expect(cmp('0.1.1-rc1', '0.1.0')).toBe(1);
    expect(cmp('0.1.1', '0.1.1')).toBe(0);
  });
  it('compares pre-release suffixes', () => {
    expect(cmp('0.1.1-rc1', '0.1.1-rc2')).toBe(-1);
    expect(cmp('0.1.1-rc.2', '0.1.1-rc.10')).toBe(-1);
    expect(cmp('0.1.1-rc', '0.1.1-rc.1')).toBe(-1);
    expect(cmp('0.1.1-1', '0.1.1-rc')).toBe(-1);
    expect(cmp('0.1.1-beta', '0.1.1-rc1')).toBe(-1);
  });
  it('compares a number at the end of a part as a number (rc10 tags without a dot)', () => {
    expect(cmp('0.1.2-rc9', '0.1.2-rc10')).toBe(-1);
    expect(cmp('0.1.2-rc10', '0.1.2-rc9')).toBe(1);
    expect(cmp('0.1.2-rc11', '0.1.2-rc10')).toBe(1);
    expect(cmp('0.1.2-rc10', '0.1.2-rc10')).toBe(0);
    expect(cmp('0.1.2-beta10', '0.1.2-rc9')).toBe(-1);
    expect(cmp('0.1.2-rc', '0.1.2-rc10')).toBe(-1);
    expect(cmp('0.1.2-rc10', '0.1.2')).toBe(-1);
  });
});

describe('newerVersion', () => {
  const list = [rel('v0.1.1-rc2', true), rel('v0.1.1-rc1', true), rel('v0.1.0'), rel('v0.0.5', true)];
  it('release rc10 is newer than rc9 and picked as the newest', () => {
    const rcs = [rel('v0.1.2-rc10', true), rel('v0.1.2-rc9', true), rel('v0.1.2-rc8', true), rel('v0.1.1')];
    expect(newerVersion('0.1.2-rc9', rcs, true)).toBe('0.1.2-rc10');
    expect(newerVersion('0.1.2-rc8', rcs, true)).toBe('0.1.2-rc10');
    expect(newerVersion('0.1.1', rcs, true)).toBe('0.1.2-rc10');
    expect(newerVersion('0.1.2-rc10', rcs, true)).toBeNull();
  });
  it('does not show pre-releases to a user of a regular release', () => {
    expect(newerVersion('0.1.0', list)).toBeNull();
    expect(newerVersion('0.0.9', list)).toBe('0.1.0');
    expect(newerVersion('0.1.0', [...list, rel('v0.1.1')])).toBe('0.1.1');
  });
  it('shows newer pre-releases to a user of a pre-release who turned them on', () => {
    expect(newerVersion('0.1.1-rc1', list, true)).toBe('0.1.1-rc2');
    expect(newerVersion('0.1.1-rc2', list, true)).toBeNull();
    expect(newerVersion('0.1.1-rc2', [...list, rel('v0.1.1')], true)).toBe('0.1.1');
    expect(newerVersion('0.0.5-rc1', list, true)).toBe('0.1.1-rc2');
  });
  it('shows only stable releases to a user of a pre-release with the option off (#54)', () => {
    expect(newerVersion('0.1.1-rc1', list)).toBeNull();
    expect(newerVersion('0.0.5-rc1', list)).toBe('0.1.0');
    expect(newerVersion('0.1.1-rc2', [...list, rel('v0.1.1')])).toBe('0.1.1');
    expect(newerVersion('0.1.1-rc1', [...list, rel('v0.1.1'), rel('v0.1.2-rc1', true)])).toBe('0.1.1');
  });
  it('skips drafts, foreign tags and bad entries, and stays silent when its own version is unknown', () => {
    expect(newerVersion('0.1.0', [rel('v9.9.9', false, true), rel('nightly'), rel('v0.1.0')])).toBeNull();
    expect(newerVersion('0.1.0', [null as unknown as Release, { tag_name: 5 } as unknown as Release, rel('v0.2.0')])).toBe('0.2.0');
    // Pre-releases turned on in the settings: also with a stable version.
    expect(newerVersion('0.1.0', list, true)).toBe('0.1.1-rc2');
    expect(newerVersion('0.1.1', [...list, rel('v0.1.1'), rel('v0.1.2-rc1', true)], true)).toBe('0.1.2-rc1');
    expect(newerVersion('0.1.1', [...list, rel('v0.1.1')], true)).toBeNull();
    // A release marked as regular but with a suffix in the number is a pre-release too.
    expect(newerVersion('0.1.0', [rel('v0.2.0-rc1')])).toBeNull();
    expect(newerVersion('development-version', list)).toBeNull();
  });
});

it('turning pre-releases off withdraws an offered pre-release', () => {
  expect(stillOffered('0.2.2-rc16', false)).toBeNull();
  expect(stillOffered('0.2.2-rc16', true)).toBe('0.2.2-rc16');
  expect(stillOffered('0.2.2', false)).toBe('0.2.2');
  expect(stillOffered(null, false)).toBeNull();
});

describe('checkForUpdate', () => {
  const answer = (body: unknown, ok = true) => (async () => ({ ok, json: async () => body })) as unknown as typeof fetch;
  it('returns the newer version from the response', async () => {
    expect(await checkForUpdate('0.1.0', answer([rel('v0.1.1'), rel('v0.1.0')]))).toBe('0.1.1');
    expect(await checkForUpdate('0.1.1', answer([rel('v0.1.1')]))).toBeNull();
  });
  it('returns null on a network error, a bad status and an odd response', async () => {
    expect(await checkForUpdate('0.1.0', (async () => { throw new Error('no network'); }) as unknown as typeof fetch)).toBeNull();
    expect(await checkForUpdate('0.1.0', answer([rel('v0.2.0')], false))).toBeNull();
    expect(await checkForUpdate('0.1.0', answer({ message: 'rate limit' }))).toBeNull();
  });
  it('passes on the pre-releases choice', async () => {
    const body = answer([rel('v0.2.0-rc1', true), rel('v0.1.0')]);
    expect(await checkForUpdate('0.1.0', body)).toBeNull();
    expect(await checkForUpdate('0.1.0', body, 10_000, true)).toBe('0.2.0-rc1');
  });
  it('fetchUpdate tells no newer version apart from an error', async () => {
    expect(await fetchUpdate('0.1.0', false, answer([rel('v0.1.1')]))).toEqual({ status: 'newer', version: '0.1.1' });
    expect(await fetchUpdate('0.1.1', false, answer([rel('v0.1.1')]))).toEqual({ status: 'current' });
    expect(await fetchUpdate('0.1.1', false, answer([], false))).toEqual({ status: 'error' });
    expect(await fetchUpdate('0.1.1', false, answer({ message: 'rate limit' }))).toEqual({ status: 'error' });
    expect(await fetchUpdate('0.1.1', false, (async () => { throw new Error('x'); }) as unknown as typeof fetch)).toEqual({ status: 'error' });
  });
  it('asks the right address and aborts after the timeout', async () => {
    let asked = '';
    const slow = ((url: string, init: RequestInit) => {
      asked = url;
      return new Promise((_, reject) => init.signal!.addEventListener('abort', () => reject(new Error('aborted'))));
    }) as unknown as typeof fetch;
    expect(await checkForUpdate('0.1.0', slow, 20)).toBeNull();
    expect(asked).toBe('https://api.github.com/repos/KazmirBO/keja/releases?per_page=100');
  });
});
