import { describe, expect, it } from 'vitest';
import type { TrustedKey } from './api';
import { filterKeys, keepSelected, keyId } from './trustedKeys';

const key = (host: string, port: number, protocol: 'ssh' | 'rdp' = 'ssh', fingerprint = 'SHA256:abc'): TrustedKey => ({
  protocol, host, port, algorithm: protocol === 'ssh' ? 'ssh-ed25519' : 'sha256', fingerprint,
});

describe('trusted keys list', () => {
  const keys = [key('bastion.corp.example', 22), key('10.0.5.21', 2222), key('dc01.corp.example', 3389, 'rdp', 'SHA256:XYZ')];

  it('the identifier tells port, protocol and fingerprint apart, but not the case of the host', () => {
    expect(keyId(key('srv', 22))).toBe(keyId(key('SRV', 22)));
    expect(keyId(key('srv', 22))).not.toBe(keyId(key('srv', 2222)));
    expect(keyId(key('srv', 22))).not.toBe(keyId(key('srv', 22, 'rdp')));
    expect(keyId(key('srv', 22))).not.toBe(keyId(key('srv', 22, 'ssh', 'SHA256:other')));
    expect(keyId(key('srv', 22))).not.toBe(keyId({ ...key('srv', 22), via: 'gw:22' }));
  });
  it('searches by address with port, algorithm and fingerprint', () => {
    expect(filterKeys(keys, '')).toEqual(keys);
    expect(filterKeys(keys, ' CORP ').map((k) => k.host)).toEqual(['bastion.corp.example', 'dc01.corp.example']);
    expect(filterKeys(keys, ':2222').map((k) => k.host)).toEqual(['10.0.5.21']);
    expect(filterKeys(keys, 'ed25519')).toHaveLength(2);
    expect(filterKeys(keys, 'xyz').map((k) => k.host)).toEqual(['dc01.corp.example']);
    expect(filterKeys(keys, 'nothing')).toEqual([]);
    expect(filterKeys([...keys, { ...key('10.0.5.21', 22), via: 'gw.client:22' }], 'gw.client')).toHaveLength(1);
  });
  it('the selection does not keep entries that no longer exist', () => {
    const selected = new Set([keyId(keys[0]), keyId(keys[2])]);
    expect([...keepSelected(selected, keys.slice(0, 2))]).toEqual([keyId(keys[0])]);
  });
});
