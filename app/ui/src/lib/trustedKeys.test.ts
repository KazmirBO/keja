import { describe, expect, it } from 'vitest';
import type { TrustedKey } from './api';
import { filterKeys, keepSelected, keyId } from './trustedKeys';

const key = (host: string, port: number, protocol: 'ssh' | 'rdp' = 'ssh', fingerprint = 'SHA256:abc'): TrustedKey => ({
  protocol, host, port, algorithm: protocol === 'ssh' ? 'ssh-ed25519' : 'sha256', fingerprint,
});

describe('lista zaufanych kluczy', () => {
  const keys = [key('bastion.firma.example', 22), key('10.0.5.21', 2222), key('dc01.firma.example', 3389, 'rdp', 'SHA256:XYZ')];

  it('identyfikator rozróżnia port, protokół i odcisk, ale nie wielkość liter hosta', () => {
    expect(keyId(key('srv', 22))).toBe(keyId(key('SRV', 22)));
    expect(keyId(key('srv', 22))).not.toBe(keyId(key('srv', 2222)));
    expect(keyId(key('srv', 22))).not.toBe(keyId(key('srv', 22, 'rdp')));
    expect(keyId(key('srv', 22))).not.toBe(keyId(key('srv', 22, 'ssh', 'SHA256:inny')));
  });
  it('szuka po adresie z portem, algorytmie i odcisku', () => {
    expect(filterKeys(keys, '')).toEqual(keys);
    expect(filterKeys(keys, ' FIRMA ').map((k) => k.host)).toEqual(['bastion.firma.example', 'dc01.firma.example']);
    expect(filterKeys(keys, ':2222').map((k) => k.host)).toEqual(['10.0.5.21']);
    expect(filterKeys(keys, 'ed25519')).toHaveLength(2);
    expect(filterKeys(keys, 'xyz').map((k) => k.host)).toEqual(['dc01.firma.example']);
    expect(filterKeys(keys, 'brak')).toEqual([]);
  });
  it('zaznaczenie nie trzyma wpisów, których już nie ma', () => {
    const selected = new Set([keyId(keys[0]), keyId(keys[2])]);
    expect([...keepSelected(selected, keys.slice(0, 2))]).toEqual([keyId(keys[0])]);
  });
});
