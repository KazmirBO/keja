import { describe, expect, it } from 'vitest';
import { redact, type Known } from './redact';

const none: Known = { hosts: [], addresses: [], users: [], folders: [] };

describe('redact', () => {
  it('replaces addresses, paths, logins and fingerprints', () => {
    const line = 'SSH: 10.0.0.5:22 [a1b2]: user jan; key C:\\Users\\Jan Nowak\\.ssh\\id fingerprint SHA256:abc+/Zz via admin@gw.example.com and fe80::1%eth0';
    const out = redact(line, none);
    for (const secret of ['10.0.0.5', 'jan', 'Jan', 'Nowak', 'id ', 'abc+', 'admin', 'example', 'fe80']) {
      expect(out, secret).not.toContain(secret);
    }
    expect(out).toContain('[a1b2]');
    expect(out).toContain(':22');
  });

  it('covers Unix, network and quoted paths with spaces', () => {
    const out = redact('from the file /home/jan/my keys/id_rsa "\\\\nas\\share one\\hosts.mrm" (~/.ssh/config)', none);
    expect(out).toContain('from the file <path-2> "<path-1>" (<path-3>');
    expect(out).not.toMatch(/jan|keys|nas|share|config/);
  });

  it('gives the same value the same marker', () => {
    const out = redact('10.0.0.5 up\n10.0.0.6 up\n10.0.0.5 down', none);
    expect(out).toBe('<address-1> up\n<address-2> up\n<address-1> down');
  });

  it('uses the names from the file, the longest first and only whole words', () => {
    const known: Known = { hosts: ['db', 'db-backup', 'Żuraw 1'], addresses: ['intranet'], users: ['ops'], folders: ['Acme'] };
    expect(redact('db-backup db DB dbus żuraw 1 intranet ops stops Acme', known)).toBe(
      '<host-1> <host-2> <host-2> dbus <host-3> <address-1> <user-1> stops <folder-1>',
    );
  });

  it('leaves times, counts and versions', () => {
    const line = '12:34:56  RDP: 1920x1080, 60 frames, version 0.2.2-rc9, code 0x4';
    expect(redact(line, none)).toBe(line);
  });
});
