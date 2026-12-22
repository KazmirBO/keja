import { describe, expect, it } from 'vitest';
import { describeForward, failedCount, forwardWarning, isLoopbackBind, newForward, statusText } from './forwards';
import { setLanguage } from './i18n/index.svelte';

describe('forwards', () => {
  it('describes every kind like the ssh options', () => {
    expect(describeForward({ kind: 'local', bind: '127.0.0.1', port: 8080, host: 'db', host_port: 5432, enabled: true }))
      .toBe('L 127.0.0.1:8080 → db:5432');
    expect(describeForward({ kind: 'remote', bind: '', port: 9000, host: 'localhost', host_port: 3000, enabled: true }))
      .toBe('R 127.0.0.1:9000 → localhost:3000');
    expect(describeForward({ kind: 'dynamic', bind: '::1', port: 1080, enabled: true })).toBe('D [::1]:1080 (SOCKS5)');
  });
  it('starts new entries with the usual values', () => {
    expect(newForward('dynamic').port).toBe(1080);
    expect(newForward('remote').host).toBe('localhost');
    expect(newForward().enabled).toBe(true);
  });
  it('gives the state of a running forward', () => {
    setLanguage('en');
    const f = newForward();
    const ok = { forward: f, listening: 8080, error: null, waiting: false };
    const bad = { forward: f, listening: null, error: 'address in use', waiting: false };
    expect(statusText(ok)).toBe('listening on port 8080');
    expect(statusText(bad)).toBe('address in use');
    expect(failedCount([ok, bad])).toBe(1);
    expect(statusText({ ...ok, forward: { ...f, bind: '0.0.0.0' } })).toContain('reachable from other computers');
    expect(statusText({ ...bad, error: null, waiting: true })).toContain('nobody allowed it');
  });
  it('recognizes a loopback address like the backend', () => {
    for (const a of ['', ' localhost ', '127.0.0.1', '127.9.9.9', '::1', '[::1]', '0:0:0:0:0:0:0:1', '::ffff:127.0.0.1']) {
      expect(isLoopbackBind(a), a).toBe(true);
    }
    for (const a of ['0.0.0.0', '::', '10.0.0.5', 'fe80::1', '2001:db8::1', '1127.0.0.1']) expect(isLoopbackBind(a), a).toBe(false);
  });
  it('warns about a port open to others, most strongly about a proxy', () => {
    setLanguage('en');
    expect(forwardWarning(newForward('dynamic'))).toBeNull();
    expect(forwardWarning({ ...newForward('dynamic'), bind: '0.0.0.0' })).toContain('without a password');
    expect(forwardWarning({ ...newForward('local'), bind: '::' })).toContain('Other computers');
    expect(forwardWarning({ ...newForward('remote'), bind: '0.0.0.0' })).toContain('through this computer');
  });
});
