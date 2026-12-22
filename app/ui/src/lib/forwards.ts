// Port forwards saved with an SSH host: new entries, short descriptions and session states.
import type { Forward, ForwardKind, ForwardStatus } from './api';
import { t } from './i18n/index.svelte';

/** Listening address the backend uses when the form leaves it empty. */
export const DEFAULT_BIND = '127.0.0.1';
/** The same limit as `model::forward::MAX_FORWARDS`. */
export const MAX_FORWARDS = 16;

/** A new forward with the usual ports of its kind filled in. */
export function newForward(kind: ForwardKind = 'local'): Forward {
  if (kind === 'dynamic') return { kind, bind: DEFAULT_BIND, port: 1080, host: '', host_port: 0, enabled: true };
  return { kind, bind: DEFAULT_BIND, port: 0, host: kind === 'remote' ? 'localhost' : '', host_port: 0, enabled: true };
}

function endpoint(addr: string, port: number | undefined): string {
  const a = addr.trim() || DEFAULT_BIND;
  return `${a.includes(':') && !a.startsWith('[') ? `[${a}]` : a}:${port ?? 0}`;
}

/** One line in the style of the ssh options: `L 127.0.0.1:8080 → db:5432`, `D 127.0.0.1:1080`. */
export function describeForward(f: Forward): string {
  const from = endpoint(f.bind, f.port);
  if (f.kind === 'dynamic') return `D ${from} (SOCKS5)`;
  return `${f.kind === 'local' ? 'L' : 'R'} ${from} → ${endpoint(f.host ?? '', f.host_port)}`;
}

/** Whether a listening address is reachable only from its own computer (as `model::forward`). */
export function isLoopbackBind(bind: string): boolean {
  const b = bind.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return b === '' || b === 'localhost' || /^(::ffff:)?127(\.\d{1,3}){3}$/.test(b) || /^(0{0,4}:){2,7}0{0,3}1$/.test(b);
}

/** A forward that listens on this computer for other computers as well. */
export function opensToOthers(f: Forward): boolean {
  return f.kind !== 'remote' && !isLoopbackBind(f.bind);
}

/** Warning under a forward in the host form, `null` when it needs none. */
export function forwardWarning(f: Forward): string | null {
  if (isLoopbackBind(f.bind)) return null;
  if (f.kind === 'remote') return t('hosts.forwards.open_remote');
  return f.kind === 'dynamic' ? t('hosts.forwards.open_dynamic') : t('hosts.forwards.open_local');
}

/** Text of a forward's state in a running session. */
export function statusText(s: ForwardStatus): string {
  if (s.waiting) return s.forward.kind === 'remote' ? t('shell.forwards.waiting_remote') : t('shell.forwards.waiting_open');
  if (s.listening !== null && opensToOthers(s.forward)) return t('shell.forwards.listening_open', { port: s.listening });
  if (s.listening !== null) return t('shell.forwards.listening', { port: s.listening });
  return s.error ?? t('shell.forwards.failed');
}

/** Number of forwards that did not start. */
export function failedCount(list: ForwardStatus[]): number {
  return list.filter((s) => s.listening === null).length;
}
