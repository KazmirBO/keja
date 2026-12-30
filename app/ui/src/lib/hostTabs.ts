import type { Protocol } from './api';
import { t } from './i18n/index.svelte';

export type HostTab = 'general' | 'login' | 'connection' | 'terminal' | 'redirects' | 'forwards';

// Labels as getters, so that a language change is visible without reloading the module.
export const TAB_LABELS: Record<HostTab, string> = {
  get general() { return t('hosts.tab.general'); },
  get login() { return t('hosts.tab.login'); },
  get connection() { return t('hosts.tab.connection'); },
  get terminal() { return t('hosts.tab.terminal'); },
  get redirects() { return t('hosts.tab.redirects'); },
  get forwards() { return t('hosts.tab.forwards'); },
};

/** ssh: general, login, connection, terminal, forwards; rdp: general, login, connection,
 *  redirects; ftp and vnc: general, login, connection; null (folder): all inherited ones (forwards
 *  belong to a host). */
export function visibleTabs(protocol: Protocol | null): HostTab[] {
  if (protocol === 'ssh') return ['general', 'login', 'connection', 'terminal', 'forwards'];
  if (protocol === 'rdp') return ['general', 'login', 'connection', 'redirects'];
  if (protocol === 'ftp' || protocol === 'vnc') return ['general', 'login', 'connection'];
  return ['general', 'login', 'connection', 'terminal', 'redirects'];
}

// Backend messages arrive in the interface language, so the rules have both variants. They contain
// host or bastion names, so matching goes by the start of the text (`exact` rules), and a substring
// may only be checked in fixed fragments without user data.
const RULES: [HostTab, string[]][] = [
  ['connection', [
    'The change breaks the bastion chain', 'Zmiana psuje łańcuch bastionów',
    'cycle in the bastion chain', 'cykl w łańcuchu bastionów',
    'a bastion must be', 'bastion musi być',
    'The port must', 'Port musi',
    'The CLI console port', 'Port konsoli CLI',
  ]],
  ['general', [
    'Host name and address', 'Nazwa i adres hosta',
    'The folder name', 'Nazwa katalogu',
    'the move would create a folder cycle', 'przeniesienie utworzyłoby cykl katalogów',
  ]],
  ['login', ['KEY_', 'The key path', 'Ścieżka klucza']],
  ['terminal', [
    'The terminal type', 'Typ terminala',
    'The terminal font size', 'Rozmiar czcionki terminala',
    'The command after login', 'Polecenie po zalogowaniu',
  ]],
  ['forwards', ['port forward', 'przekierowani']],
];

/** Tab of the field the save error concerns; null when it cannot be determined. */
export function errorTab(message: string): HostTab | null {
  for (const [tab, parts] of RULES) {
    if (parts.some((p) => message.startsWith(p))) return tab;
  }
  return null;
}

/** What the check of a number field reads from its `<input>`. */
export interface NumberField { id: string; validity: { valid: boolean } }

/**
 * First number field of the form whose text the browser refuses: out of range, a fraction or not a
 * number (its value is then empty, which would pass as "inherit"). The forms have `novalidate`, so
 * nothing else checks that. The messages are the ones of the backend.
 */
export function numberFieldError<F extends NumberField>(fields: Iterable<F>): { field: F; tab: HostTab; message: string } | null {
  for (const field of fields) {
    if (field.validity.valid) continue;
    const forward = /^fwd-h?port-(\d+)$/.exec(field.id);
    if (forward) return { field, tab: 'forwards', message: t('hosts.validation.forward_port', { n: Number(forward[1]) + 1 }) };
    if (field.id === 'f-font') return { field, tab: 'terminal', message: t('hosts.validation.font_size') };
    return { field, tab: 'connection', message: t(field.id === 'f-cli-port' ? 'hosts.validation.cli_port' : 'hosts.validation.port') };
  }
  return null;
}

/** Contents of a form as text, to tell whether anything changed. An emptied field is `''` while one
 *  never touched is `null`; both mean no value. */
export function formContents(values: unknown[]): string {
  return JSON.stringify(values, (_key, v: unknown) => (v === '' ? null : v));
}
