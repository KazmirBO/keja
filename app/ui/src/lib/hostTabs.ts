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
