import type { Protocol } from './api';
import { t } from './i18n/index.svelte';

export type HostTab = 'general' | 'login' | 'connection' | 'terminal' | 'redirects';

// Etykiety jako gettery, żeby zmiana języka była widoczna bez ponownego ładowania modułu.
export const TAB_LABELS: Record<HostTab, string> = {
  get general() { return t('hosts.tab.general'); },
  get login() { return t('hosts.tab.login'); },
  get connection() { return t('hosts.tab.connection'); },
  get terminal() { return t('hosts.tab.terminal'); },
  get redirects() { return t('hosts.tab.redirects'); },
};

/** ssh: general, login, connection, terminal; rdp: general, login, connection, redirects; null (katalog): wszystkie. */
export function visibleTabs(protocol: Protocol | null): HostTab[] {
  if (protocol === 'ssh') return ['general', 'login', 'connection', 'terminal'];
  if (protocol === 'rdp') return ['general', 'login', 'connection', 'redirects'];
  return ['general', 'login', 'connection', 'terminal', 'redirects'];
}

// Komunikaty backendu przychodzą w języku interfejsu, więc reguły mają oba warianty. Zawierają nazwy
// hosta albo bastionu, więc dopasowanie idzie po początku tekstu (reguły `exact`), a podciąg wolno
// sprawdzać tylko w stałych fragmentach bez danych użytkownika.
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
];

/** Zakładka pola, którego dotyczy błąd zapisu; null, gdy nie da się jej wskazać. */
export function errorTab(message: string): HostTab | null {
  for (const [tab, parts] of RULES) {
    if (parts.some((p) => message.startsWith(p))) return tab;
  }
  return null;
}
