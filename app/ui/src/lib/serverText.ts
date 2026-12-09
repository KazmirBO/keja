import { displayName } from './remoteTree';

/**
 * Tekst od serwera (pytanie przy logowaniu) do pokazania w oknie: podzielony na wiersze, ze znakami
 * sterującymi i znakami kierunku tekstu w widocznym zapisie (`displayName`), bez pustych wierszy.
 * Serwer nie może więc ukryć części pytania ani odwrócić jego treści.
 */
export function serverLines(text: string): string[] {
  return text
    .split(/\r\n|\r|\n/)
    .map((line) => displayName(line).trim())
    .filter((line) => line !== '');
}

/** Etykieta pola pytania serwera w jednym wierszu; pusta daje `fallback`. */
export function fieldLabel(prompt: string, fallback: string): string {
  return serverLines(prompt).join(' ') || fallback;
}
