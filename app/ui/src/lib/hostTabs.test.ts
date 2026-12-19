import { describe, expect, it } from 'vitest';
import { errorTab, visibleTabs } from './hostTabs';

describe('visibleTabs', () => {
  it('hides tabs by protocol', () => {
    expect(visibleTabs('ssh')).toEqual(['general', 'login', 'connection', 'terminal', 'forwards']);
    expect(visibleTabs('rdp')).toEqual(['general', 'login', 'connection', 'redirects']);
    expect(visibleTabs('ftp')).toEqual(['general', 'login', 'connection']);
    expect(visibleTabs('vnc')).toEqual(['general', 'login', 'connection']);
    expect(visibleTabs(null)).toEqual(['general', 'login', 'connection', 'terminal', 'redirects']);
  });
});

describe('errorTab', () => {
  it('points at the tab of the error for Polish messages', () => {
    expect(errorTab('Nazwa i adres hosta są wymagane.')).toBe('general');
    expect(errorTab('Nazwa katalogu nie może być pusta.')).toBe('general');
    expect(errorTab('przeniesienie utworzyłoby cykl katalogów')).toBe('general');
    expect(errorTab('KEY_PASSPHRASE: potrzebne hasło')).toBe('login');
    expect(errorTab('Ścieżka klucza jest niepoprawna.')).toBe('login');
    expect(errorTab('Zmiana psuje łańcuch bastionów: x')).toBe('connection');
    expect(errorTab('cykl w łańcuchu bastionów')).toBe('connection');
    expect(errorTab('cycle in the bastion chain')).toBe('connection');
    expect(errorTab('a bastion must be an SSH host')).toBe('connection');
    expect(errorTab('the move would create a folder cycle')).toBe('general');
    expect(errorTab('bastion musi być hostem SSH')).toBe('connection');
    expect(errorTab('Typ terminala może mieć')).toBe('terminal');
    expect(errorTab('Rozmiar czcionki terminala musi być liczbą od 9 do 32.')).toBe('terminal');
    expect(errorTab('Polecenie po zalogowaniu może mieć')).toBe('terminal');
    expect(errorTab('przekierowanie 2: port musi być z zakresu 1-65535')).toBe('forwards');
    expect(errorTab('przekierowania portów: najwyżej 16 na host')).toBe('forwards');
  });
  it('points at the tab of the error for English messages', () => {
    expect(errorTab('Host name and address are required.')).toBe('general');
    expect(errorTab('The folder name cannot be empty.')).toBe('general');
    expect(errorTab('The key path must be absolute or start with ~/.')).toBe('login');
    expect(errorTab('The change breaks the bastion chain of host db: cycle in the bastion chain.')).toBe('connection');
    expect(errorTab('The terminal type can have at most 64 characters')).toBe('terminal');
    expect(errorTab('The terminal font size must be a number from 9 to 32.')).toBe('terminal');
    expect(errorTab('The command after login can have at most 1024 characters')).toBe('terminal');
    expect(errorTab('port forward 1: the target address and port are required')).toBe('forwards');
  });
  it('a host name in the message does not change the tab', () => {
    expect(errorTab('Zmiana psuje łańcuch bastionów hosta Nazwa-jump: x.')).toBe('connection');
  });
  it('returns null for an unknown error', () => {
    expect(errorTab('Something else')).toBeNull();
  });
});
