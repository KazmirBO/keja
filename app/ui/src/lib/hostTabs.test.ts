import { describe, expect, it } from 'vitest';
import { errorTab, formContents, numberFieldError, visibleTabs } from './hostTabs';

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
    expect(errorTab('Port musi być liczbą od 1 do 65535.')).toBe('connection');
    expect(errorTab('Port konsoli CLI musi być liczbą od 1 do 65535.')).toBe('connection');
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
    expect(errorTab('The port must be a number from 1 to 65535.')).toBe('connection');
    expect(errorTab('The CLI console port must be a number from 1 to 65535.')).toBe('connection');
  });
  it('a host name in the message does not change the tab', () => {
    expect(errorTab('Zmiana psuje łańcuch bastionów hosta Nazwa-jump: x.')).toBe('connection');
  });
  it('returns null for an unknown error', () => {
    expect(errorTab('Something else')).toBeNull();
  });
});

describe('numberFieldError', () => {
  const input = (id: string, valid = false) => ({ id, validity: { valid } });

  it('accepts a form whose number fields are right', () => {
    expect(numberFieldError([input('f-port', true), input('fwd-port-0', true)])).toBeNull();
    expect(numberFieldError([])).toBeNull();
  });

  it('names the first wrong field and the tab it is in', () => {
    const cases = [
      ['f-port', 'connection', 'The port must be a number from 1 to 65535.'],
      ['f-cli-port', 'connection', 'The CLI console port must be a number from 1 to 65535.'],
      ['f-font', 'terminal', 'Terminal font size must be a number from 9 to 32.'],
      ['fwd-port-0', 'forwards', 'port forward 1: the port must be between 1 and 65535'],
      ['fwd-hport-2', 'forwards', 'port forward 3: the port must be between 1 and 65535'],
    ] as const;
    for (const [id, tab, message] of cases) {
      const field = input(id);
      expect(numberFieldError([input('f-port', true), field, input('f-font')])).toEqual({ field, tab, message });
    }
  });
});

describe('formContents', () => {
  it('a field emptied again is no change', () => {
    expect(formContents(['a', { username: '', port: null }])).toBe(formContents(['a', { username: null, port: null }]));
    expect(formContents(['a', { username: 'root' }])).not.toBe(formContents(['a', { username: null }]));
    expect(formContents([[{ port: 0 }]])).not.toBe(formContents([[{ port: null }]]));
  });
});
