import { describe, expect, it } from 'vitest';
import { ACTIONS, allowedWithModal, binding, comboFromEvent, findConflict, matchAction, validCombo, OFF, REQUIRED_ACTIONS, tabNumber, matchAppAction } from './shortcuts';
import { defaultSettings, type Settings } from './api';

const ev = (code: string, mods: Partial<Record<'ctrlKey' | 'metaKey' | 'altKey' | 'shiftKey', boolean>> = {}) => ({
  ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, code, ...mods,
});
const settings = (shortcuts: Record<string, string>): Settings => ({
  ...defaultSettings(), theme: 'dark', shortcuts,
});

describe('comboFromEvent', () => {
  it('buduje kanoniczną kombinację', () => {
    expect(comboFromEvent(ev('KeyK', { ctrlKey: true }))).toBe('Ctrl+K');
    expect(comboFromEvent(ev('KeyW', { ctrlKey: true, shiftKey: true }))).toBe('Ctrl+Shift+W');
    expect(comboFromEvent(ev('Comma', { ctrlKey: true }))).toBe('Ctrl+,');
    expect(comboFromEvent(ev('Digit1', { altKey: true }))).toBe('Alt+1');
    expect(comboFromEvent(ev('PageDown', { ctrlKey: true }))).toBe('Ctrl+PageDown');
  });
  it('sam modyfikator nie jest kombinacją', () => {
    expect(comboFromEvent(ev('ControlLeft', { ctrlKey: true }))).toBeNull();
    expect(comboFromEvent(ev('ShiftRight', { shiftKey: true }))).toBeNull();
  });
});

describe('validCombo', () => {
  it('wymaga modyfikatora innego niż Shift', () => {
    expect(validCombo('Ctrl+K')).toBe(true);
    expect(validCombo('Alt+Shift+X')).toBe(true);
    expect(validCombo('Shift+K')).toBe(false);
    expect(validCombo('K')).toBe(false);
    expect(validCombo('F5')).toBe(true);
  });
  it('odrzuca Ctrl+Alt, które na Windows jest AltGr', () => {
    expect(validCombo('Ctrl+Alt+L')).toBe(false);
    expect(validCombo('Ctrl+Alt+Shift+L')).toBe(false);
    expect(validCombo('Ctrl+Alt+Meta+L')).toBe(true);
    expect(validCombo('Alt+L')).toBe(true);
  });
});

describe('bindings', () => {
  it('używa domyślnych i nadpisanych', () => {
    expect(binding(settings({}), 'quick_connect')).toBe('Ctrl+Shift+K');
    expect(binding(settings({ quick_connect: 'Ctrl+P' }), 'quick_connect')).toBe('Ctrl+P');
    expect(binding(settings({ quick_connect: '' }), 'quick_connect')).toBe('Ctrl+Shift+K');
  });
  it('rozpoznaje akcję i konflikty', () => {
    const s = settings({ lock: 'Alt+Shift+L' });
    expect(matchAction(s, ev('KeyL', { altKey: true, shiftKey: true }))).toBe('lock');
    expect(matchAction(s, ev('KeyL', { ctrlKey: true, shiftKey: true }))).toBeNull();
    expect(findConflict(s, 'lock', 'Ctrl+Shift+K')).toBe('quick_connect');
    expect(findConflict(s, 'lock', 'Alt+Shift+L')).toBeNull();
  });
  it('AltGr nie uruchamia skrótu, nawet zapisanego wcześniej jako Ctrl+Alt', () => {
    const s = settings({ lock: 'Ctrl+Alt+L' });
    const altGr = { ...ev('KeyL', { ctrlKey: true, altKey: true }), getModifierState: (k: string) => k === 'AltGraph' };
    expect(matchAction(s, altGr)).toBeNull();
    expect(matchAction(s, ev('KeyL', { ctrlKey: true, altKey: true }))).toBe('lock');
  });
  it('przy otwartym oknie działa tylko blokada pliku', () => {
    expect(allowedWithModal('lock')).toBe(true);
    for (const a of ACTIONS.filter((x) => x.id !== 'lock')) expect(allowedWithModal(a.id), a.id).toBe(false);
  });
  it('domyślne skróty są unikalne i poprawne', () => {
    const withDefault = ACTIONS.filter((a) => a.default);
    const seen = new Set(withDefault.map((a) => a.default));
    expect(seen.size).toBe(withDefault.length);
    for (const a of withDefault) expect(validCombo(a.default), a.id).toBe(true);
  });
  it('akcja bez skrótu domyślnego działa dopiero po przypisaniu', () => {
    expect(binding(settings({}), 'duplicate_tab')).toBe('');
    expect(matchAction(settings({}), ev('KeyD', { ctrlKey: true, shiftKey: true }))).toBeNull();
    const s = settings({ duplicate_tab: 'Ctrl+Shift+D', tab_3: 'Alt+3' });
    expect(matchAction(s, ev('KeyD', { ctrlKey: true, shiftKey: true }))).toBe('duplicate_tab');
    expect(matchAction(s, ev('Digit3', { altKey: true }))).toBe('tab_3');
    expect(tabNumber('tab_3')).toBe(3);
    expect(tabNumber('next_tab')).toBeNull();
  });
  it('wyłączony skrót nie działa i nie koliduje, a zwalniania klawiszy nie da się wyłączyć', () => {
    const s = settings({ quick_connect: OFF, release_keys: OFF });
    expect(binding(s, 'quick_connect')).toBe('');
    expect(matchAction(s, ev('KeyK', { ctrlKey: true, shiftKey: true }))).toBeNull();
    expect(findConflict(s, 'lock', 'Ctrl+Shift+K')).toBeNull();
    expect(binding(s, 'release_keys')).toBe('Ctrl+Shift+F12');
    expect(REQUIRED_ACTIONS.has('release_keys')).toBe(true);
  });
  it('kopiowanie w terminalu jest akcją kontekstową', () => {
    const copy = ev('KeyC', { ctrlKey: true, shiftKey: true });
    expect(matchAction(settings({}), copy)).toBe('copy_terminal');
    expect(matchAppAction(settings({}), copy)).toBeNull();
  });
  it('domyślne skróty nie zabierają klawiszy sterujących powłoki', () => {
    // Ctrl+litera trafia do zdalnej powłoki (np. Ctrl+K w bashu i nano), więc nie może być domyślnym skrótem.
    for (const a of ACTIONS) expect(a.default, a.id).not.toMatch(/^Ctrl\+[A-Z]$/);
    expect(matchAction(settings({}), ev('KeyK', { ctrlKey: true }))).toBeNull();
    expect(matchAction(settings({}), ev('KeyK', { ctrlKey: true, shiftKey: true }))).toBe('quick_connect');
  });
  it('szukanie w terminalu nie ma skrótu domyślnego, a po przypisaniu jest zwykłą akcją aplikacji', () => {
    expect(binding(settings({}), 'find_terminal')).toBe('');
    const s = settings({ find_terminal: 'Ctrl+Shift+F' });
    const find = ev('KeyF', { ctrlKey: true, shiftKey: true });
    expect(matchAction(settings({}), find)).toBeNull();
    // Terminal oddaje kombinację aplikacji (`matchAppAction`), więc nie trafia ona do powłoki.
    expect(matchAppAction(s, find)).toBe('find_terminal');
    expect(allowedWithModal('find_terminal')).toBe(false);
  });
  it('akcje podziału ekranu nie mają skrótów domyślnych i nie działają przy oknie modalnym', () => {
    // Każdy przypisany klawisz przestaje docierać do zdalnej powłoki, więc decyduje użytkownik.
    for (const id of ['split_right', 'split_down', 'next_pane', 'prev_pane', 'zoom_pane', 'end_split']) {
      expect(ACTIONS.find((a) => a.id === id)?.default, id).toBe('');
      expect(binding(settings({}), id), id).toBe('');
      expect(allowedWithModal(id), id).toBe(false);
    }
  });
});
