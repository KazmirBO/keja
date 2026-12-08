import type { Settings } from './api';
import { t } from './i18n/index.svelte';
import { SCANCODES } from './scancodes';

/** `default` pusty oznacza akcję bez skrótu domyślnego: działa dopiero po przypisaniu kombinacji. */
export interface ActionDef { id: string; label: string; default: string }

/** Wartość zapisana dla akcji, której skrót użytkownik wyłączył (pusta wartość oznacza "domyślny"). */
export const OFF = 'off';

/** Skróty domyślne nie mogą być samym Ctrl+litera: terminal i sesja RDP oddają aplikacji każdy klawisz
 * pasujący do skrótu, a Ctrl+litera to klawisze sterujące powłoki (Ctrl+K wycina linię w bashu i nano).
 * Z tego samego powodu nowe akcje nie dostają skrótów domyślnych: każdy przypisany skrót przestaje
 * docierać do zdalnej powłoki i pulpitu, więc o tym decyduje użytkownik. */
export const ACTIONS: ActionDef[] = [
  { id: 'quick_connect', get label() { return t('settings.action.quick_connect'); }, default: 'Ctrl+Shift+K' },
  { id: 'close_tab', get label() { return t('settings.action.close_tab'); }, default: 'Ctrl+Shift+W' },
  { id: 'new_host', get label() { return t('settings.action.new_host'); }, default: 'Ctrl+Shift+N' },
  { id: 'next_tab', get label() { return t('settings.action.next_tab'); }, default: 'Ctrl+PageDown' },
  { id: 'prev_tab', get label() { return t('settings.action.prev_tab'); }, default: 'Ctrl+PageUp' },
  { id: 'lock', get label() { return t('settings.action.lock'); }, default: 'Ctrl+Shift+L' },
  { id: 'settings', get label() { return t('settings.action.settings'); }, default: 'Ctrl+,' },
  // Działa tylko w sesji RDP w trybie przechwytywania klawiszy (patrz `rdpKeys.ts`); poza nim nic nie robi.
  { id: 'release_keys', get label() { return t('settings.action.release_keys'); }, default: 'Ctrl+Shift+F12' },
  // Działa tylko w terminalu SSH (samo Ctrl+C przerywa polecenie w powłoce); poza nim nic nie robi.
  { id: 'copy_terminal', get label() { return t('settings.action.copy_terminal'); }, default: 'Ctrl+Shift+C' },
  { id: 'reconnect_tab', get label() { return t('settings.action.reconnect_tab'); }, default: '' },
  { id: 'duplicate_tab', get label() { return t('settings.action.duplicate_tab'); }, default: '' },
  { id: 'move_tab_left', get label() { return t('settings.action.move_tab_left'); }, default: '' },
  { id: 'move_tab_right', get label() { return t('settings.action.move_tab_right'); }, default: '' },
  { id: 'focus_search', get label() { return t('settings.action.focus_search'); }, default: '' },
  // Działa tylko w aktywnej karcie SSH.
  { id: 'toggle_files', get label() { return t('settings.action.toggle_files'); }, default: '' },
  { id: 'find_terminal', get label() { return t('settings.action.find_terminal'); }, default: '' },
  // Podział ekranu (`split.ts`).
  { id: 'split_right', get label() { return t('settings.action.split_right'); }, default: '' },
  { id: 'split_down', get label() { return t('settings.action.split_down'); }, default: '' },
  { id: 'next_pane', get label() { return t('settings.action.next_pane'); }, default: '' },
  { id: 'prev_pane', get label() { return t('settings.action.prev_pane'); }, default: '' },
  { id: 'zoom_pane', get label() { return t('settings.action.zoom_pane'); }, default: '' },
  { id: 'end_split', get label() { return t('settings.action.end_split'); }, default: '' },
  ...Array.from({ length: 9 }, (_, i) => ({ id: `tab_${i + 1}`, get label() { return t('settings.action.goto_tab', { n: i + 1 }); }, default: '' })),
];

/** Numer karty (od 1) dla akcji `tab_N`; `null` dla pozostałych. */
export function tabNumber(action: string): number | null {
  const m = /^tab_([1-9])$/.exec(action);
  return m ? Number(m[1]) : null;
}

interface KeyLike {
  ctrlKey: boolean; metaKey: boolean; altKey: boolean; shiftKey: boolean; code: string;
  getModifierState?: (key: string) => boolean;
}

const MODIFIER_CODES = /^(Control|Shift|Alt|Meta|OS)(Left|Right)?$/;

export function keyName(code: string): string | null {
  if (MODIFIER_CODES.test(code)) return null;
  if (/^Key[A-Z]$/.test(code)) return code.slice(3);
  if (/^Digit\d$/.test(code)) return code.slice(5);
  const punct: Record<string, string> = { Comma: ',', Period: '.', Slash: '/', Semicolon: ';', Quote: "'", Minus: '-', Equal: '=' };
  return punct[code] ?? code;
}

/** Kombinacja w postaci kanonicznej, np. "Ctrl+Shift+W"; `null`, gdy naciśnięto sam modyfikator. */
export function comboFromEvent(e: KeyLike): string | null {
  const key = keyName(e.code);
  if (!key) return null;
  const parts: string[] = [];
  if (e.ctrlKey) parts.push('Ctrl');
  if (e.altKey) parts.push('Alt');
  if (e.shiftKey) parts.push('Shift');
  if (e.metaKey) parts.push('Meta');
  parts.push(key);
  return parts.join('+');
}

/** Skrót musi mieć Ctrl, Alt albo Meta (albo być klawiszem funkcyjnym), inaczej zabrałby zwykłe pisanie.
 * Ctrl+Alt (bez Meta) jest odrzucane, bo na Windows tak wygląda AltGr: na polskiej klawiaturze
 * Ctrl+Alt+L to zwykłe "ł". */
export function validCombo(combo: string): boolean {
  const parts = combo.split('+');
  const key = parts[parts.length - 1];
  const mods = parts.slice(0, -1);
  if (mods.includes('Ctrl') && mods.includes('Alt') && !mods.includes('Meta')) return false;
  return parts.length >= 2 ? mods.some((m) => m === 'Ctrl' || m === 'Alt' || m === 'Meta') : /^F\d{1,2}$/.test(key);
}

/** Akcje kontekstowe: mają znaczenie tylko w określonej sesji (`release_keys` w sesji RDP w trybie
 * przechwytywania, `copy_terminal` w terminalu SSH). Globalna obsługa skrótów ich nie zatrzymuje,
 * więc poza swoim miejscem kombinacja idzie dalej, np. do zdalnego pulpitu. */
export const CONTEXTUAL_ACTIONS: ReadonlySet<string> = new Set(['release_keys', 'copy_terminal']);

/** Akcje, których skrótu nie da się wyłączyć: bez `release_keys` nie byłoby wyjścia klawiaturą z trybu
 * przechwytywania. */
export const REQUIRED_ACTIONS: ReadonlySet<string> = new Set(['release_keys']);

/** Czy kombinacja kończy się klawiszem ze scancode (tylko taką rozpoznaje hak i da się ją wysłać do pulpitu). */
export function hasScancode(combo: string): boolean {
  const key = combo.split('+').pop();
  return !!key && Object.keys(SCANCODES).some((c) => keyName(c) === key);
}

/** Skrót obowiązujący dla akcji; pusty tekst, gdy akcja nie ma skrótu (wyłączony albo bez domyślnego).
 * Zapisana wartość `release_keys` bez scancode (stary plik, ręczna edycja, także wyłączenie) jest
 * ignorowana na rzecz domyślnej: inaczej na Windows nie dałoby się wyjść z trybu klawiaturą. */
export function binding(settings: Settings | undefined, id: string): string {
  const def = ACTIONS.find((a) => a.id === id)!.default;
  const custom = settings?.shortcuts?.[id];
  if (!custom) return def;
  if (id === 'release_keys' && !hasScancode(custom)) return def;
  return custom === OFF ? '' : custom;
}

/** Akcja przypisana do zdarzenia klawiatury albo `null`. */
export function matchAction(settings: Settings | undefined, e: KeyLike): string | null {
  // AltGr wpisuje znaki (ą, ę, ł...), nawet jeśli przeglądarka zgłasza je jako Ctrl+Alt.
  if (e.getModifierState?.('AltGraph')) return null;
  const combo = comboFromEvent(e);
  if (!combo) return null;
  return ACTIONS.find((a) => binding(settings, a.id) === combo)?.id ?? null;
}

/** Jak `matchAction`, ale bez akcji kontekstowych: do globalnej obsługi skrótów i terminala. */
export function matchAppAction(settings: Settings | undefined, e: KeyLike): string | null {
  const a = matchAction(settings, e);
  return a && CONTEXTUAL_ACTIONS.has(a) ? null : a;
}

/** Id innej akcji, która już używa tej kombinacji. */
export function findConflict(settings: Settings | undefined, id: string, combo: string): string | null {
  return ACTIONS.find((a) => a.id !== id && binding(settings, a.id) === combo)?.id ?? null;
}

/** Czy akcja działa, gdy otwarte jest okno modalne. Tylko blokada pliku, bo to akcja bezpieczeństwa.
 * Pozostałe skróty zamieniłyby okno z niezapisanym formularzem albo zmieniły karty schowane pod oknem. */
export function allowedWithModal(action: string): boolean {
  return action === 'lock';
}
