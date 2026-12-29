import type { Settings } from './api';
import { t } from './i18n/index.svelte';
import { SCANCODES } from './scancodes';

/**
 * An empty `default` means an action without a default shortcut: it works only after a combination
 * is assigned.
 */
export interface ActionDef { id: string; label: string; default: string }

/** Value saved for an action whose shortcut the user turned off (an empty value means "default"). */
export const OFF = 'off';

/** Default shortcuts must not be a bare Ctrl+letter: the terminal and the RDP session hand every key
 * matching a shortcut to the application, and Ctrl+letter are the shell's control keys (Ctrl+K cuts
 * the line in bash and nano). For the same reason new actions get no default shortcuts: every
 * assigned shortcut stops reaching the remote shell and desktop, so the user decides about it. */
export const ACTIONS: ActionDef[] = [
  { id: 'quick_connect', get label() { return t('settings.action.quick_connect'); }, default: 'Ctrl+Shift+K' },
  { id: 'close_tab', get label() { return t('settings.action.close_tab'); }, default: 'Ctrl+Shift+W' },
  { id: 'new_host', get label() { return t('settings.action.new_host'); }, default: 'Ctrl+Shift+N' },
  { id: 'next_tab', get label() { return t('settings.action.next_tab'); }, default: 'Ctrl+PageDown' },
  { id: 'prev_tab', get label() { return t('settings.action.prev_tab'); }, default: 'Ctrl+PageUp' },
  { id: 'lock', get label() { return t('settings.action.lock'); }, default: 'Ctrl+Shift+L' },
  { id: 'settings', get label() { return t('settings.action.settings'); }, default: 'Ctrl+,' },
  // Works only in an RDP session in key capture mode (see `rdpKeys.ts`); does nothing outside it.
  { id: 'release_keys', get label() { return t('settings.action.release_keys'); }, default: 'Ctrl+Shift+F12' },
  // Works only in an SSH terminal (plain Ctrl+C interrupts the command in the shell); does nothing
  // outside it.
  { id: 'copy_terminal', get label() { return t('settings.action.copy_terminal'); }, default: 'Ctrl+Shift+C' },
  { id: 'reconnect_tab', get label() { return t('settings.action.reconnect_tab'); }, default: '' },
  { id: 'duplicate_tab', get label() { return t('settings.action.duplicate_tab'); }, default: '' },
  { id: 'move_tab_left', get label() { return t('settings.action.move_tab_left'); }, default: '' },
  { id: 'move_tab_right', get label() { return t('settings.action.move_tab_right'); }, default: '' },
  { id: 'focus_search', get label() { return t('settings.action.focus_search'); }, default: '' },
  // Works only in an active SSH tab.
  { id: 'toggle_files', get label() { return t('settings.action.toggle_files'); }, default: '' },
  // Works in every session: from the session to its tab and back.
  { id: 'leave_session', get label() { return t('settings.action.leave_session'); }, default: '' },
  { id: 'find_terminal', get label() { return t('settings.action.find_terminal'); }, default: '' },
  { id: 'send_snippet', get label() { return t('settings.action.send_snippet'); }, default: '' },
  // Screen split (`split.ts`).
  { id: 'split_right', get label() { return t('settings.action.split_right'); }, default: '' },
  { id: 'split_down', get label() { return t('settings.action.split_down'); }, default: '' },
  { id: 'next_pane', get label() { return t('settings.action.next_pane'); }, default: '' },
  { id: 'prev_pane', get label() { return t('settings.action.prev_pane'); }, default: '' },
  { id: 'zoom_pane', get label() { return t('settings.action.zoom_pane'); }, default: '' },
  { id: 'end_split', get label() { return t('settings.action.end_split'); }, default: '' },
  ...Array.from({ length: 9 }, (_, i) => ({ id: `tab_${i + 1}`, get label() { return t('settings.action.goto_tab', { n: i + 1 }); }, default: '' })),
];

/** Tab number (from 1) for the `tab_N` actions; `null` for the others. */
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

/** Combination in canonical form, e.g. "Ctrl+Shift+W"; `null` when only a modifier was pressed. */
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

/** A shortcut must have Ctrl, Alt or Meta (or be a function key), otherwise it would take ordinary
 * typing. Ctrl+Alt (without Meta) is rejected, because on Windows that is what AltGr looks like: on a
 * Polish keyboard Ctrl+Alt+L is a plain "ł". */
export function validCombo(combo: string): boolean {
  const parts = combo.split('+');
  const key = parts[parts.length - 1];
  const mods = parts.slice(0, -1);
  if (mods.includes('Ctrl') && mods.includes('Alt') && !mods.includes('Meta')) return false;
  return parts.length >= 2 ? mods.some((m) => m === 'Ctrl' || m === 'Alt' || m === 'Meta') : /^F\d{1,2}$/.test(key);
}

/** Context actions: they have a meaning only in a particular session (`release_keys` in an RDP
 * session in capture mode, `copy_terminal` in an SSH terminal). The global shortcut handler does
 * not stop them, so outside their place the combination goes on, e.g. to the remote desktop. */
export const CONTEXTUAL_ACTIONS: ReadonlySet<string> = new Set(['release_keys', 'copy_terminal']);

/** Actions whose shortcut cannot be turned off: without `release_keys` there would be no way out of
 * capture mode with the keyboard. */
export const REQUIRED_ACTIONS: ReadonlySet<string> = new Set(['release_keys']);

/**
 * Whether the combination ends with a key that has a scancode (only such a one is recognized by the hook and
 * can be sent to the desktop).
 */
export function hasScancode(combo: string): boolean {
  const key = combo.split('+').pop();
  return !!key && Object.keys(SCANCODES).some((c) => keyName(c) === key);
}

/** Shortcut in force for an action; empty text when the action has no shortcut (turned off or
 * without a default). A saved value of `release_keys` without a scancode (old file, manual edit,
 * also turning it off) is ignored in favor of the default: otherwise on Windows there would be no
 * way out of the mode with the keyboard. */
export function binding(settings: Settings | undefined, id: string): string {
  const def = ACTIONS.find((a) => a.id === id)!.default;
  const custom = settings?.shortcuts?.[id];
  if (!custom) return def;
  if (id === 'release_keys' && !hasScancode(custom)) return def;
  return custom === OFF ? '' : custom;
}

/** Action assigned to the keyboard event, or `null`. */
export function matchAction(settings: Settings | undefined, e: KeyLike): string | null {
  // AltGr types characters (Polish letters with diacritics and others), even if the browser reports
  // them as Ctrl+Alt.
  if (e.getModifierState?.('AltGraph')) return null;
  const combo = comboFromEvent(e);
  if (!combo) return null;
  return ACTIONS.find((a) => binding(settings, a.id) === combo)?.id ?? null;
}

/**
 * Like `matchAction`, but without context actions: for the global shortcut handler and the
 * terminal.
 */
export function matchAppAction(settings: Settings | undefined, e: KeyLike): string | null {
  const a = matchAction(settings, e);
  return a && CONTEXTUAL_ACTIONS.has(a) ? null : a;
}

/** Id of another action that already uses this combination. */
export function findConflict(settings: Settings | undefined, id: string, combo: string): string | null {
  return ACTIONS.find((a) => a.id !== id && binding(settings, a.id) === combo)?.id ?? null;
}

/** Whether holding the shortcut repeats the action. Only moving between the tabs and panes and moving a
 * tab: every other action happens once for one press. */
export function repeatable(action: string): boolean {
  return ['next_tab', 'prev_tab', 'move_tab_left', 'move_tab_right', 'next_pane', 'prev_pane'].includes(action);
}

/** Whether the action works while a modal window is open. Only the file lock, because it is a security
 * action. The other shortcuts would replace a window with an unsaved form or change the tabs hidden
 * under the window. */
export function allowedWithModal(action: string): boolean {
  return action === 'lock';
}

/**
 * The page reload keys of the web view (F5, Ctrl+F5, Ctrl+R, Ctrl+Shift+R). In the built program a
 * reload closes every session (`reset_after_reload`), so their default action is cancelled. A key
 * that a terminal or a remote desktop takes for itself still reaches it: only the default action
 * of the window is cancelled.
 */
export function isReloadKey(e: KeyLike): boolean {
  const mods = e.altKey || e.metaKey;
  if (mods) return false;
  if (e.code === 'F5' || e.code === 'BrowserRefresh') return true;
  return e.code === 'KeyR' && e.ctrlKey;
}
