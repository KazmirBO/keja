import type { RdpKeys, ReleaseCombo } from './api';
import { SCANCODES } from './scancodes';
import { CONTEXTUAL_ACTIONS, keyName } from './shortcuts';

/**
 * A shortcut in the form "Ctrl+Shift+F12" into a scancode and modifiers; `null` when the key has no
 * scancode.
 */
export function parseRelease(combo: string): ReleaseCombo | null {
  const parts = combo.split('+');
  const key = parts.pop();
  if (!key) return null;
  const code = Object.keys(SCANCODES).find((c) => keyName(c) === key);
  if (!code) return null;
  const [scancode, extended] = SCANCODES[code];
  return {
    scancode, extended,
    ctrl: parts.includes('Ctrl'), alt: parts.includes('Alt'), shift: parts.includes('Shift'), meta: parts.includes('Meta'),
  };
}

/**
 * Whether the session has key capture mode, before we check focus and the window state. A manual
 * choice (`manual`: `null` means no choice) takes precedence over the setting.
 */
export function grabWanted(setting: RdpKeys, manual: boolean | null, fullscreen: boolean): boolean {
  if (manual !== null) return manual;
  return setting === 'always' || (setting === 'fullscreen' && fullscreen);
}

/** Whether keys should be captured now: mode wanted, session connected, tab active, canvas focused, no modal window. */
export function grabActive(
  wanted: boolean, s: { connected: boolean; tabActive: boolean; focused: boolean; modal: boolean },
): boolean {
  return wanted && s.connected && s.tabActive && s.focused && !s.modal;
}

/**
 * What to do with a key: `app` (an application shortcut stays local), `remote` (goes to the remote
 * session) or `release` (leaving the mode, the key does not go to the session). In capture mode only
 * `release_keys` is told apart, and application shortcuts go to the remote session. Outside the mode
 * `release_keys` means nothing, so the combination goes to the session like any other key.
 */
export function keyRoute(action: string | null, grabbing: boolean): 'app' | 'remote' | 'release' {
  if (grabbing) return action === 'release_keys' ? 'release' : 'remote';
  return action && !CONTEXTUAL_ACTIONS.has(action) ? 'app' : 'remote';
}

/**
 * Queue that runs tasks one after another: the next starts after the previous one ends (also a failed
 * one).
 */
export function createSerialQueue(): <T>(task: () => Promise<T>) => Promise<T> {
  let tail: Promise<unknown> = Promise.resolve();
  return (task) => {
    const run = tail.then(task, task);
    tail = run.catch(() => {});
    return run;
  };
}
