// Keys that the web view reports incompletely on some systems. The sessions (RDP and VNC) keep a key
// pressed on the remote side until its release, so an event that never comes would leave it there.
import type { System } from './platform';

// WebKitGTK calls the Windows key "OSLeft" and "OSRight", the other engines "MetaLeft" and "MetaRight".
const MODIFIER = /^(Shift|Control|Alt|Meta|OS)(Left|Right)$/;

export const isModifier = (code: string): boolean => MODIFIER.test(code);

/**
 * Whether the key belongs to this computer alone. Windows takes a picture of its own screen on
 * PrintScreen and tells the window only about the release. Sent to the remote desktop as well, the
 * key would open the tool for screenshots there, or put the remote picture in the shared clipboard
 * in place of the local one. With the keys captured the hook sends it and nothing comes here.
 *
 * On Linux the desktop opens its menu on the Windows key while the window still gets it, so without the
 * capture (`captured`) the menu of the remote desktop would open as well.
 */
export const isLocalKey = (code: string, system: System, captured = false): boolean =>
  (system === 'windows' && code === 'PrintScreen') || (!captured && code.startsWith('OS'));

/**
 * Whether the event stands for a press and a release at once. macOS gives no release of a key
 * pressed together with Cmd, and Caps Lock has one event there for each switch: a press when it goes
 * on, a release when it goes off.
 */
export function isTap(e: { code: string; metaKey?: boolean }, down: boolean, system: System): boolean {
  return system === 'mac' && (e.code === 'CapsLock' || (down && !!e.metaKey && !isModifier(e.code)));
}

/**
 * Pressed keys that are released together with this one, because their own release does not come:
 * on Windows the first of two Shifts let go while the other one was held, on macOS a key pressed
 * before Cmd and let go before it.
 */
export function lostReleases(e: { code: string; shiftKey?: boolean }, down: boolean, system: System, pressed: Iterable<string>): string[] {
  if (down) return [];
  const others = [...pressed].filter((code) => code !== e.code);
  if (system === 'windows' && e.code.startsWith('Shift') && e.shiftKey === false) return others.filter((code) => code.startsWith('Shift'));
  if (system === 'mac' && e.code.startsWith('Meta')) return others.filter((code) => !isModifier(code));
  return [];
}
