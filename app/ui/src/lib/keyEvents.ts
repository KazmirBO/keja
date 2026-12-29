// Keys that the web view reports incompletely on some systems. The sessions (RDP and VNC) keep a key
// pressed on the remote side until its release, so an event that never comes would leave it there.
import type { System } from './platform';

const MODIFIER = /^(Shift|Control|Alt|Meta)(Left|Right)$/;

export const isModifier = (code: string): boolean => MODIFIER.test(code);

/**
 * Whether the event stands for a press and a release at once. macOS gives no release of a key
 * pressed together with Cmd, and Caps Lock has one event there for each switch: a press when it goes
 * on, a release when it goes off. Windows reports only the release of PrintScreen (`pressed`:
 * whether its press came after all).
 */
export function isTap(e: { code: string; metaKey?: boolean }, down: boolean, system: System, pressed: boolean): boolean {
  if (system === 'mac') return e.code === 'CapsLock' || (down && !!e.metaKey && !isModifier(e.code));
  return system === 'windows' && e.code === 'PrintScreen' && !down && !pressed;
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
