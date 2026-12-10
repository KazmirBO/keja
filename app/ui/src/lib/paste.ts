// Text pasted into the terminal comes from the clipboard, which can be untrusted (clipboard of a
// remote desktop, a path built from names from the server). xterm wraps the paste in bracketed
// paste markers but does not remove control characters, so `ESC[201~` in the text would end the
// paste early and the rest would reach the shell as if typed on the keyboard.

/** C0 control characters except tab, line feed and carriage return, DEL and C1 (including CSI 0x9b). */
const CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

/** Text to paste without ESC and the other control characters (as in VTE, kitty and iTerm2). */
export function sanitizePaste(text: string): string {
  return text.replace(CONTROL, '');
}

/**
 * Whether the text has a control character (also a line end) that is not visible in the interface.
 */
export function hasControl(text: string): boolean {
  return /[\x00-\x1f\x7f-\x9f]/.test(text);
}
