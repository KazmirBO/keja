// Detecting the system and the browser engine on the interface side. The system is used only for
// texts (path examples), never for decisions about behavior: those belong to the backend. The only
// exception is the keyboard, which the browser itself reports differently on each system
// (`vncKeys.ts`, `keyEvents.ts`).

/** Whether the interface runs on Windows (WebView2 gives the system in the browser name). */
export function isWindows(userAgent: string = typeof navigator === 'undefined' ? '' : navigator.userAgent): boolean {
  return /\bWindows\b/i.test(userAgent);
}

/** Whether the interface runs on macOS. */
export function isMac(userAgent: string = typeof navigator === 'undefined' ? '' : navigator.userAgent): boolean {
  return /\bMacintosh\b/i.test(userAgent);
}

/** Whether the engine is Chromium (WebView2), not WebKit (Linux, macOS). */
export function isChromium(userAgent: string = typeof navigator === 'undefined' ? '' : navigator.userAgent): boolean {
  return /\bChrome\//.test(userAgent);
}

/** Systems with differences in the events of the keyboard. */
export type System = 'windows' | 'mac' | 'other';

export function system(userAgent?: string): System {
  return isWindows(userAgent) ? 'windows' : isMac(userAgent) ? 'mac' : 'other';
}
