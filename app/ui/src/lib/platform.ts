// Detecting the system and the browser engine on the interface side. The system is used only for
// texts (path examples), never for decisions about behavior: those belong to the backend. The only
// exception is what the browser itself does differently on Windows (the AltGr key in `vncKeys.ts`).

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
