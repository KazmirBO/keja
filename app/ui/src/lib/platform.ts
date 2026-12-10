// Detecting the system on the interface side. Used only for texts (path examples), never for
// decisions about behavior: those belong to the backend.

/** Whether the interface runs on Windows (WebView2 gives the system in the browser name). */
export function isWindows(userAgent: string = typeof navigator === 'undefined' ? '' : navigator.userAgent): boolean {
  return /\bWindows\b/i.test(userAgent);
}
