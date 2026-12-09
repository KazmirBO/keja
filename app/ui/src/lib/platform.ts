// Rozpoznanie systemu po stronie interfejsu. Służy tylko do tekstów (przykłady ścieżek), nigdy do
// decyzji o działaniu: te należą do backendu.

/** Czy interfejs działa na Windows (WebView2 podaje system w nazwie przeglądarki). */
export function isWindows(userAgent: string = typeof navigator === 'undefined' ? '' : navigator.userAgent): boolean {
  return /\bWindows\b/i.test(userAgent);
}
