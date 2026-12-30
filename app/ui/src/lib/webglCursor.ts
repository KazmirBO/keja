import type { WebglAddon } from '@xterm/addon-webgl';

/**
 * Stops the cursor blinking of a disposed WebGL renderer. `dispose` of the addon (0.19.0) forgets the
 * timer of the cursor, so a terminal closed with the focus in it keeps an interval of 600 ms, which
 * holds the whole terminal in memory, with its scrollback and WebGL context. The addon has no public
 * way to stop it; without the private field (another version) nothing happens and the test fails.
 */
export function stopCursorBlink(addon: WebglAddon): void {
  const inside = addon as unknown as { _renderer?: { _cursorBlinkStateManager?: { dispose?: () => void } } };
  inside._renderer?._cursorBlinkStateManager?.dispose?.();
}
