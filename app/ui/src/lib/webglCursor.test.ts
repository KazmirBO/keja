import type { WebglAddon } from '@xterm/addon-webgl';
import code from '../../node_modules/@xterm/addon-webgl/lib/addon-webgl.mjs?raw';
import { describe, expect, it, vi } from 'vitest';
import { stopCursorBlink } from './webglCursor';

describe('stopCursorBlink', () => {
  it('disposes of the cursor timer of the renderer', () => {
    const dispose = vi.fn();
    stopCursorBlink({ _renderer: { _cursorBlinkStateManager: { dispose } } } as unknown as WebglAddon);
    expect(dispose).toHaveBeenCalledOnce();
  });

  it('does nothing for an addon that has not started or has other fields', () => {
    expect(() => stopCursorBlink({} as WebglAddon)).not.toThrow();
    expect(() => stopCursorBlink({ _renderer: {} } as unknown as WebglAddon)).not.toThrow();
  });

  it('uses the names of the installed addon', () => {
    expect(code).toMatch(/this\._renderer=/);
    expect(code).toMatch(/this\._cursorBlinkStateManager=/);
  });
});
