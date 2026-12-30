import { describe, expect, it, vi } from 'vitest';
import { createRenderer } from './rdpCanvas';

/** A stand-in WebGL2 context: records the calls that matter, everything else does nothing. */
function fakeGl(opts: { maxTexture?: number; linkOk?: boolean } = {}) {
  const calls: string[] = [];
  const loseContext = vi.fn();
  const gl: Record<string, unknown> = {
    VERTEX_SHADER: 1,
    FRAGMENT_SHADER: 2,
    COMPILE_STATUS: 3,
    LINK_STATUS: 4,
    MAX_TEXTURE_SIZE: 5,
    MAX_VIEWPORT_DIMS: 6,
    NO_ERROR: 0,
    drawingBufferWidth: 100_000,
    drawingBufferHeight: 100_000,
    getParameter: (p: number) =>
      p === 5 ? (opts.maxTexture ?? 16384) : new Int32Array([32768, 32768]),
    getShaderParameter: () => true,
    getProgramParameter: () => opts.linkOk ?? true,
    getExtension: (name: string) => (name === 'WEBGL_lose_context' ? { loseContext } : null),
    getError: () => 0,
    isContextLost: () => false,
    getAttribLocation: () => 0,
    getUniformLocation: () => ({}),
    createShader: () => ({}),
    createProgram: () => ({}),
    createBuffer: () => ({}),
    createTexture: () => ({}),
  };
  const proxy = new Proxy(gl, {
    get(target, key: string) {
      if (key in target) return target[key];
      if (/^[A-Z_0-9]+$/.test(key)) return 0;
      return (..._args: unknown[]) => {
        calls.push(key);
      };
    },
  });
  return { gl: proxy, calls, loseContext };
}

function fakeCanvas(webgl: unknown, twoD: unknown = { putImageData: vi.fn() }) {
  const listeners = new Map<string, (e: Event) => void>();
  const canvas = {
    getContext: vi.fn((kind: string) => (kind === 'webgl2' ? webgl : twoD)),
    addEventListener: (name: string, fn: (e: Event) => void) => listeners.set(name, fn),
    removeEventListener: (name: string) => listeners.delete(name),
  };
  return { canvas: canvas as unknown as HTMLCanvasElement, listeners };
}

describe('createRenderer', () => {
  it('draws in 2D without a WebGL2 context or with acceleration off', () => {
    const { canvas } = fakeCanvas(null);
    expect(createRenderer(canvas, true, () => {}, () => {})?.kind).toBe('2d');
    const { gl } = fakeGl();
    const other = fakeCanvas(gl);
    expect(createRenderer(other.canvas, false, () => {}, () => {})?.kind).toBe('2d');
    expect(other.canvas.getContext).not.toHaveBeenCalledWith('webgl2', expect.anything());
  });

  it('gives no renderer when WebGL started and failed, and frees the context', () => {
    const { gl, loseContext } = fakeGl({ linkOk: false });
    const { canvas } = fakeCanvas(gl);
    expect(createRenderer(canvas, true, () => {}, () => {})).toBeNull();
    expect(loseContext).toHaveBeenCalled();
  });

  it('uploads every rectangle and draws once per frame', () => {
    const { gl, calls } = fakeGl();
    const { canvas } = fakeCanvas(gl);
    const frames: (() => void)[] = [];
    const r = createRenderer(canvas, true, (fn) => frames.push(fn), () => {})!;
    expect(r.kind).toBe('webgl');
    r.resize(100, 50);
    r.draw(0, 0, 2, 2, new Uint8ClampedArray(16));
    r.draw(10, 10, 1, 1, new Uint8ClampedArray(4));
    // Outside the texture: skipped.
    r.draw(99, 49, 2, 2, new Uint8ClampedArray(16));
    expect(calls.filter((c) => c === 'texSubImage2D')).toHaveLength(2);
    expect(frames).toHaveLength(1);
    frames[0]();
    expect(calls.filter((c) => c === 'drawArrays')).toHaveLength(1);
  });

  // WebKitGTK drops the picture of the canvas when its layout changes: the view asks for it again.
  it('draws the last image again on request, once per frame', () => {
    const { gl, calls } = fakeGl();
    const { canvas } = fakeCanvas(gl);
    const frames: (() => void)[] = [];
    const r = createRenderer(canvas, true, (fn) => frames.push(fn), () => {})!;
    r.repaint();
    expect(frames).toHaveLength(0);
    r.resize(100, 50);
    frames.shift()!();
    r.repaint();
    r.repaint();
    expect(frames).toHaveLength(1);
    frames.shift()!();
    expect(calls.filter((c) => c === 'drawArrays')).toHaveLength(2);
    expect(calls.filter((c) => c === 'texStorage2D')).toHaveLength(1);
    r.dispose();
    r.repaint();
    expect(frames).toHaveLength(0);
  });

  it('goes over to 2D once when the context is lost', () => {
    const { gl } = fakeGl();
    const { canvas, listeners } = fakeCanvas(gl);
    const onLost = vi.fn();
    createRenderer(canvas, true, () => {}, onLost);
    const event = { preventDefault: vi.fn() } as unknown as Event;
    listeners.get('webglcontextlost')!(event);
    listeners.get('webglcontextlost')?.(event);
    expect(onLost).toHaveBeenCalledTimes(1);
    expect(event.preventDefault).toHaveBeenCalled();
  });

  it('goes over to 2D when the desktop does not fit in one texture', () => {
    const { gl, calls } = fakeGl({ maxTexture: 8192 });
    const { canvas } = fakeCanvas(gl);
    const onLost = vi.fn();
    const r = createRenderer(canvas, true, () => {}, onLost)!;
    r.resize(8192, 4096);
    expect(onLost).not.toHaveBeenCalled();
    r.resize(10240, 4096);
    expect(onLost).toHaveBeenCalledTimes(1);
    expect(calls.filter((c) => c === 'texStorage2D')).toHaveLength(1);
  });

  it('frees the context when disposed', () => {
    const { gl, loseContext } = fakeGl();
    const { canvas, listeners } = fakeCanvas(gl);
    const r = createRenderer(canvas, true, () => {}, () => {})!;
    r.dispose();
    r.dispose();
    expect(loseContext).toHaveBeenCalledTimes(1);
    expect(listeners.has('webglcontextlost')).toBe(false);
  });
});
