/**
 * Drawing of the RDP image: WebGL2 on the graphics card when hardware acceleration is on and the
 * window gives a WebGL2 context, otherwise a 2D canvas (the processor). The image comes as RGBA
 * rectangles of the changed areas; WebGL uploads them into one texture of the desktop size
 * (`texSubImage2D`) and draws it 1:1 once per animation frame, so many small rectangles cost one
 * draw.
 *
 * A canvas that once gave a WebGL context cannot give a 2D one, so after a lost context
 * (`webglcontextlost`: a driver reset, a GPU process crash) or a desktop larger than the card can
 * hold in one texture, the view creates a new canvas element and a 2D renderer, and asks for the
 * whole desktop again (`onLost`).
 */

export type RendererKind = 'webgl' | '2d';

export interface RdpRenderer {
  readonly kind: RendererKind;
  /** New desktop size: the canvas and the texture start empty, the server sends the whole image. */
  resize(width: number, height: number): void;
  /** A changed rectangle, `rgba` of `w * h * 4` bytes. */
  draw(x: number, y: number, w: number, h: number, rgba: Uint8ClampedArray): void;
  /** The view changed the layout of the canvas: the image is drawn again. WebKitGTK may drop the
   *  picture of a WebGL canvas then (the switch of the scaling mode does it every time), and a
   *  desktop on which nothing changes would stay black. */
  repaint(): void;
  dispose(): void;
}

/** Schedules a callback for the next frame (`requestAnimationFrame` in the window). */
export type Schedule = (fn: () => void) => void;

const VERTEX = `#version 300 es
in vec2 pos;
out vec2 uv;
void main() {
  // A quad over the whole canvas; the texture row 0 is the top of the desktop.
  uv = vec2(pos.x * 0.5 + 0.5, 0.5 - pos.y * 0.5);
  gl_Position = vec4(pos, 0.0, 1.0);
}`;

const FRAGMENT = `#version 300 es
precision mediump float;
uniform sampler2D image;
in vec2 uv;
out vec4 color;
void main() {
  color = vec4(texture(image, uv).rgb, 1.0);
}`;

function compile(gl: WebGL2RenderingContext, type: number, source: string): WebGLShader | null {
  const shader = gl.createShader(type);
  if (!shader) return null;
  gl.shaderSource(shader, source);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    gl.deleteShader(shader);
    return null;
  }
  return shader;
}

/**
 * WebGL2 renderer. `'no-context'`: the canvas gives no WebGL2 context and stays usable for 2D;
 * `'failed'`: the context was created but the program did not build, so this canvas gives no 2D
 * context any more. `onLost` runs once when the context is lost.
 */
export function createWebglRenderer(
  canvas: HTMLCanvasElement,
  schedule: Schedule,
  onLost: () => void,
): RdpRenderer | 'no-context' | 'failed' {
  const gl = canvas.getContext('webgl2', {
    alpha: false,
    antialias: false,
    depth: false,
    stencil: false,
    preserveDrawingBuffer: false,
    // A context on the integrated card when the dedicated one would be woken up only for this is
    // not worth it: the image is an upload and one quad.
    powerPreference: 'default',
  }) as WebGL2RenderingContext | null;
  if (!gl) return 'no-context';
  // Frees the context at once instead of waiting for the garbage collector: a page has a limit of
  // live WebGL contexts (about 16), and the oldest one over it is lost.
  const release = () => gl.getExtension('WEBGL_lose_context')?.loseContext();
  const vs = compile(gl, gl.VERTEX_SHADER, VERTEX);
  const fs = compile(gl, gl.FRAGMENT_SHADER, FRAGMENT);
  const program = gl.createProgram();
  if (!vs || !fs || !program) {
    release();
    return 'failed';
  }
  gl.attachShader(program, vs);
  gl.attachShader(program, fs);
  gl.linkProgram(program);
  // The linked program keeps the code; the shaders are not needed any more.
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    release();
    return 'failed';
  }
  gl.useProgram(program);
  const maxTexture = gl.getParameter(gl.MAX_TEXTURE_SIZE) as number;
  const maxViewport = gl.getParameter(gl.MAX_VIEWPORT_DIMS) as Int32Array;
  const buffer = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
  const pos = gl.getAttribLocation(program, 'pos');
  gl.enableVertexAttribArray(pos);
  gl.vertexAttribPointer(pos, 2, gl.FLOAT, false, 0, 0);
  gl.uniform1i(gl.getUniformLocation(program, 'image'), 0);
  // RGBA rows are always a multiple of 4 bytes; the alignment is set explicitly anyway, so that
  // the upload does not depend on a default.
  gl.pixelStorei(gl.UNPACK_ALIGNMENT, 4);
  gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false);
  gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false);

  let texture: WebGLTexture | null = null;
  let width = 0;
  let height = 0;
  let pending = false;
  let lost = false;
  let disposed = false;

  const giveUp = () => {
    if (lost || disposed) return;
    lost = true;
    onLost();
  };
  const onContextLost = (e: Event) => {
    e.preventDefault();
    giveUp();
  };
  canvas.addEventListener('webglcontextlost', onContextLost);

  const present = () => {
    pending = false;
    if (lost || disposed || !texture) return;
    gl.viewport(0, 0, width, height);
    gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
  };
  const presentSoon = () => {
    if (pending) return;
    pending = true;
    schedule(present);
  };

  return {
    kind: 'webgl',
    resize(w, h) {
      if (lost || disposed) return;
      // A desktop larger than one texture, or than the drawing buffer the window gave the canvas,
      // would stay black: the view goes over to 2D.
      if (
        w > maxTexture ||
        h > maxTexture ||
        w > maxViewport[0] ||
        h > maxViewport[1] ||
        gl.drawingBufferWidth < w ||
        gl.drawingBufferHeight < h
      ) {
        giveUp();
        return;
      }
      width = w;
      height = h;
      if (texture) gl.deleteTexture(texture);
      texture = gl.createTexture();
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, texture);
      // 1:1 drawing: nearest pixels, no mipmaps.
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA8, Math.max(1, w), Math.max(1, h));
      if (gl.getError() !== gl.NO_ERROR) {
        giveUp();
        return;
      }
      // A new texture is black until the server sends the image (texStorage2D leaves it zeroed).
      presentSoon();
    },
    draw(x, y, w, h, rgba) {
      if (lost || disposed || !texture) return;
      // A rectangle outside the texture (a frame from before a resize) is skipped, like
      // `putImageData`, which clips it.
      if (x < 0 || y < 0 || w <= 0 || h <= 0 || x + w > width || y + h > height) return;
      if (rgba.length < w * h * 4) return;
      gl.texSubImage2D(gl.TEXTURE_2D, 0, x, y, w, h, gl.RGBA, gl.UNSIGNED_BYTE, rgba);
      presentSoon();
    },
    repaint() {
      if (!lost && !disposed && texture) presentSoon();
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      canvas.removeEventListener('webglcontextlost', onContextLost);
      if (!gl.isContextLost()) {
        if (texture) gl.deleteTexture(texture);
        gl.deleteBuffer(buffer);
        gl.deleteProgram(program);
        release();
      }
    },
  };
}

/** 2D canvas renderer (the processor): `putImageData` of every rectangle; `null` when the canvas
 *  gives no 2D context (it already has a WebGL one). */
export function create2dRenderer(canvas: HTMLCanvasElement): RdpRenderer | null {
  const ctx = canvas.getContext('2d', { alpha: false });
  if (!ctx) return null;
  return {
    kind: '2d',
    resize() {
      // Setting the canvas size (by the view) clears it already.
    },
    draw(x, y, w, h, rgba) {
      ctx.putImageData(new ImageData(rgba as Uint8ClampedArray<ArrayBuffer>, w, h), x, y);
    },
    repaint() {
      // A 2D canvas keeps its picture.
    },
    dispose() {},
  };
}

/**
 * Renderer for a canvas: WebGL2 when `gpu` (hardware acceleration on) and the context starts,
 * otherwise 2D. `null` means this canvas is no longer usable (WebGL started and failed): the view
 * makes a new canvas element and asks again with `gpu` false.
 */
export function createRenderer(
  canvas: HTMLCanvasElement,
  gpu: boolean,
  schedule: Schedule,
  onLost: () => void,
): RdpRenderer | null {
  if (gpu) {
    let webgl: ReturnType<typeof createWebglRenderer>;
    try {
      webgl = createWebglRenderer(canvas, schedule, onLost);
    } catch {
      // A driver that throws while setting up WebGL may have created the context already.
      webgl = 'failed';
    }
    if (webgl === 'failed') return null;
    if (webgl !== 'no-context') return webgl;
  }
  return create2dRenderer(canvas);
}
