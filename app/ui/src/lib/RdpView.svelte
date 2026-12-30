<script lang="ts">
  import { onMount, tick, untrack } from 'svelte';
  import { listen } from '@tauri-apps/api/event';
  import { api, connectRdp, rdpClipboardFocus, rdpClose, rdpGrabKeys, rdpSend, type Id, type RdpControl } from './api';
  import Icon from './Icon.svelte';
  import { t } from './i18n/index.svelte';
  import { DEFAULT_BAR, anchorBar, barStyle, clampBar } from './rdpBar';
  import { desktopFor, fittedSize } from './rdpSize';
  import { LockTracker, type Locks } from './rdpLocks';
  import { isChromium } from './platform';
  import { inherited } from './tree';
  import { scancodeFor } from './scancodes';
  import { createSerialQueue, grabActive, grabWanted, keyRoute, parseRelease } from './rdpKeys';
  import { pointerCss, validPointer, type PointerShape } from './rdpPointer';
  import { createRenderer, type RdpRenderer, type RendererKind } from './rdpCanvas';
  import { binding, matchAction } from './shortcuts';
  import { cancelPasswordPrompts, closeTab, endFullscreenZoom, focusPane, host as hostById, modalOpen, needsPassword, notify, reconnect, requestPassword, setRdpBar, setTabLive, ui, zoomForFullscreen } from './store.svelte';
  import { busyOutside, releaseFocusInside } from './focus';

  // `visible`: the view is shown (without a screen split only the focused tab), `active`: it has
  // focus, key capture depends on it. `place`: position in the screen split, empty text means the
  // whole area.
  let { tabId, hostId, visible, active, place = '' }: { tabId: string; hostId: Id; visible: boolean; active: boolean; place?: string } = $props();

  let wrap: HTMLDivElement;
  let stage: HTMLDivElement;
  let canvas: HTMLCanvasElement = $state.raw(null!);
  /** Drawing of the image (`rdpCanvas.ts`): WebGL2 with hardware acceleration, otherwise 2D. */
  let renderer: RdpRenderer | null = null;
  /** The view was closed (an async renderer change must stop), and a change to 2D is under way. */
  let closed = false;
  let switching = false;
  let rendererKind = $state<RendererKind>('2d');
  /** A new canvas element after a lost WebGL context (`{#key}` below). */
  let canvasGen = $state(0);
  /** Desktop size: a new canvas element starts at the default size and gets it again. */
  let desk = $state({ width: 0, height: 0 });
  /** Room for the image (the stage), followed for the scaling mode. */
  let box = $state({ width: 0, height: 0 });
  /** Scaling mode: the desktop keeps its size and the image is fitted to the room with its
   *  proportions. The start comes from the host setting (inherited, off when no level sets it),
   *  the session bar switches it for this session. */
  let scaled = $state(hostScale());
  /** Physical pixels in one CSS pixel; changes when the window moves to a screen with another
   *  scale. */
  let ratio = $state(window.devicePixelRatio);
  /** Size of the canvas on the screen: fitted in the scaling mode, otherwise one pixel of the
   *  desktop on one physical pixel. `null` leaves the size of the canvas itself. */
  const shown = $derived(
    scaled ? fittedSize(desk, box) : ratio === 1 || !desk.width ? null : { width: desk.width / ratio, height: desk.height / ratio },
  );

  function hostScale(): boolean {
    const h = hostById(hostId);
    if (!h) return false;
    if (h.fields.rdp_scale !== null && h.fields.rdp_scale !== undefined) return h.fields.rdp_scale;
    return inherited(ui.doc?.folders ?? [], h.folder, 'rdp_scale')?.value === true;
  }
  /** Remote pointer, kept across a new canvas element; `null` means the default one. */
  let pointer = $state.raw<PointerShape | 'hidden' | null>(null);
  const imageSet = CSS.supports('cursor', 'image-set(url("a.png") 2x) 1 1, default');
  const cursor = $derived(pointer === null ? '' : pointer === 'hidden' ? 'none' : shapeCss(pointer, ratio));
  /** H.264 decoder of the image, from the process; `null` until the first H.264 picture (the
   *  image then comes in codecs decoded by the processor). */
  let video = $state<{ decoder: string; hardware: boolean } | null>(null);
  /** Older TLS ciphers of the server; `null` for a modern connection. */
  let oldTls = $state<string | null>(null);
  let status = $state<'connecting' | 'connected' | 'closed' | 'error'>('connecting');
  let message = $state('');
  let sessionId = $state<string | null>(null);
  const pressed = new Set<string>();
  /** Pressed mouse buttons (RDP numbering), released when focus is lost. */
  const buttons = new Set<number>();
  /** Unsent remainder of touchpad scrolling (in pixels). */
  let wheelRest = { x: 0, y: 0 };
  let pendingMove: { x: number; y: number } | null = null;

  const send = (cmd: Parameters<typeof rdpSend>[1]) => sessionId && void rdpSend(sessionId, cmd);

  function toRemote(e: MouseEvent) {
    const r = canvas.getBoundingClientRect();
    const x = Math.round(((e.clientX - r.left) * canvas.width) / r.width);
    const y = Math.round(((e.clientY - r.top) * canvas.height) / r.height);
    return { x: Math.max(0, Math.min(canvas.width - 1, x)), y: Math.max(0, Math.min(canvas.height - 1, y)) };
  }

  const locks = new LockTracker(isChromium());
  const sendLocks = (l: Locks | null) => l && send({ t: 'locks', ...l });

  function onMove(e: MouseEvent) {
    if (focused) sendLocks(locks.beforeMouse(e));
    const first = pendingMove === null;
    pendingMove = toRemote(e);
    // Mouse moves are collected into one message per frame.
    if (first) {
      requestAnimationFrame(() => {
        if (pendingMove) send({ t: 'mouse_move', ...pendingMove });
        pendingMove = null;
      });
    }
  }

  function onButton(e: MouseEvent, down: boolean) {
    e.preventDefault();
    canvas.focus();
    const map: Record<number, number> = { 0: 0, 1: 1, 2: 2, 3: 3, 4: 4 };
    const button = map[e.button];
    if (button === undefined) return;
    if (down) buttons.add(button);
    else if (!buttons.delete(button)) return;
    sendLocks(locks.beforeMouse(e));
    send({ t: 'mouse_move', ...toRemote(e) });
    send({ t: 'mouse_button', button, down });
  }

  /** Number of full wheel "notches" from the delta; the remainder of smooth scrolling waits for
   *  further events. */
  function wheelSteps(delta: number, mode: number, axis: 'x' | 'y'): number {
    // Lines and pages are converted to pixels; one notch is about 100 px.
    const px = mode === 1 ? delta * 40 : mode === 2 ? delta * 800 : delta;
    if (Math.abs(px) >= 50) {
      wheelRest[axis] = 0;
      return Math.sign(px) * Math.max(1, Math.round(Math.abs(px) / 100));
    }
    wheelRest[axis] += px;
    if (Math.abs(wheelRest[axis]) < 50) return 0;
    const steps = Math.sign(wheelRest[axis]);
    wheelRest[axis] = 0;
    return steps;
  }

  function onWheel(e: WheelEvent) {
    e.preventDefault();
    // One wheel notch is 120 units in RDP; fast scrolling is limited to 5 notches per event.
    const y = Math.max(-5, Math.min(5, wheelSteps(e.deltaY, e.deltaMode, 'y')));
    const x = Math.max(-5, Math.min(5, wheelSteps(e.deltaX, e.deltaMode, 'x')));
    for (let i = 0; i < Math.abs(y); i++) send({ t: 'wheel', vertical: true, delta: -Math.sign(y) * 120 });
    for (let i = 0; i < Math.abs(x); i++) send({ t: 'wheel', vertical: false, delta: Math.sign(x) * 120 });
  }

  function onKey(e: KeyboardEvent, down: boolean) {
    // The release of a key whose press went to the session goes there too, also when the keys held
    // in the meantime make an application shortcut of it: otherwise it would stay pressed there.
    const held = down || !pressed.has(e.code) ? null : scancodeFor(e.code);
    if (held) {
      e.preventDefault();
      e.stopPropagation();
      pressed.delete(e.code);
      send({ t: 'key', ...held, down: false });
      return;
    }
    // Application shortcuts (e.g. closing a tab) stay local, unless the session captures keys: then
    // everything except the release shortcut goes to the remote desktop.
    const route = keyRoute(matchAction(ui.doc?.settings, e), grabbing);
    if (route === 'app') return;
    if (route === 'release') {
      e.preventDefault();
      e.stopPropagation();
      if (down && !e.repeat) {
        releaseAll();
        manual = false;
      }
      return;
    }
    const sc = scancodeFor(e.code);
    // In capture mode a key without a scancode is stopped too, so that it does not run an
    // application shortcut.
    if (!sc) {
      if (grabbing) {
        e.preventDefault();
        e.stopPropagation();
      }
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    if (down) {
      sendLocks(locks.beforeKey(e));
      pressed.add(e.code);
    }
    send({ t: 'key', ...sc, down });
  }

  function releaseAll() {
    for (const code of pressed) {
      const sc = scancodeFor(code);
      if (sc) send({ t: 'key', ...sc, down: false });
    }
    pressed.clear();
    for (const button of buttons) send({ t: 'mouse_button', button, down: false });
    buttons.clear();
  }

  // Without the scaling mode one pixel of the desktop is one physical pixel. The resolution of the
  // remote desktop follows the window size (a request to the server after a quiet moment). Until the server changes it, or
  // when it does not support the change, a smaller desktop stays in the top left corner and a
  // larger one can be scrolled.
  function resizeCanvas(w: number, h: number) {
    desk = { width: w, height: h };
    canvas.width = w;
    canvas.height = h;
    renderer?.resize(w, h);
  }

  /** Starts drawing on the current canvas: WebGL2 when `gpu`, otherwise 2D. A canvas that WebGL
   *  made unusable is replaced with a new element, drawn in 2D. */
  async function startRenderer(gpu: boolean) {
    renderer?.dispose();
    renderer = createRenderer(canvas, gpu, requestAnimationFrame, () => void lostGpu());
    if (!renderer) {
      canvasGen++;
      await tick();
      // The view may have been closed while the new canvas was being made.
      if (closed || !canvas) return;
      renderer = createRenderer(canvas, false, requestAnimationFrame, () => {});
    }
    rendererKind = renderer?.kind ?? '2d';
    if (desk.width && desk.height) resizeCanvas(desk.width, desk.height);
  }

  /** The WebGL context was lost (a driver reset) or cannot hold the desktop: a new canvas in 2D,
   *  and the RDP process sends the whole desktop again, because the image was only in the
   *  texture. */
  async function lostGpu() {
    if (closed || switching) return;
    switching = true;
    const hadFocus = document.activeElement === canvas;
    renderer?.dispose();
    renderer = null;
    canvasGen++;
    await tick();
    switching = false;
    if (closed || !canvas) return;
    await startRenderer(false);
    if (closed) return;
    send({ t: 'refresh' });
    if (hadFocus) canvas.focus();
  }

  /** Room for the desktop in the window. Outer dimensions, including scrollbars: measured without
   * them they would give a smaller desktop, after setting which the scrollbars disappear and the
   * server would have to be asked a second time. */
  const room = () => ({ width: stage.offsetWidth, height: stage.offsetHeight });

  let fullscreen = $state(false);
  /** Full screen turned on the zoom of the pane in the screen split, so leaving it should turn
   *  it off. */
  let zoomedForFullscreen = false;

  // The button panel can be moved by its handle, because in a fixed place it covered elements of
  // the remote desktop. The position is shared by tabs and remembered (`ui.rdpBar`); `drag` is the
  // top left corner of the panel while dragging.
  let bar = $state<HTMLDivElement>();
  let barWidth = $state(0);
  let barHeight = $state(0);
  let drag = $state<{ left: number; top: number } | null>(null);
  /** Grab point relative to the panel corner and whether the panel actually moved. */
  let grip = { dx: 0, dy: 0, moved: false };
  const barCss = $derived(
    drag ? `left: ${drag.left}px; top: ${drag.top}px;` : barStyle(ui.rdpBar, { width: barWidth, height: barHeight }),
  );
  const barSize = () => ({ width: bar?.offsetWidth ?? 0, height: bar?.offsetHeight ?? 0 });
  const viewSize = () => ({ width: wrap.clientWidth, height: wrap.clientHeight });

  function onGripDown(e: PointerEvent) {
    if (e.button !== 0 || !bar) return;
    const b = bar.getBoundingClientRect();
    const w = wrap.getBoundingClientRect();
    grip = { dx: e.clientX - b.left, dy: e.clientY - b.top, moved: false };
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    drag = clampBar(b.left - w.left, b.top - w.top, barSize(), viewSize());
  }

  function onGripMove(e: PointerEvent) {
    if (!drag) return;
    const w = wrap.getBoundingClientRect();
    const next = clampBar(e.clientX - w.left - grip.dx, e.clientY - w.top - grip.dy, barSize(), viewSize());
    if (next.left === drag.left && next.top === drag.top) return;
    grip.moved = true;
    drag = next;
  }

  function onGripUp() {
    if (!drag) return;
    // A mere click on the handle saves nothing.
    if (grip.moved) setRdpBar(anchorBar(drag.left, drag.top, barSize(), viewSize()));
    drag = null;
    canvas.focus();
  }

  // The panel disappears together with the connection; an interrupted drag must not stay as its
  // position.
  $effect(() => setTabLive(tabId, status === 'connected'));

  $effect(() => {
    if (status !== 'connected') drag = null;
  });

  // Key capture mode. `manual` is the user's choice for this session (button or release shortcut)
  // and takes precedence over the setting; `null` means no choice.
  let manual = $state<boolean | null>(null);
  let focused = $state(false);
  let modal = $state(false);
  const wanted = $derived(grabWanted(ui.doc?.settings.rdp_keys ?? 'never', manual, fullscreen));
  const grabbing = $derived(grabActive(wanted, { connected: status === 'connected', tabActive: active, focused, modal }));
  const releaseKey = $derived(binding(ui.doc?.settings, 'release_keys'));
  /** Hint of the GPU/CPU label on the session bar: who decodes the image and who draws it. */
  const accelTitle = $derived(
    [
      video
        ? t(video.hardware ? 'shell.rdp.decode_gpu' : 'shell.rdp.decode_cpu', { decoder: video.decoder })
        : t('shell.rdp.decode_other'),
      t(rendererKind === 'webgl' ? 'shell.rdp.draw_gpu' : 'shell.rdp.draw_cpu'),
      ...(oldTls === null ? [] : [t('shell.rdp.tls_old', { summary: oldTls })]),
    ].join(' '),
  );
  // Whether the backend has the keyboard of this session grabbed right now, and whether the warning
  // about system keys has already been given.
  let grabbed = false;
  let warnedSystem = false;
  // Calls to `rdp_grab_keys` go one after another: each is a separate task in the backend and
  // without the queue a turn-off could overtake them. `grabGen` invalidates the result of a turn-on
  // that was turned off in the meantime.
  const grabQueue = createSerialQueue();
  let grabGen = 0;

  function setGrab(on: boolean) {
    if (on === grabbed || !sessionId) return;
    grabbed = on;
    const id = sessionId;
    const gen = ++grabGen;
    if (on) {
      const release = parseRelease(releaseKey);
      void grabQueue(() => rdpGrabKeys(id, true, release)).then((r) => {
        // Failed call (r === null) or mode turned off in the meantime: no notification.
        if (!r || r.system || warnedSystem || gen !== grabGen || !grabbed) return;
        warnedSystem = true;
        notify(t('shell.rdp.system_keys_local'));
      });
    } else {
      releaseAll();
      void grabQueue(() => rdpGrabKeys(id, false, null));
    }
  }

  $effect(() => {
    const on = grabbing && sessionId !== null;
    untrack(() => setGrab(on));
  });

  /** Mouse pointer of the remote desktop; invalid data gives the default cursor. */
  function applyPointer(c: RdpControl) {
    pointer = c.t === 'pointer_hidden' ? 'hidden' : c.t === 'pointer' ? validPointer(c) : null;
  }

  function shapeCss(p: PointerShape, density: number): string {
    try {
      const full = document.createElement('canvas');
      full.width = p.width;
      full.height = p.height;
      full.getContext('2d')!.putImageData(new ImageData(Uint8ClampedArray.from(p.rgba), p.width, p.height), 0, 0);
      return pointerCss(p, density, imageSet, (reduce) => {
        if (reduce === 1) return full.toDataURL();
        const small = document.createElement('canvas');
        small.width = Math.max(1, Math.round(p.width / reduce));
        small.height = Math.max(1, Math.round(p.height / reduce));
        small.getContext('2d')!.drawImage(full, 0, 0, small.width, small.height);
        return small.toDataURL();
      });
    } catch {
      return '';
    }
  }

  // In a screen split the pane first takes the whole session area (zoom), and leaving full screen
  // restores the layout if it was the full screen that zoomed it.
  async function toggleFullscreen() {
    if (!fullscreen) zoomedForFullscreen = zoomForFullscreen(tabId);
    try {
      const { getCurrentWindow } = await import('@tauri-apps/api/window');
      fullscreen = !fullscreen;
      await getCurrentWindow().setFullscreen(fullscreen);
    } catch {
      fullscreen = false;
    }
    if (!fullscreen && zoomedForFullscreen) {
      zoomedForFullscreen = false;
      endFullscreenZoom();
    }
  }

  /** Asks for a desktop fitting the room after a quiet moment (set when the view starts). */
  let followRoom: () => void = () => {};

  /** Session bar: scaling on keeps the current desktop size, off makes the desktop follow the
   *  window again. */
  function toggleScale() {
    scaled = !scaled;
    followRoom();
    canvas.focus();
  }

  $effect(() => {
    void ui.sessionFocus;
    if (active && status === 'connected') queueMicrotask(() => !modalOpen() && !busyOutside(wrap, document.activeElement) && canvas?.focus());
    // A hidden tab may not get `blur`, so pressed keys are also released on switching.
    if (!active) releaseAll();
    // Pane focus lost: the view gives up DOM focus (`focus.ts`), because in a screen split it stays
    // visible and a new pane without a connection will not take focus by itself. The canvas blur
    // also turns off the RDP clipboard focus.
    if (!active) untrack(() => !modalOpen() && releaseFocusInside(wrap, document.activeElement as HTMLElement | null));
  });

  /** Quiet time after which a hidden view stops the image, so that switching between tabs does not
   *  make the server draw the whole desktop every time. */
  const HIDE_DELAY = 2000;
  let paused = false;
  $effect(() => {
    if (status !== 'connected' || sessionId === null) return;
    if (visible) {
      if (paused) send({ t: 'visible', visible: true });
      paused = false;
      return;
    }
    const timer = setTimeout(() => {
      paused = true;
      send({ t: 'visible', visible: false });
    }, HIDE_DELAY);
    return () => clearTimeout(timer);
  });

  onMount(() => {
    let disposed = false;
    // Closing the tab while it connects ends the attempt in the backend as well.
    const connecting = crypto.randomUUID();
    // Desktop size fitted to the available room.
    const first = room();
    const desktop = desktopFor(first.width, first.height, window.devicePixelRatio);
    resizeCanvas(desktop.width, desktop.height);
    void startRenderer(ui.gpu);

    // Request to the server for a desktop fitting the room, after a quiet moment. The same size is
    // not sent twice: a server that did not accept it or clamped it to its own limit would keep
    // answering with the same session reactivation.
    let resizeTimer: ReturnType<typeof setTimeout> | undefined;
    const keyOf = (d: typeof desktop) => `${d.width}x${d.height}@${d.scale}`;
    let requested = keyOf(desktop);
    let scale = desktop.scale;
    const scheduleResize = () => {
      box = room();
      ratio = window.devicePixelRatio;
      clearTimeout(resizeTimer);
      // In the scaling mode the desktop keeps its size, only the image follows the room.
      if (scaled) return;
      resizeTimer = setTimeout(() => {
        const now = room();
        // A hidden tab or a window being minimized has no dimensions.
        if (status !== 'connected' || !now.width || !now.height || scaled) return;
        const want = desktopFor(now.width, now.height, window.devicePixelRatio);
        const key = keyOf(want);
        if (key === requested || (want.width === canvas.width && want.height === canvas.height && want.scale === scale)) return;
        requested = key;
        scale = want.scale;
        send({ t: 'resize', ...want });
      }, 400);
    };

    const attempt = (password: string | null): Promise<string> =>
      connectRdp(
        hostId, desktop, password, connecting,
        (x, y, w, h, rgba) => renderer?.draw(x, y, w, h, rgba),
        (c) => {
          if (c.t === 'connected' || c.t === 'resized') {
            resizeCanvas(c.width, c.height);
            if (status !== 'connected') locks.refresh();
            status = 'connected';
            // The window may have changed size while connecting or during a session reactivation.
            scheduleResize();
            if (active) queueMicrotask(() => !modalOpen() && !busyOutside(wrap, document.activeElement) && canvas?.focus());
          } else if (c.t === 'notice') {
            notify(c.message);
          } else if (c.t === 'pointer' || c.t === 'pointer_default' || c.t === 'pointer_hidden') {
            applyPointer(c);
          } else if (c.t === 'video') {
            video = { decoder: c.decoder, hardware: c.hardware };
          } else if (c.t === 'tls') {
            oldTls = c.modern ? null : c.summary;
          } else if (c.t === 'error') {
            status = 'error';
            message = c.message;
          } else if (c.t === 'closed') {
            status = 'closed';
            message = t('shell.session.ended', { reason: c.reason });
          }
        },
      ).catch(async (e) => {
        // RDP with NLA requires a password: without a saved one we ask for this session.
        const reason = needsPassword(e);
        // A view closed in the meantime must not ask about anything.
        if (disposed || reason === null || password !== null) throw e;
        const pw = await requestPassword(t('shell.session.subject_host', { name: hostById(hostId)?.name ?? '' }).trim(), reason, tabId);
        if (pw === null || disposed) throw t('shell.session.cancelled');
        return attempt(pw);
      });

    attempt(null)
      .then((id) => {
        if (disposed) {
          void rdpClose(id);
          return;
        }
        sessionId = id;
        // The identifier is not reactive state, and the connection message may have arrived before
        // it: the capture mode that follows from the setting has to be turned on here then.
        setGrab(grabbing);
        if (focused) void rdpClipboardFocus(id, true);
      })
      .catch((e) => {
        status = 'error';
        message = String(e);
      });

    // Window resize: after a quiet moment we ask the server for a desktop fitting the room.
    const observer = new ResizeObserver(scheduleResize);
    observer.observe(stage);
    followRoom = scheduleResize;

    // Another scale of the screen (the window moved to another one, a changed setting) asks for a new
    // size and scale of the desktop. The size of the stage may stay the same, so the observer alone
    // would miss it. A query matches one ratio, so each change needs a new one.
    let density: MediaQueryList | undefined;
    const followDensity = () => {
      density?.removeEventListener('change', followDensity);
      density = window.matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`);
      density.addEventListener('change', followDensity);
      scheduleResize();
    };
    followDensity();

    // A modal window takes focus from the canvas, but we also check the state explicitly, on every
    // focus change. Deferred: focusout is also triggered by removing an element from the DOM during
    // a template update.
    const checkModal = () => queueMicrotask(() => (modal = modalOpen()));
    document.addEventListener('focusin', checkModal);
    document.addEventListener('focusout', checkModal);

    // The backend released the captured keys. The release shortcut (recognized by the hook) turns
    // the mode off for the session like the button. Losing the foreground does not turn the mode
    // off: when focus returns to the canvas the capture turns on again. A hook removed by the
    // system needs turning on again.
    const unlisten = listen<{ id: string; reason?: 'combo' | 'foreground' | 'hook_lost' }>('rdp-keys-released', (e) => {
      if (e.payload.id !== sessionId) return;
      grabbed = false;
      releaseAll();
      const reason = e.payload.reason ?? 'combo';
      if (reason === 'foreground') return;
      manual = false;
      if (reason === 'hook_lost') notify(t('shell.rdp.hook_lost'));
    });

    return () => {
      disposed = true;
      closed = true;
      renderer?.dispose();
      renderer = null;
      cancelPasswordPrompts(tabId);
      clearTimeout(resizeTimer);
      observer.disconnect();
      density?.removeEventListener('change', followDensity);
      document.removeEventListener('focusin', checkModal);
      document.removeEventListener('focusout', checkModal);
      void unlisten.then((f) => f()).catch(() => {});
      // The backend must not be left with a grabbed keyboard after the view is closed.
      if (grabbed && sessionId) {
        const id = sessionId;
        void grabQueue(() => rdpGrabKeys(id, false, null));
      }
      grabbed = false;
      grabGen++;
      if (fullscreen) void import('@tauri-apps/api/window').then((m) => m.getCurrentWindow().setFullscreen(false)).catch(() => {});
      // A view closed in full screen (e.g. a reconnect) also restores the pane layout. On closing
      // the tab and on locking the file the zoom is already off.
      if (zoomedForFullscreen) endFullscreenZoom();
      if (sessionId) void rdpClose(sessionId);
      else void api.cancelConnect(connecting).catch(() => {});
    };
  });
</script>

<!-- Window back in the foreground: after the backend released the keys (reason `foreground`) the canvas may
  not have lost focus, so no state changed; the grab is turned on again here if it is still wanted. -->
<svelte:window onblur={releaseAll} onfocus={() => setGrab(grabbing)} />

<!-- A click in a split pane moves focus to it (`focusPane` does nothing without a split). -->
<div class="wrap" class:hidden={!visible} style={place} bind:this={wrap} onpointerdowncapture={() => focusPane(tabId)} onfocusin={() => visible && focusPane(tabId)}>
  <div class="stage" class:scaled bind:this={stage}>
    {#key canvasGen}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <canvas
      bind:this={canvas}
      style:cursor={cursor || null}
      style:width={shown ? `${shown.width}px` : null}
      style:height={shown ? `${shown.height}px` : null}
      tabindex="0"
      aria-label={t('shell.rdp.desktop')}
      onmousemove={onMove}
      onpointerdown={(e) => canvas.setPointerCapture(e.pointerId)}
      onmousedown={(e) => onButton(e, true)}
      onmouseup={(e) => onButton(e, false)}
      onwheel={onWheel}
      oncontextmenu={(e) => e.preventDefault()}
      onkeydown={(e) => onKey(e, true)}
      onkeyup={(e) => onKey(e, false)}
      onblur={() => {
        focused = false;
        releaseAll();
        if (sessionId) void rdpClipboardFocus(sessionId, false);
      }}
      onfocus={() => {
        focused = true;
        locks.refresh();
        modal = modalOpen();
        if (sessionId) void rdpClipboardFocus(sessionId, true);
      }}
    ></canvas>
    {/key}
  </div>
  {#if status === 'connected'}
    <div class="bar" class:dragging={drag !== null} style={barCss} bind:this={bar} bind:offsetWidth={barWidth} bind:offsetHeight={barHeight}>
      <!-- The handle is for the mouse only: the panel covers click targets, and the keyboard does
           not have to get around it. -->
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div
        class="grip"
        aria-hidden="true"
        title={t('shell.rdp.grip')}
        onpointerdown={onGripDown}
        onpointermove={onGripMove}
        onpointerup={onGripUp}
        onpointercancel={onGripUp}
        ondblclick={() => {
          setRdpBar({ ...DEFAULT_BAR });
          canvas.focus();
        }}
      ></div>
      <!-- Every button gives the focus back to the desktop: typing goes on there, and without it the
           server gets a refusal when it asks for the security key. -->
      <button class="icon-btn" title={fullscreen ? t('shell.rdp.exit_fullscreen') : t('shell.rdp.fullscreen')} aria-label={fullscreen ? t('shell.rdp.exit_fullscreen') : t('shell.rdp.fullscreen')} onclick={() => { canvas.focus(); void toggleFullscreen(); }}>
        <Icon name="fullscreen" size={18} />
      </button>
      <button
        class="icon-btn toggle"
        class:on={wanted}
        aria-pressed={wanted}
        title={t(wanted ? 'shell.rdp.grab_on' : 'shell.rdp.grab_off', { key: releaseKey })}
        aria-label={t('shell.rdp.grab_label', { key: releaseKey })}
        onclick={() => {
          manual = !wanted;
          canvas.focus();
        }}
      >
        <Icon name="keyboard" size={18} />
      </button>
      <button
        class="icon-btn toggle"
        class:on={scaled}
        aria-pressed={scaled}
        title={t(scaled ? 'shell.rdp.scale_on' : 'shell.rdp.scale_off')}
        aria-label={t('shell.rdp.scale_label')}
        onclick={toggleScale}
      >
        <Icon name="scale" size={18} />
      </button>
      <button class="icon-btn" title="Ctrl+Alt+Del" aria-label={t('shell.rdp.send_cad')} onclick={() => { send({ t: 'ctrl_alt_del' }); canvas.focus(); }}>
        <Icon name="ctrl-alt-del" size={18} />
      </button>
      <!-- Where the image is decoded and drawn: text, not color, carries the state. -->
      {#key video?.hardware}
        <span class="accel" title={accelTitle} aria-label={accelTitle}>{video?.hardware ? 'GPU' : 'CPU'}{oldTls === null ? '' : ' · TLS'}</span>
      {/key}
    </div>
  {:else}
    <div class="overlay" role="status">
      <div class="card">
        <!-- Keyed, so the content fades in again when connecting turns into an error. -->
        {#key status}
          {#if status === 'connecting'}
            <Icon name="plug" size={28} />
            <p>{t('shell.session.connecting')}</p>
            <!-- Indeterminate: runs only while connecting, the element is gone afterwards. -->
            <div class="progress" aria-hidden="true"></div>
          {:else}
            <Icon name={status === 'error' ? 'alert' : 'link-off'} size={28} />
            <p>{message}</p>
            <div class="actions">
              <button class="btn primary" onclick={() => reconnect(tabId)}><Icon name="refresh" /> {t('shell.reconnect')}</button>
              <button class="btn" onclick={() => closeTab(tabId)}>{t('shell.close_tab')}</button>
            </div>
          {/if}
        {/key}
      </div>
    </div>
  {/if}
</div>

<style>
  /* `overflow: hidden`: the overlay and the panel do not spill onto the neighboring pane of the
     screen split. It does not create a stacking context, so modal windows (`position: fixed`)
     are not clipped by it. */
  .wrap { position: absolute; inset: 0; background: var(--terminal); overflow: hidden; }
  .wrap.hidden { visibility: hidden; pointer-events: none; }
  /* A desktop larger than the window (server without resolution change) can be scrolled instead of
     being shrunk. */
  .stage { position: absolute; inset: 0; overflow: auto; }
  /* No `max-width`: without the scaling mode one pixel of the desktop is one physical pixel. In the
     scaling mode the element style gives the canvas its fitted size, and the stage centers it without scroll bars. */
  .stage.scaled { overflow: hidden; display: grid; place-items: center; }
  canvas { display: block; outline-offset: -2px; background: #000; cursor: default; }
  /* The position of the panel (edges and distances) is set by the element style, see `barStyle`. */
  .bar { position: absolute; display: flex; gap: 4px; padding: 4px; background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-control); opacity: 0.35; transition: opacity var(--dur) var(--ease-out); animation: rdp-fade var(--dur-slow) var(--ease-out); }
  /* On state: filled with the accent and a thicker border, not color alone. */
  /* Overlay children only (never the canvas or `.wrap`): opacity and a short lift, no lingering
     transform (no `forwards` fill). */
  .bar .icon-btn { transition: background var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease-out), transform var(--dur-fast) var(--ease-out); }
  .bar .icon-btn:hover:not(:disabled) { transform: translateY(-1px); }
  .bar .icon-btn:active:not(:disabled) { transform: none; }
  .icon-btn.toggle.on { background: var(--accent); color: var(--on-accent); border-color: var(--text); box-shadow: inset 0 0 0 1px var(--on-accent); }
  .icon-btn.toggle.on:hover:not(:disabled) { background: var(--accent); filter: brightness(1.1); }
  .bar:hover, .bar:focus-within, .bar.dragging { opacity: 1; }
  .bar.dragging { transition: none; }
  /* Handle: two columns of dots. `touch-action: none`, so that dragging by touch does not scroll the
     view. */
  .grip { width: 12px; align-self: stretch; cursor: grab; touch-action: none; user-select: none; border-radius: var(--radius-badge);
    background-image: radial-gradient(circle, var(--text-muted) 1px, transparent 1.5px), radial-gradient(circle, var(--text-muted) 1px, transparent 1.5px);
    background-size: 4px 6px; background-repeat: repeat-y; background-position: 2px center, 7px center; }
  .grip:hover { background-color: var(--hover); }
  .accel { align-self: center; padding: 0 4px; font-size: 11px; font-weight: 600; color: var(--text-muted); user-select: none; }
  .bar.dragging .grip { cursor: grabbing; }
  .overlay { position: absolute; inset: 0; display: grid; place-items: center; background: color-mix(in srgb, var(--terminal) 80%, transparent); }
  .card { display: flex; flex-direction: column; align-items: center; gap: 12px; max-width: min(460px, calc(100% - 66px)); text-align: center; padding: 24px; border: 1px solid var(--border-strong); border-radius: var(--radius-window); background: var(--panel); }
  .card p { margin: 0; overflow-wrap: anywhere; }
  .overlay { animation: rdp-fade var(--dur) var(--ease-out); }
  .card { animation: rdp-rise var(--dur-slow) var(--ease-out); }
  .card > :global(*) { animation: rdp-fade var(--dur) var(--ease-out); }
  .accel { animation: rdp-fade var(--dur) var(--ease-out); }
  .progress { position: relative; width: 120px; height: 2px; overflow: hidden; background: var(--border-strong); border-radius: 1px; }
  .progress::after { content: ''; position: absolute; inset: 0 auto 0 0; width: 40%; background: var(--text-muted); animation: rdp-sweep 1.2s var(--ease-in-out) infinite; }
  @keyframes rdp-fade { from { opacity: 0; } }
  @keyframes rdp-rise { from { opacity: 0; transform: translateY(6px); } }
  @keyframes rdp-sweep { from { transform: translateX(-100%); } to { transform: translateX(250%); } }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: center; }
</style>
