<script lang="ts">
  import { onMount, tick, untrack } from 'svelte';
  import { api, connectVnc, vncClose, vncSend, type Id, type VncControl, type VncInput } from './api';
  import Icon from './Icon.svelte';
  import { t } from './i18n/index.svelte';
  import { DEFAULT_BAR, anchorBar, barStyle, clampBar } from './rdpBar';
  import { pixelAt, shownSize } from './rdpSize';
  import { followDensity } from './density';
  import { pointerCursor, validPointer, type PointerShape } from './rdpPointer';
  import { createRenderer, type RdpRenderer } from './rdpCanvas';
  import { system } from './platform';
  import { matchAppAction } from './shortcuts';
  import { buttonMask, createKeyTracker, CTRL_ALT_DEL, CTRL_HOLD, wheelBit, type KeyMessage } from './vncKeys';
  import { cancelPasswordPrompts, closeTab, endFullscreenZoom, focusPane, host as hostById, modalOpen, needsPassword, reconnect, requestPassword, setRdpBar, setTabLive, ui, zoomForFullscreen } from './store.svelte';
  import { busyOutside, releaseFocusInside } from './focus';

  // A VNC session in the frames of an RDP one (`RdpView.svelte`): the same drawing, panel and
  // overlay, without key capture, clipboard and resolution changes (the server sets the desktop
  // size). `visible`, `active` and `place` as in `RdpView`.
  let { tabId, hostId, visible, active, place = '' }: { tabId: string; hostId: Id; visible: boolean; active: boolean; place?: string } = $props();

  let wrap: HTMLDivElement;
  let stage: HTMLDivElement;
  let canvas: HTMLCanvasElement = $state.raw(null!);
  let renderer: RdpRenderer | null = null;
  let closed = false;
  let switching = false;
  let canvasGen = $state(0);
  let desk = $state({ width: 0, height: 0 });
  let box = $state({ width: 0, height: 0 });
  /** The desktop size is the server's, so the image starts fitted to the window; the panel button
   *  shows it 1:1 (a larger desktop scrolls). */
  let scaled = $state(true);
  /** Physical pixels in one CSS pixel, as in `RdpView`. */
  let ratio = $state(window.devicePixelRatio);
  const shown = $derived(shownSize(desk, box, scaled, ratio));
  let shape = $state.raw<PointerShape | null>(null);
  const cursor = $derived(shape ? pointerCursor(shape, ratio) : '');
  let status = $state<'connecting' | 'connected' | 'closed' | 'error'>('connecting');
  let message = $state('');
  let sessionId = $state<string | null>(null);
  const keys = createKeyTracker(system());
  let holdTimer: ReturnType<typeof setTimeout> | undefined;
  /** Pressed mouse buttons as the RFB mask, and the last pointer position. */
  let mask = 0;
  let at = { x: 0, y: 0 };
  let wheelRest = { x: 0, y: 0 };
  let pendingMove = false;

  const send = (input: VncInput) => sessionId && void vncSend(sessionId, input);
  const pointer = (buttons: number) => send({ t: 'pointer', ...at, buttons });
  const sendKeys = (messages: KeyMessage[]) => messages.forEach((m) => send({ t: 'key', ...m }));
  /** A modifier held back (`vncKeys.ts`: the left Ctrl of AltGr, Option) goes out before the mouse is used with it. */
  const flushKeys = () => sendKeys(keys.flush());

  function toRemote(e: MouseEvent) {
    const r = canvas.getBoundingClientRect();
    return { x: pixelAt(e.clientX, r.left, r.width, canvas.width), y: pixelAt(e.clientY, r.top, r.height, canvas.height) };
  }

  function onMove(e: MouseEvent) {
    at = toRemote(e);
    // Moves are collected into one message per frame.
    if (pendingMove) return;
    pendingMove = true;
    requestAnimationFrame(() => {
      pendingMove = false;
      pointer(mask);
    });
  }

  function onButton(e: MouseEvent) {
    e.preventDefault();
    canvas.focus();
    at = toRemote(e);
    const next = buttonMask(e.buttons);
    if (next === mask) return;
    flushKeys();
    mask = next;
    pointer(mask);
  }

  /** Full wheel notches from the delta, as in `RdpView`; smooth scrolling collects a remainder. */
  function wheelSteps(delta: number, mode: number, axis: 'x' | 'y'): number {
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
    flushKeys();
    at = toRemote(e);
    // A notch in RFB is a press and a release of the wheel "button"; at most 5 per event.
    const y = Math.max(-5, Math.min(5, wheelSteps(e.deltaY, e.deltaMode, 'y')));
    const x = Math.max(-5, Math.min(5, wheelSteps(e.deltaX, e.deltaMode, 'x')));
    for (const [steps, vertical] of [[y, true], [x, false]] as const) {
      const bit = wheelBit(vertical, steps > 0);
      for (let i = 0; i < Math.abs(steps); i++) {
        pointer(mask | bit);
        pointer(mask);
      }
    }
  }

  function onKey(e: KeyboardEvent, down: boolean) {
    // Without a session the keys stay with the interface: Tab goes to the buttons over the image.
    if (status !== 'connected') return;
    // Application shortcuts stay local, like in an RDP session without key capture. The release of
    // a key whose press went to the session goes there too, as in `RdpView`.
    if ((down || !keys.has(e.code)) && matchAppAction(ui.doc?.settings, e)) return;
    const messages = keys.event(e.code, e.key, down, e.timeStamp, e);
    if (messages === null) return;
    e.preventDefault();
    e.stopPropagation();
    sendKeys(messages);
    clearTimeout(holdTimer);
    if (keys.holding()) holdTimer = setTimeout(flushKeys, CTRL_HOLD);
  }

  function releaseAll() {
    sendKeys(keys.releaseAll());
    if (mask) {
      mask = 0;
      pointer(0);
    }
  }

  function sendCtrlAltDel() {
    for (const keysym of CTRL_ALT_DEL) send({ t: 'key', keysym, down: true });
    for (const keysym of [...CTRL_ALT_DEL].reverse()) send({ t: 'key', keysym, down: false });
    canvas.focus();
  }

  function resizeCanvas(w: number, h: number) {
    desk = { width: w, height: h };
    canvas.width = w;
    canvas.height = h;
    renderer?.resize(w, h);
  }

  async function startRenderer(gpu: boolean) {
    renderer?.dispose();
    renderer = createRenderer(canvas, gpu, requestAnimationFrame, () => void lostGpu());
    if (!renderer) {
      canvasGen++;
      await tick();
      if (closed || !canvas) return;
      renderer = createRenderer(canvas, false, requestAnimationFrame, () => {});
    }
    if (desk.width && desk.height) resizeCanvas(desk.width, desk.height);
  }

  /** A lost WebGL context: a new canvas in 2D, and the session sends its whole image again. */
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

  const room = () => ({ width: stage.offsetWidth, height: stage.offsetHeight });

  let fullscreen = $state(false);
  let zoomedForFullscreen = false;

  // The panel shares its position with RDP sessions (`ui.rdpBar`).
  let bar = $state<HTMLDivElement>();
  let barWidth = $state(0);
  let barHeight = $state(0);
  let drag = $state<{ left: number; top: number } | null>(null);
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
    if (grip.moved) setRdpBar(anchorBar(drag.left, drag.top, barSize(), viewSize()));
    drag = null;
    canvas.focus();
  }

  $effect(() => setTabLive(tabId, status === 'connected'));

  // Nobody sees a hidden session, so the server is not asked for its changes; after showing it
  // sends what changed in the meantime.
  $effect(() => {
    if (sessionId) send({ t: 'visible', visible });
  });

  $effect(() => {
    if (status !== 'connected') drag = null;
  });

  function applyPointer(c: VncControl) {
    shape = c.t === 'pointer' ? validPointer(c) : null;
  }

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

  $effect(() => {
    void ui.sessionFocus;
    if (active && status === 'connected') queueMicrotask(() => !modalOpen() && !busyOutside(wrap, document.activeElement) && canvas?.focus());
    if (!active) releaseAll();
    if (!active) untrack(() => !modalOpen() && releaseFocusInside(wrap, document.activeElement as HTMLElement | null));
  });

  onMount(() => {
    let disposed = false;
    // Closing the tab while it connects ends the attempt in the backend as well.
    const connecting = crypto.randomUUID();
    box = room();
    void startRenderer(ui.gpu);

    const attempt = (password: string | null): Promise<string> =>
      connectVnc(
        hostId, password, connecting,
        (x, y, w, h, rgba) => renderer?.draw(x, y, w, h, rgba),
        (c) => {
          if (c.t === 'connected' || c.t === 'resized') {
            resizeCanvas(c.width, c.height);
            status = 'connected';
            box = room();
            if (active) queueMicrotask(() => !modalOpen() && !busyOutside(wrap, document.activeElement) && canvas?.focus());
          } else if (c.t === 'pointer' || c.t === 'pointer_default') {
            applyPointer(c);
          } else if (c.t === 'closed') {
            status = 'closed';
            message = t('shell.session.ended', { reason: c.reason });
          }
        },
      ).catch(async (e) => {
        // No saved password, or the saved one was rejected: asked for this session.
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
          void vncClose(id);
          return;
        }
        sessionId = id;
      })
      .catch((e) => {
        status = 'error';
        message = String(e);
      });

    const observer = new ResizeObserver(() => (box = room()));
    observer.observe(stage);
    const endDensity = followDensity(() => {
      ratio = window.devicePixelRatio;
      box = room();
    });

    return () => {
      disposed = true;
      closed = true;
      clearTimeout(holdTimer);
      renderer?.dispose();
      renderer = null;
      cancelPasswordPrompts(tabId);
      observer.disconnect();
      endDensity();
      if (fullscreen) void import('@tauri-apps/api/window').then((m) => m.getCurrentWindow().setFullscreen(false)).catch(() => {});
      if (zoomedForFullscreen) endFullscreenZoom();
      if (sessionId) void vncClose(sessionId);
      else void api.cancelConnect(connecting).catch(() => {});
    };
  });
</script>

<svelte:window onblur={releaseAll} />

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
      onmousedown={onButton}
      onmouseup={onButton}
      onwheel={onWheel}
      oncontextmenu={(e) => e.preventDefault()}
      onkeydown={(e) => onKey(e, true)}
      onkeyup={(e) => onKey(e, false)}
      onblur={releaseAll}
    ></canvas>
    {/key}
  </div>
  {#if status === 'connected'}
    <div class="bar" class:dragging={drag !== null} style={barCss} bind:this={bar} bind:offsetWidth={barWidth} bind:offsetHeight={barHeight}>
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
      <button class="icon-btn" title={fullscreen ? t('shell.rdp.exit_fullscreen') : t('shell.rdp.fullscreen')} aria-label={fullscreen ? t('shell.rdp.exit_fullscreen') : t('shell.rdp.fullscreen')} onclick={toggleFullscreen}>
        <Icon name="fullscreen" size={18} />
      </button>
      <button
        class="icon-btn toggle"
        class:on={scaled}
        aria-pressed={scaled}
        title={t(scaled ? 'shell.vnc.scale_on' : 'shell.vnc.scale_off')}
        aria-label={t('shell.rdp.scale_label')}
        onclick={() => {
          scaled = !scaled;
          canvas.focus();
        }}
      >
        <Icon name="scale" size={18} />
      </button>
      <button class="icon-btn" title="Ctrl+Alt+Del" aria-label={t('shell.rdp.send_cad')} onclick={sendCtrlAltDel}>
        <Icon name="ctrl-alt-del" size={18} />
      </button>
    </div>
  {:else}
    <div class="overlay" role="status">
      <div class="card">
        {#key status}
          {#if status === 'connecting'}
            <Icon name="plug" size={28} />
            <p>{t('shell.session.connecting')}</p>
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
  /* The same rules as `RdpView.svelte`: no own stacking context on `.wrap`. */
  .wrap { position: absolute; inset: 0; background: var(--terminal); overflow: hidden; }
  .wrap.hidden { visibility: hidden; pointer-events: none; }
  .stage { position: absolute; inset: 0; overflow: auto; }
  .stage.scaled { overflow: hidden; display: grid; place-items: center; }
  canvas { display: block; outline-offset: -2px; background: #000; cursor: default; }
  .bar { position: absolute; display: flex; gap: 4px; padding: 4px; background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-control); opacity: 0.35; transition: opacity var(--dur) var(--ease-out); animation: vnc-fade var(--dur-slow) var(--ease-out); }
  .bar .icon-btn { transition: background var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease-out), transform var(--dur-fast) var(--ease-out); }
  .bar .icon-btn:hover:not(:disabled) { transform: translateY(-1px); }
  .bar .icon-btn:active:not(:disabled) { transform: none; }
  .icon-btn.toggle.on { background: var(--accent); color: var(--on-accent); border-color: var(--text); box-shadow: inset 0 0 0 1px var(--on-accent); }
  .icon-btn.toggle.on:hover:not(:disabled) { background: var(--accent); filter: brightness(1.1); }
  .bar:hover, .bar:focus-within, .bar.dragging { opacity: 1; }
  .bar.dragging { transition: none; }
  .grip { width: 12px; align-self: stretch; cursor: grab; touch-action: none; user-select: none; border-radius: var(--radius-badge);
    background-image: radial-gradient(circle, var(--text-muted) 1px, transparent 1.5px), radial-gradient(circle, var(--text-muted) 1px, transparent 1.5px);
    background-size: 4px 6px; background-repeat: repeat-y; background-position: 2px center, 7px center; }
  .grip:hover { background-color: var(--hover); }
  .bar.dragging .grip { cursor: grabbing; }
  .overlay { position: absolute; inset: 0; display: grid; place-items: center; background: color-mix(in srgb, var(--terminal) 80%, transparent); animation: vnc-fade var(--dur) var(--ease-out); }
  .card { display: flex; flex-direction: column; align-items: center; gap: 12px; max-width: min(460px, calc(100% - 66px)); text-align: center; padding: 24px; border: 1px solid var(--border-strong); border-radius: var(--radius-window); background: var(--panel); animation: vnc-rise var(--dur-slow) var(--ease-out); }
  .card p { margin: 0; overflow-wrap: anywhere; }
  .card > :global(*) { animation: vnc-fade var(--dur) var(--ease-out); }
  .progress { position: relative; width: 120px; height: 2px; overflow: hidden; background: var(--border-strong); border-radius: 1px; }
  .progress::after { content: ''; position: absolute; inset: 0 auto 0 0; width: 40%; background: var(--text-muted); animation: vnc-sweep 1.2s var(--ease-in-out) infinite; }
  @keyframes vnc-fade { from { opacity: 0; } }
  @keyframes vnc-rise { from { opacity: 0; transform: translateY(6px); } }
  @keyframes vnc-sweep { from { transform: translateX(-100%); } to { transform: translateX(250%); } }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: center; }
</style>
