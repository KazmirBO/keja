<script lang="ts">
  // Layers of the screen split above the session views: the outline of the focused pane, boundary
  // handles and drop zones of a dragged tab. The position logic is in `split.ts`, the state in
  // `store.svelte.ts`.
  import { RATIO_STEP, dividerStyle, dropResult, handleSides, handles, paneAt, paneStyle, pointerRatio, ratioRange, rectStyle, rects, zoneAt, zonePreview, type Handle, type Rect, type Size, type SplitError, type Zone } from './split';
  import { dropTab, notify, resizeSplit, splitErrorText, ui } from './store.svelte';
  import { t } from './i18n/index.svelte';

  let { stage, stageSize, dragTab, zones, onDropped }: {
    /** Session area that pointer positions are measured against. */
    stage: HTMLElement | undefined;
    stageSize: Size;
    /** Tab dragged from the tab bar, or `null`. */
    dragTab: string | null;
    /** The zone layer is shown (only while a tab is dragged). */
    zones: boolean;
    /** A drop on a zone ended the tab drag. */
    onDropped: () => void;
  } = $props();

  const paneRects = $derived(rects(ui.layout));
  const splitHandles = $derived(ui.layout && !ui.zoomed ? handles(ui.layout) : []);
  const focusRect = $derived(ui.layout && !ui.zoomed && ui.activeTab ? paneRects.get(ui.activeTab) ?? null : null);

  /** Pointer point in fractions of the session area and the rectangle of the area in pixels. */
  function pointer(e: MouseEvent): { x: number; y: number; box: DOMRect } | null {
    if (!stage) return null;
    const box = stage.getBoundingClientRect();
    if (!box.width || !box.height) return null;
    return { x: (e.clientX - box.left) / box.width, y: (e.clientY - box.top) / box.height, box };
  }

  // Dragging a boundary with the mouse. The ratio changes only after the button is released (until
  // then only the preview line is visible), so that terminals do not send a resize to the servers
  // in every frame.
  let resizing = $state<{ path: string; pointer: number; ratio: number } | null>(null);

  function dividerDown(e: PointerEvent, h: Handle) {
    if (e.button !== 0) return;
    e.preventDefault();
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    resizing = { path: h.path, pointer: e.pointerId, ratio: h.ratio };
  }

  function dividerMove(e: PointerEvent, h: Handle) {
    if (!resizing || resizing.pointer !== e.pointerId || resizing.path !== h.path || !ui.layout) return;
    const at = pointer(e);
    const ratio = at && pointerRatio(ui.layout, h, at.x, at.y, stageSize);
    if (ratio !== null && ratio !== undefined) resizing.ratio = ratio;
  }

  function dividerUp(e: PointerEvent) {
    if (!resizing || resizing.pointer !== e.pointerId) return;
    resizeSplit(resizing.path, resizing.ratio, stageSize);
    resizing = null;
  }

  /** Arrow keys on the handle move the boundary by `RATIO_STEP`. */
  function dividerKey(e: KeyboardEvent, h: Handle) {
    const keys = h.dir === 'row' ? ['ArrowLeft', 'ArrowRight'] : ['ArrowUp', 'ArrowDown'];
    const k = keys.indexOf(e.key);
    if (k < 0) return;
    e.preventDefault();
    resizeSplit(h.path, h.ratio + (k === 0 ? -RATIO_STEP : RATIO_STEP), stageSize);
  }

  /** Range of the handle ratio in percent (ARIA attributes). */
  function dividerRange(h: Handle): { lo: number; hi: number } {
    const r = ui.layout ? ratioRange(ui.layout, h.path, stageSize) : null;
    return { lo: Math.round((r?.lo ?? 0) * 100), hi: Math.round((r?.hi ?? 1) * 100) };
  }

  /** Handle description: pane numbers on both sides, so that a screen reader can tell several
   *  boundaries apart. */
  function dividerLabel(h: Handle): string {
    const s = ui.layout ? handleSides(ui.layout, h) : null;
    return t('shell.split.border', { a: s?.a ?? '', b: s?.b ?? '' });
  }

  // Dragging a tab onto the session area: the zone layer appears only while a tab is dragged and
  // takes the drop instead of the terminal or the RDP canvas. Files dragged from the system do not
  // turn this layer on, so uploading files by dragging onto the terminal works as before.
  let dropHint = $state<{ rect: Rect; error: SplitError | null; zone: Zone } | null>(null);

  $effect(() => {
    if (!zones) dropHint = null;
  });

  /** Pane under the pointer and the zone in it; when zoomed the only target is the focused pane. */
  function dropTarget(e: DragEvent): { target: string; rect: Rect; zone: Zone } | null {
    const at = pointer(e);
    const hit = at && paneAt(ui.layout, ui.zoomed, ui.activeTab, at.x, at.y, paneRects);
    if (!at || !hit) return null;
    const { box } = at;
    const r = hit.rect;
    const px = { left: box.left + r.x * box.width, top: box.top + r.y * box.height, width: r.w * box.width, height: r.h * box.height };
    return { target: hit.tab, rect: r, zone: zoneAt(e.clientX, e.clientY, px) };
  }

  function zonesOver(e: DragEvent) {
    if (!dragTab) return;
    // Handled here, so the drop guard of the window (`dropGuard.ts`) does not touch the event.
    e.preventDefault();
    e.stopPropagation();
    const at = dropTarget(e);
    const r = at ? dropResult(ui.layout, ui.activeTab, at.target, at.zone, dragTab, stageSize) : null;
    const error = r && 'error' in r ? r.error : null;
    // Tab over its own pane: no preview, a drop does nothing.
    dropHint = at && r && error !== 'same' && error !== 'missing' ? { rect: zonePreview(at.rect, at.zone), error, zone: at.zone } : null;
    if (e.dataTransfer) e.dataTransfer.dropEffect = dropHint && !error ? 'move' : 'none';
  }

  function zonesLeave(e: DragEvent) {
    const to = e.relatedTarget;
    if (!(to instanceof Node) || !(e.currentTarget as HTMLElement).contains(to)) dropHint = null;
  }

  function zonesDrop(e: DragEvent) {
    if (!dragTab) return;
    e.preventDefault();
    e.stopPropagation();
    const at = dropTarget(e);
    if (at) {
      const err = dropTab(at.target, at.zone, dragTab, stageSize);
      if (err === 'limit' || err === 'small') notify(splitErrorText(err));
    }
    onDropped();
  }
</script>

{#if focusRect}
  <!-- Focused pane: an outline in two lightness levels (accent and background), so it is visible
    over a light and over a dark RDP desktop in both themes (lightness and thickness, not
    color). -->
  {#key ui.activeTab}
    <div class="pane-focus" style={paneStyle(focusRect)} aria-hidden="true"></div>
  {/key}
{/if}
{#each splitHandles as h (h.path)}
  {@const range = dividerRange(h)}
  {@const ratio = resizing?.path === h.path ? resizing.ratio : h.ratio}
  <!-- A focused handle is a control in ARIA (a separator with a value), Svelte considers it a static
       element. -->
  <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
  <div class="divider {h.dir}" class:moving={resizing?.path === h.path} role="separator" tabindex="0"
    aria-orientation={h.dir === 'row' ? 'vertical' : 'horizontal'} aria-label={dividerLabel(h)}
    aria-valuenow={Math.round(ratio * 100)} aria-valuemin={range.lo} aria-valuemax={range.hi}
    style={dividerStyle(h, ratio)}
    onpointerdown={(e) => dividerDown(e, h)} onpointermove={(e) => dividerMove(e, h)}
    onpointerup={dividerUp} onpointercancel={() => (resizing = null)} onlostpointercapture={() => (resizing = null)}
    onkeydown={(e) => dividerKey(e, h)}
  ></div>
{/each}
{#if zones}
  <div class="drop-zones" role="presentation" ondragenter={zonesOver} ondragover={zonesOver} ondragleave={zonesLeave} ondrop={zonesDrop}>
    {#if dropHint}
      <div class="drop-hint" class:blocked={dropHint.error !== null} style={rectStyle(dropHint.rect)}>
        <span>{dropHint.error ? splitErrorText(dropHint.error) : dropHint.zone === 'center' ? t('shell.split.drop_here') : t('shell.split.drop_new')}</span>
      </div>
    {/if}
  </div>
{/if}

<style>
  /* Split layers above the session views, but below modal windows (`windowStack.svelte.ts`) and
     notifications. The views (`.wrap`) have no z-index of their own, so these layers lie above
     their contents. */
  /* A 2 px ring in the accent color and under it 2 px in the background color: one of the two
     lightness levels always stands out from the pane contents, also from a remote desktop whose
     lightness we do not know. */
  .pane-focus { position: absolute; z-index: 4; pointer-events: none; box-shadow: inset 0 0 0 2px var(--accent), inset 0 0 0 4px var(--bg); animation: focus-in var(--dur) var(--ease-out); }
  /* Re-created when the focus moves to another pane, so the outline fades in there (the panes themselves do not move). */
  @keyframes focus-in { from { opacity: 0; } }
  .divider { position: absolute; z-index: 5; touch-action: none; }
  .divider.row { cursor: col-resize; }
  .divider.column { cursor: row-resize; }
  /* Boundary line in the middle of the handle strip (the strip lies in the gap between panes);
     while dragging and with focus it is thicker and lighter. */
  .divider::after { content: ''; position: absolute; background: var(--border-strong); transition: background-color var(--dur-fast) var(--ease-out), left var(--dur-fast) var(--ease-out), top var(--dur-fast) var(--ease-out), width var(--dur-fast) var(--ease-out), height var(--dur-fast) var(--ease-out); }
  .divider.row::after { top: 0; bottom: 0; left: 3px; width: 2px; }
  .divider.column::after { left: 0; right: 0; top: 3px; height: 2px; }
  .divider:hover::after, .divider.moving::after, .divider:focus-visible::after { background: var(--text); }
  .divider.row:focus-visible::after, .divider.row.moving::after { left: 2px; width: 4px; }
  .divider.column:focus-visible::after, .divider.column.moving::after { top: 2px; height: 4px; }
  .divider:focus { outline: none; }
  .drop-zones { position: absolute; inset: 0; z-index: 6; }
  /* The hint is one element for the whole drag: moving between zones eases its rectangle (this layer
     is separate from the panes), the first appearance fades in. */
  @keyframes hint-in { from { opacity: 0; } }
  /* Preview of the tab position: a solid outline and dimming, and an unavailable zone a dashed outline
     and a description. */
  .drop-hint { position: absolute; pointer-events: none; display: grid; place-items: center; box-sizing: border-box; border: 2px solid var(--text); border-radius: var(--radius-control); background: color-mix(in srgb, var(--panel) 55%, transparent); animation: hint-in var(--dur-fast) var(--ease-out); transition: left var(--dur) var(--ease-out), top var(--dur) var(--ease-out), width var(--dur) var(--ease-out), height var(--dur) var(--ease-out), border-color var(--dur-fast), background-color var(--dur-fast); }
  .drop-hint.blocked { border-style: dashed; border-color: var(--text-muted); background: color-mix(in srgb, var(--terminal) 40%, transparent); }
  .drop-hint span { padding: 6px 10px; border: 1px solid var(--border-strong); border-radius: var(--radius-control); background: var(--panel); }
</style>
