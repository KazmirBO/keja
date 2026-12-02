<script lang="ts">
  // Warstwy podziału ekranu nad widokami sesji: obramowanie panelu z fokusem, uchwyty granic
  // i strefy upuszczania przeciąganej karty. Logika położenia jest w `split.ts`, stan w `store.svelte.ts`.
  import { RATIO_STEP, dividerStyle, dropResult, handleSides, handles, paneAt, paneStyle, pointerRatio, ratioRange, rectStyle, rects, zoneAt, zonePreview, type Handle, type Rect, type Size, type SplitError, type Zone } from './split';
  import { dropTab, notify, resizeSplit, splitErrorText, ui } from './store.svelte';
  import { t } from './i18n/index.svelte';

  let { stage, stageSize, dragTab, zones, onDropped }: {
    /** Obszar sesji, względem którego liczone są położenia wskaźnika. */
    stage: HTMLElement | undefined;
    stageSize: Size;
    /** Przeciągana karta z paska kart albo `null`. */
    dragTab: string | null;
    /** Warstwa stref jest pokazana (tylko w czasie przeciągania karty). */
    zones: boolean;
    /** Upuszczenie na strefę zakończyło przeciąganie karty. */
    onDropped: () => void;
  } = $props();

  const paneRects = $derived(rects(ui.layout));
  const splitHandles = $derived(ui.layout && !ui.zoomed ? handles(ui.layout) : []);
  const focusRect = $derived(ui.layout && !ui.zoomed && ui.activeTab ? paneRects.get(ui.activeTab) ?? null : null);

  /** Punkt wskaźnika w ułamkach obszaru sesji i prostokąt obszaru w pikselach. */
  function pointer(e: MouseEvent): { x: number; y: number; box: DOMRect } | null {
    if (!stage) return null;
    const box = stage.getBoundingClientRect();
    if (!box.width || !box.height) return null;
    return { x: (e.clientX - box.left) / box.width, y: (e.clientY - box.top) / box.height, box };
  }

  // Przeciąganie granicy myszą. Proporcja zmienia się dopiero po puszczeniu przycisku (do tego czasu
  // widać tylko linię podglądu), żeby terminale nie wysyłały serwerom zmiany rozmiaru w każdej klatce.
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

  /** Strzałki na uchwycie przesuwają granicę o `RATIO_STEP`. */
  function dividerKey(e: KeyboardEvent, h: Handle) {
    const keys = h.dir === 'row' ? ['ArrowLeft', 'ArrowRight'] : ['ArrowUp', 'ArrowDown'];
    const k = keys.indexOf(e.key);
    if (k < 0) return;
    e.preventDefault();
    resizeSplit(h.path, h.ratio + (k === 0 ? -RATIO_STEP : RATIO_STEP), stageSize);
  }

  /** Zakres proporcji uchwytu w procentach (atrybuty ARIA). */
  function dividerRange(h: Handle): { lo: number; hi: number } {
    const r = ui.layout ? ratioRange(ui.layout, h.path, stageSize) : null;
    return { lo: Math.round((r?.lo ?? 0) * 100), hi: Math.round((r?.hi ?? 1) * 100) };
  }

  /** Opis uchwytu: numery paneli po obu stronach, żeby czytnik ekranu rozróżnił kilka granic. */
  function dividerLabel(h: Handle): string {
    const s = ui.layout ? handleSides(ui.layout, h) : null;
    return t('shell.split.border', { a: s?.a ?? '', b: s?.b ?? '' });
  }

  // Przeciąganie karty na obszar sesji: warstwa stref pojawia się tylko w czasie przeciągania karty
  // i przyjmuje upuszczenie zamiast terminala albo kanwy RDP. Pliki przeciągane z systemu tej warstwy
  // nie włączają, więc wysyłanie plików przeciągnięciem na terminal działa jak dotąd.
  let dropHint = $state<{ rect: Rect; error: SplitError | null; zone: Zone } | null>(null);

  $effect(() => {
    if (!zones) dropHint = null;
  });

  /** Panel pod wskaźnikiem i strefa w nim; przy powiększeniu jedynym celem jest panel z fokusem. */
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
    // Obsłużone tutaj, więc ochrona upuszczeń w oknie (`dropGuard.ts`) zdarzenia nie rusza.
    e.preventDefault();
    e.stopPropagation();
    const at = dropTarget(e);
    const r = at ? dropResult(ui.layout, ui.activeTab, at.target, at.zone, dragTab, stageSize) : null;
    const error = r && 'error' in r ? r.error : null;
    // Karta nad własnym panelem: bez podglądu, upuszczenie nic nie robi.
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
  <!-- Panel z fokusem: obramowanie w dwóch jasnościach (akcent i tło), więc widać je nad jasnym
    i nad ciemnym pulpitem RDP w obu motywach (jasność i grubość, nie kolor). -->
  <div class="pane-focus" style={paneStyle(focusRect)} aria-hidden="true"></div>
{/if}
{#each splitHandles as h (h.path)}
  {@const range = dividerRange(h)}
  {@const ratio = resizing?.path === h.path ? resizing.ratio : h.ratio}
  <!-- Uchwyt z fokusem to w ARIA kontrolka (separator z wartością), Svelte uznaje go za element statyczny. -->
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
  /* Warstwy podziału nad widokami sesji, ale pod oknami modalnymi (z-index 50) i powiadomieniami.
     Widoki (`.wrap`) nie mają własnego z-index, więc te warstwy leżą nad ich zawartością. */
  /* Pierścień 2 px w kolorze akcentu i pod nim 2 px w kolorze tła: jedna z dwóch jasności zawsze
     odcina się od treści panelu, także od zdalnego pulpitu, którego jasności nie znamy. */
  .pane-focus { position: absolute; z-index: 4; pointer-events: none; box-shadow: inset 0 0 0 2px var(--accent), inset 0 0 0 4px var(--bg); }
  .divider { position: absolute; z-index: 5; touch-action: none; }
  .divider.row { cursor: col-resize; }
  .divider.column { cursor: row-resize; }
  /* Linia granicy w środku pasa uchwytu (pas leży w szczelinie między panelami); w trakcie
     przeciągania i z fokusem jest grubsza i jaśniejsza. */
  .divider::after { content: ''; position: absolute; background: var(--border-strong); }
  .divider.row::after { top: 0; bottom: 0; left: 3px; width: 2px; }
  .divider.column::after { left: 0; right: 0; top: 3px; height: 2px; }
  .divider:hover::after, .divider.moving::after, .divider:focus-visible::after { background: var(--text); }
  .divider.row:focus-visible::after, .divider.row.moving::after { left: 2px; width: 4px; }
  .divider.column:focus-visible::after, .divider.column.moving::after { top: 2px; height: 4px; }
  .divider:focus { outline: none; }
  .drop-zones { position: absolute; inset: 0; z-index: 6; }
  /* Podgląd miejsca karty: obrys ciągły i przyciemnienie, a strefa niedostępna obrys przerywany i opis. */
  .drop-hint { position: absolute; pointer-events: none; display: grid; place-items: center; box-sizing: border-box; border: 2px solid var(--text); border-radius: var(--radius-control); background: color-mix(in srgb, var(--panel) 55%, transparent); }
  .drop-hint.blocked { border-style: dashed; border-color: var(--text-muted); background: color-mix(in srgb, var(--terminal) 40%, transparent); }
  .drop-hint span { padding: 6px 10px; border: 1px solid var(--border-strong); border-radius: var(--radius-control); background: var(--panel); }
</style>
