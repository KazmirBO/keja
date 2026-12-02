<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { listen } from '@tauri-apps/api/event';
  import type { FolderView, HostView, Id, QuitRequest, TrustRequest } from './lib/api';
  import type { SettingsCategory } from './lib/settings/categories';
  import FolderDialog from './lib/FolderDialog.svelte';
  import HostDialog, { type Prefill } from './lib/HostDialog.svelte';
  import NotificationsDialog from './lib/NotificationsDialog.svelte';
  import PasswordPrompt from './lib/PasswordPrompt.svelte';
  import Icon from './lib/Icon.svelte';
  import Modal from './lib/Modal.svelte';
  import QuickConnect from './lib/QuickConnect.svelte';
  import SettingsDialog from './lib/SettingsDialog.svelte';
  import Sidebar from './lib/Sidebar.svelte';
  import RdpView from './lib/RdpView.svelte';
  import Terminal from './lib/Terminal.svelte';
  import TrustDialog from './lib/TrustDialog.svelte';
  import Unlock from './lib/Unlock.svelte';
  import { allowedWithModal, binding, matchAppAction, tabNumber } from './lib/shortcuts';
  import { api } from './lib/api';
  import { edgeScrollSpeed } from './lib/tree';
  import { RATIO_STEP, dropResult, handles, panes, placement, ratioRange, rectStyle, rects, zoneAt, zonePreview, type Dir, type Handle, type Rect, type SplitError, type Zone } from './lib/split';
  import { pieces, t, tn } from './lib/i18n/index.svelte';
  import { answerCloseTabs, applyTheme, canSplitWith, cyclePane, dropTab, endSplit, host as hostById, init, lockVault, modalOpen, moveTab, moveTabNextTo, notify, onLocked, openHost, reconnect, resizeSplit, selectTab, splitErrorText, splitWith, terminalAction, refreshSync, reportActivity, requestCloseTabs, toggleZoom, ui, unsplitTab } from './lib/store.svelte';

  type Dialog =
    | { kind: 'host'; host: HostView | null; folder: Id | null; prefill?: Prefill | null; copy?: HostView | null }
    | { kind: 'folder'; folder: FolderView | null; parent: Id | null }
    | { kind: 'settings'; category?: SettingsCategory; exportFolder?: Id }
    | { kind: 'notices' }
    | { kind: 'quick' }
    | { kind: 'link'; host: HostView; target: string };
  let dialog = $state<Dialog | null>(null);
  let trustQueue = $state<TrustRequest[]>([]);

  onMount(() => {
    init().catch((e) => notify(String(e), true));
    const unlisten = listen<TrustRequest>('trust-request', (e) => trustQueue.push(e.payload));
    // Blokada z zasobnika (albo z innego miejsca w backendzie): chowamy drzewo, karty i okna.
    const unlistenLock = listen('vault-locked', () => onLocked());
    // Pytanie o zaufanie wygasło po stronie backendu (120 s): okno znika, połączenie i tak padło.
    const unlistenExpired = listen<string>('trust-expired', (e) => {
      trustQueue = trustQueue.filter((r) => r.id !== e.payload);
    });
    // Kolejne uruchomienie z linkiem: odbieramy go od razu, a przy zablokowanym pliku czeka do odblokowania.
    const unlistenLink = listen('open-link', () => {
      if (ui.phase === 'unlocked') takeLink();
      else notify(t('shell.app.link_waiting'));
    });
    // Backend pyta o zakończenie programu, gdy są otwarte sesje i włączono `confirm_quit`.
    const unlistenQuit = listen<QuitRequest>('quit-requested', (e) => (ui.quitConfirm = e.payload));
    const media = matchMedia('(prefers-color-scheme: light)');
    const onScheme = () => applyTheme(ui.doc?.settings);
    media.addEventListener('change', onScheme);
    return () => {
      void unlisten.then((f) => f());
      void unlistenLock.then((f) => f());
      void unlistenExpired.then((f) => f());
      void unlistenLink.then((f) => f());
      void unlistenQuit.then((f) => f());
      media.removeEventListener('change', onScheme);
    };
  });

  /** Środkowy przycisk myszy na karcie zamyka ją jak w przeglądarce (z pytaniem, jeśli jest włączone). */
  function tabMiddleClick(e: MouseEvent, id: string) {
    if (e.button !== 1) return;
    e.preventDefault();
    requestCloseTabs([id]);
  }

  /** Wciśnięcie środkowego przycisku włącza w części systemów przewijanie albo wklejanie: na karcie tego nie chcemy. */
  function tabMiddleDown(e: MouseEvent) {
    if (e.button === 1) e.preventDefault();
  }

  /** Link czeka w backendzie, aż użytkownik zamknie otwarte okno. */
  let linkWaiting = $state(false);

  /**
   * Odbiera link czekający w backendzie. Link przychodzi z zewnątrz w dowolnej chwili, więc przy
   * otwartym oknie (formularz z niezapisanymi zmianami, ustawienia z kodami zapasowymi pokazanymi
   * jeden raz) zostaje w backendzie do jego zamknięcia, zamiast podmienić okno.
   */
  function takeLink() {
    if (modalOpen()) {
      if (!linkWaiting) notify(t('shell.app.link_after_dialog'));
      linkWaiting = true;
      return;
    }
    linkWaiting = false;
    void api
      .takePendingLink()
      .then((url) => {
        if (url) void openLink(url);
      })
      .catch(() => {});
  }

  // Odłożony link otwiera się po zamknięciu ostatniego okna (okna mają różne źródła, więc sprawdzamy
  // obecność okna w dokumencie, jak `modalOpen`).
  $effect(() => {
    if (!linkWaiting || ui.phase !== 'unlocked') return;
    const timer = setInterval(() => {
      if (!modalOpen()) takeLink();
    }, 500);
    return () => clearInterval(timer);
  });

  async function openLink(url: string) {
    try {
      const l = await api.resolveLink(url);
      const existing = l.matching_host ? hostById(l.matching_host) : undefined;
      // Link nigdy nie łączy sam: pokazujemy pasujący host w drzewie i pytamy.
      if (existing) {
        ui.reveal = existing.id;
        dialog = { kind: 'link', host: existing, target: `${l.host}:${l.resolved_port}` };
        return;
      }
      dialog = {
        kind: 'host', host: null, folder: null,
        prefill: { protocol: l.protocol, address: l.host, port: l.port, username: l.username, domain: l.domain },
      };
    } catch (e) {
      notify(String(e), true);
    }
  }

  // Po blokadzie nie zostają otwarte okna ani prośby o zaufanie, które wróciłyby po odblokowaniu.
  $effect(() => {
    if (ui.phase !== 'unlocked') {
      dialog = null;
      trustQueue = [];
      // Odłożony link zostaje w backendzie i otworzy się po odblokowaniu.
      linkWaiting = false;
    }
  });

  // Link z wiersza poleceń czeka na odblokowanie pliku.
  $effect(() => {
    if (ui.phase === 'unlocked') {
      untrack(takeLink);
      const timer = setInterval(() => void refreshSync(), 30_000);
      return () => clearInterval(timer);
    }
  });

  function keydown(e: KeyboardEvent) {
    if (ui.phase !== 'unlocked') return;
    const action = matchAppAction(ui.doc?.settings, e);
    if (!action) return;
    // Przy otwartym oknie modalnym działa tylko blokada pliku.
    if (modalOpen() && !allowedWithModal(action)) return;
    e.preventDefault();
    const tabs = ui.tabs;
    const i = tabs.findIndex((t) => t.id === ui.activeTab);
    switch (action) {
      case 'quick_connect': dialog = { kind: 'quick' }; break;
      case 'close_tab': if (ui.activeTab) requestCloseTabs([ui.activeTab]); break;
      case 'new_host': dialog = { kind: 'host', host: null, folder: null }; break;
      case 'next_tab': if (tabs.length) selectTab(tabs[(i + 1) % tabs.length].id); break;
      case 'prev_tab': if (tabs.length) selectTab(tabs[(i - 1 + tabs.length) % tabs.length].id); break;
      case 'lock': void lockVault(); break;
      case 'settings': dialog = { kind: 'settings' }; break;
      case 'reconnect_tab': if (ui.activeTab) reconnect(ui.activeTab); break;
      case 'duplicate_tab': {
        const host = tabs[i] && hostById(tabs[i].hostId);
        if (host) openHost(host, { tab: tabs[i].id, stage: stageSize });
        break;
      }
      case 'move_tab_left': if (ui.activeTab) moveTab(ui.activeTab, -1); break;
      case 'toggle_files': if (ui.activeTab) terminalAction(ui.activeTab)?.toggleFiles(); break;
      case 'move_tab_right': if (ui.activeTab) moveTab(ui.activeTab, 1); break;
      case 'split_right': splitAction('row'); break;
      case 'split_down': splitAction('column'); break;
      case 'next_pane': cyclePane(1); break;
      case 'prev_pane': cyclePane(-1); break;
      case 'zoom_pane': toggleZoom(); break;
      case 'end_split': endSplit(); break;
      case 'focus_search': {
        const search = document.getElementById('host-search');
        if (search instanceof HTMLInputElement) {
          search.focus();
          search.select();
        }
        break;
      }
      default: {
        const n = tabNumber(action);
        if (n !== null && tabs[n - 1]) selectTab(tabs[n - 1].id);
      }
    }
  }

  /** Menu przeglądarki (Wstecz, Odśwież, Drukuj) nie ma sensu w aplikacji, więc zostaje tylko tam,
   * gdzie daje kopiowanie i wklejanie: w polach tekstowych i w terminalu (xterm podstawia pod
   * wskaźnik własne pole tekstowe). Własne menu aplikacji (drzewo hostów) obsługują swoje elementy. */
  function contextmenu(e: MouseEvent) {
    const target = e.target;
    if (target instanceof Element && target.closest('input, textarea, [contenteditable]')) return;
    e.preventDefault();
  }

  // Menu karty pod prawym przyciskiem myszy.
  let tabMenu = $state<{ x: number; y: number; tabId: string } | null>(null);
  const menuTab = $derived(tabMenu ? ui.tabs.find((t) => t.id === tabMenu!.tabId) : undefined);
  const menuTabHost = $derived(menuTab ? hostById(menuTab.hostId) : undefined);

  function openTabMenu(e: MouseEvent, tabId: string) {
    e.preventDefault();
    tabMenu = { x: Math.min(e.clientX, innerWidth - 220), y: Math.min(e.clientY, innerHeight - 200), tabId };
  }

  /** Zamyka wszystkie karty poza wskazaną (`null` zamyka wszystkie). */
  function closeTabsExcept(keep: string | null) {
    requestCloseTabs(ui.tabs.filter((t) => t.id !== keep).map((t) => t.id));
  }

  // Pasek kart: karty zwężają się, a gdy i to nie wystarcza, pasek przewija się bez widocznego suwaka.
  let tabsEl = $state<HTMLDivElement>();

  /** Kółko myszy przewija pasek kart w poziomie, gdy karty się nie mieszczą. */
  function tabsWheel(e: WheelEvent) {
    if (!tabsEl || e.deltaY === 0 || tabsEl.scrollWidth <= tabsEl.clientWidth) return;
    e.preventDefault();
    tabsEl.scrollLeft += e.deltaY;
  }

  // Widoki sesji w kolejności otwarcia, niezależnie od kolejności kart: przestawienie karty nie
  // przenosi wtedy widoku w dokumencie, więc terminal ani pulpit nie tracą fokusu. Podział ekranu też
  // nie zmienia tej kolejności: panel dostaje tylko położenie i rozmiar w stylu widoku.
  const stageTabs = $derived([...ui.tabs].sort((a, b) => a.seq - b.seq));

  // Podział ekranu (`split.ts`). Obszar sesji w pikselach służy do sprawdzania minimalnego rozmiaru panelu.
  let stageEl = $state<HTMLDivElement>();
  let stageW = $state(0);
  let stageH = $state(0);
  const stageSize = $derived({ width: stageW, height: stageH });
  const paneRects = $derived(rects(ui.layout));
  const paneList = $derived(panes(ui.layout));
  const splitHandles = $derived(ui.layout && !ui.zoomed ? handles(ui.layout) : []);
  const focusRect = $derived(ui.layout && !ui.zoomed && ui.activeTab ? paneRects.get(ui.activeTab) ?? null : null);

  /** Podział z menu karty albo ze skrótu; odmowę zgłasza powiadomienie. */
  function splitAction(dir: Dir, tab?: string) {
    const e = splitWith(dir, stageSize, tab);
    if (e) notify(e === 'no_tab' ? t('shell.split.no_tab') : splitErrorText(e));
  }

  /** Położenie uchwytu granicy: pas 8 px na linii podziału, w obrębie dzielonego obszaru. */
  function dividerStyle(h: Handle, ratio: number): string {
    const pct = (v: number) => `${+(v * 100).toFixed(4)}%`;
    return h.dir === 'row'
      ? `left: calc(${pct(h.rect.x + h.rect.w * ratio)} - 4px); top: ${pct(h.rect.y)}; width: 8px; height: ${pct(h.rect.h)};`
      : `top: calc(${pct(h.rect.y + h.rect.h * ratio)} - 4px); left: ${pct(h.rect.x)}; height: 8px; width: ${pct(h.rect.w)};`;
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
    if (!resizing || resizing.pointer !== e.pointerId || resizing.path !== h.path || !stageEl || !ui.layout) return;
    const s = stageEl.getBoundingClientRect();
    const raw = h.dir === 'row'
      ? (e.clientX - s.left - h.rect.x * s.width) / (h.rect.w * s.width)
      : (e.clientY - s.top - h.rect.y * s.height) / (h.rect.h * s.height);
    const range = ratioRange(ui.layout, h.path, stageSize);
    if (!range || !Number.isFinite(raw)) return;
    resizing.ratio = Math.min(range.hi, Math.max(range.lo, raw));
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

  // Przeciąganie karty na obszar sesji: warstwa stref pojawia się tylko w czasie przeciągania karty
  // i przyjmuje upuszczenie zamiast terminala albo kanwy RDP. Pliki przeciągane z systemu tej warstwy
  // nie włączają, więc wysyłanie plików przeciągnięciem na terminal działa jak dotąd.
  let stageDrag = $state(false);
  let stageDragTimer: ReturnType<typeof setTimeout> | undefined;
  let dropHint = $state<{ rect: Rect; error: SplitError | null; zone: Zone } | null>(null);

  /** Panel pod wskaźnikiem i strefa w nim; przy powiększeniu jedynym celem jest panel z fokusem. */
  function dropTarget(e: DragEvent): { target: string; rect: Rect; zone: Zone } | null {
    if (!stageEl || !ui.activeTab) return null;
    const s = stageEl.getBoundingClientRect();
    if (!s.width || !s.height) return null;
    const x = (e.clientX - s.left) / s.width;
    const y = (e.clientY - s.top) / s.height;
    let target: string | null = null;
    let rect: Rect = { x: 0, y: 0, w: 1, h: 1 };
    if (!ui.layout || ui.zoomed) target = ui.activeTab;
    else {
      for (const [id, r] of paneRects) {
        if (x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h) {
          target = id;
          rect = r;
          break;
        }
      }
    }
    if (!target) return null;
    const px = { left: s.left + rect.x * s.width, top: s.top + rect.y * s.height, width: rect.w * s.width, height: rect.h * s.height };
    return { target, rect, zone: zoneAt(e.clientX, e.clientY, px) };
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
    tabDragEnd();
  }

  // Przeciąganie kart na pasku. Własny typ danych sprawia, że drzewo hostów nie bierze karty za hosta.
  const TAB_DRAG = 'application/x-mrm-tab';
  let dragTab = $state<string | null>(null);
  let dropMark = $state<{ id: string; after: boolean } | null>(null);
  let tabScrollSpeed = 0;
  let tabScrollFrame = 0;

  function tabDragStart(e: DragEvent, id: string) {
    e.dataTransfer?.setData(TAB_DRAG, id);
    if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
    dragTab = id;
    tabMenu = null;
    // Warstwa stref po wyjściu z obsługi `dragstart`: zmiana układu strony w jej trakcie potrafi
    // przerwać przeciąganie w części przeglądarek.
    clearTimeout(stageDragTimer);
    stageDragTimer = setTimeout(() => (stageDrag = dragTab !== null));
  }

  function tabDragEnd() {
    dragTab = null;
    dropMark = null;
    tabScrollSpeed = 0;
    clearTimeout(stageDragTimer);
    stageDrag = false;
    dropHint = null;
  }

  /** Karta, nad którą jest wskaźnik: lewa połowa oznacza wstawienie przed nią, prawa za nią. */
  function tabDragOver(e: DragEvent, id: string) {
    if (!dragTab) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    dropMark = id === dragTab ? null : { id, after: e.clientX > r.left + r.width / 2 };
    tabDragScroll(e);
  }

  /** Wolne miejsce paska za ostatnią kartą: wstawienie na koniec. */
  function tabsDragOver(e: DragEvent) {
    if (!dragTab) return;
    e.preventDefault();
    const last = ui.tabs[ui.tabs.length - 1];
    dropMark = last && last.id !== dragTab ? { id: last.id, after: true } : null;
    tabDragScroll(e);
  }

  function tabDrop(e: DragEvent) {
    if (!dragTab) return;
    e.preventDefault();
    e.stopPropagation();
    if (dropMark) moveTabNextTo(dragTab, dropMark.id, dropMark.after);
    tabDragEnd();
  }

  // Podczas przeciągania przeglądarka nie dostarcza zdarzeń kółka, więc pasek przewija się sam,
  // gdy wskaźnik jest przy jego lewej albo prawej krawędzi (jak lista hostów w pionie).
  function tabDragScroll(e: DragEvent) {
    if (!tabsEl) return;
    const r = tabsEl.getBoundingClientRect();
    tabScrollSpeed = edgeScrollSpeed(e.clientX, r.left, r.right);
    if (tabScrollSpeed && !tabScrollFrame) tabScrollFrame = requestAnimationFrame(tabScrollStep);
  }

  function tabScrollStep() {
    tabScrollFrame = 0;
    if (!dragTab || !tabScrollSpeed || !tabsEl) return;
    tabsEl.scrollLeft += tabScrollSpeed;
    tabScrollFrame = requestAnimationFrame(tabScrollStep);
  }

  // Aktywna karta ma być widoczna także po przełączeniu skrótem, otwarciu nowej sesji albo
  // przestawieniu kart.
  $effect(() => {
    const id = ui.activeTab;
    void ui.tabs.length;
    void ui.tabs.map((t) => t.id).join();
    if (!id) return;
    queueMicrotask(() => {
      const el = Array.from(tabsEl?.children ?? []).find((c) => (c as HTMLElement).dataset.tab === id);
      el?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    });
  });
</script>

<!-- Prawy przycisk gdziekolwiek zamyka otwarte menu karty (faza przechwytywania), zanim karta otworzy nowe. -->
<svelte:window
  onkeydown={(e) => {
    if (e.key === 'Escape') tabMenu = null;
    keydown(e);
  }}
  onclick={() => (tabMenu = null)}
  oncontextmenucapture={() => (tabMenu = null)}
  oncontextmenu={contextmenu}
  onkeydowncapture={() => reportActivity()}
  onpointerdowncapture={() => reportActivity()}
  onpointermovecapture={() => reportActivity()}
  onwheelcapture={() => reportActivity()}
/>

{#if ui.phase === 'loading'}
  <div class="center muted">{t('shell.app.loading')}</div>
{:else if ui.phase !== 'unlocked'}
  <Unlock />
{:else}
  <div class="shell">
    <Sidebar
      onNewHost={(folder) => (dialog = { kind: 'host', host: null, folder })}
      onNewFolder={(parent) => (dialog = { kind: 'folder', folder: null, parent })}
      onEditHost={(host) => (dialog = { kind: 'host', host, folder: null })}
      onDuplicateHost={(copy) => (dialog = { kind: 'host', host: null, folder: copy.folder, copy })}
      onEditFolder={(folder) => (dialog = { kind: 'folder', folder, parent: null })}
      onSettings={() => (dialog = { kind: 'settings' })}
      onSync={() => (dialog = { kind: 'settings', category: 'sync' })}
      onExportFolder={(folder) => (dialog = { kind: 'settings', category: 'transfer', exportFolder: folder })}
      onLock={lockVault}
    />
    <main>
      <div class="tabs" role="tablist" aria-label={t('shell.app.sessions')} tabindex="-1" bind:this={tabsEl} onwheel={tabsWheel}
        ondragenter={tabsDragOver} ondragover={tabsDragOver} ondrop={tabDrop}>
        {#each ui.tabs as tb (tb.id)}
          {@const paneNo = paneList.indexOf(tb.id) + 1}
          <div class="tab" class:active={ui.activeTab === tb.id} class:in-pane={paneNo > 0} class:dragged={dragTab === tb.id}
            class:drop-before={dropMark?.id === tb.id && !dropMark.after} class:drop-after={dropMark?.id === tb.id && dropMark.after}
            role="presentation" data-tab={tb.id} draggable="true"
            ondragstart={(e) => tabDragStart(e, tb.id)} ondragend={tabDragEnd}
            ondragenter={(e) => tabDragOver(e, tb.id)} ondragover={(e) => tabDragOver(e, tb.id)} ondrop={tabDrop}
            oncontextmenu={(e) => openTabMenu(e, tb.id)}
            onmousedown={tabMiddleDown} onauxclick={(e) => tabMiddleClick(e, tb.id)}>
            <button role="tab" aria-selected={ui.activeTab === tb.id} title={tb.title} onclick={() => selectTab(tb.id)}>
              <span class="badge {tb.protocol}">{tb.protocol.toUpperCase()}</span>
              {#if paneNo > 0}<span class="pane-mark mono" title={t('shell.split.pane', { n: paneNo })}>{paneNo}</span>{/if}
              <span class="tab-title">{tb.title}</span>
            </button>
            <button class="icon-btn x" aria-label={t('shell.app.close_tab_named', { title: tb.title })} onclick={() => requestCloseTabs([tb.id])}><Icon name="close" size={14} /></button>
          </div>
        {/each}
        <!-- Przycisk zostaje przy prawej krawędzi także wtedy, gdy pasek kart jest przewinięty. -->
        <div class="add">
          <button class="icon-btn" aria-label={t('shell.quick_connect')} title={t('shell.quick_connect')} onclick={() => (dialog = { kind: 'quick' })}>
            <Icon name="plus" />
          </button>
        </div>
      </div>
      <div class="stage" bind:this={stageEl} bind:clientWidth={stageW} bind:clientHeight={stageH}>
        {#each stageTabs as t (t.id)}
          {@const at = placement(ui.layout, ui.zoomed, ui.activeTab, t.id, paneRects)}
          {#key t.generation}
            {#if t.protocol === 'rdp'}
              <RdpView tabId={t.id} hostId={t.hostId} visible={at.visible} active={ui.activeTab === t.id} place={rectStyle(at.rect)} />
            {:else}
              <Terminal tabId={t.id} hostId={t.hostId} visible={at.visible} active={ui.activeTab === t.id} place={rectStyle(at.rect)} />
            {/if}
          {/key}
        {/each}
        {#if focusRect}
          <!-- Panel z fokusem: wyraźne obramowanie (jasność i grubość, nie kolor). -->
          <div class="pane-focus" style={rectStyle(focusRect)} aria-hidden="true"></div>
        {/if}
        {#each splitHandles as h (h.path)}
          {@const range = dividerRange(h)}
          <!-- Uchwyt z fokusem to w ARIA kontrolka (separator z wartością), Svelte uznaje go za element statyczny. -->
          <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
          <div class="divider {h.dir}" class:moving={resizing?.path === h.path} role="separator" tabindex="0"
            aria-orientation={h.dir === 'row' ? 'vertical' : 'horizontal'} aria-label={t('shell.split.border')}
            aria-valuenow={Math.round(h.ratio * 100)} aria-valuemin={range.lo} aria-valuemax={range.hi}
            style={dividerStyle(h, resizing?.path === h.path ? resizing.ratio : h.ratio)}
            onpointerdown={(e) => dividerDown(e, h)} onpointermove={(e) => dividerMove(e, h)}
            onpointerup={dividerUp} onpointercancel={() => (resizing = null)} onlostpointercapture={() => (resizing = null)}
            onkeydown={(e) => dividerKey(e, h)}
          ></div>
        {/each}
        {#if stageDrag}
          <div class="drop-zones" role="presentation" ondragenter={zonesOver} ondragover={zonesOver} ondragleave={zonesLeave} ondrop={zonesDrop}>
            {#if dropHint}
              <div class="drop-hint" class:blocked={dropHint.error !== null} style={rectStyle(dropHint.rect)}>
                <span>{dropHint.error ? splitErrorText(dropHint.error) : dropHint.zone === 'center' ? t('shell.split.drop_here') : t('shell.split.drop_new')}</span>
              </div>
            {/if}
          </div>
        {/if}
        {#if ui.tabs.length === 0}
          <div class="welcome muted">
            <Icon name="terminal" size={28} />
            {#if binding(ui.doc?.settings, 'quick_connect')}
              <p>{#each pieces(t('shell.app.welcome_with_key')) as part}{#if part === '{key}'}<kbd>{binding(ui.doc?.settings, 'quick_connect')}</kbd>{:else}{part}{/if}{/each}</p>
            {:else}
              <p>{t('shell.app.welcome')}</p>
            {/if}
          </div>
        {/if}
      </div>
      <div class="status mono muted">
        <span>{tn('shell.app.hosts_count', ui.doc?.hosts.length ?? 0)}</span>
        <span>{t('shell.app.open_sessions', { n: ui.tabs.length })}</span>
        {#if ui.layout}
          <span>{ui.zoomed ? t('shell.split.status_zoomed', { n: paneList.length }) : t('shell.split.status', { n: paneList.length })}</span>
        {/if}
        <button class="bell" aria-label={t('shell.app.notifications_count', { n: ui.history.length })} title={t('shell.notifications')} onclick={() => (dialog = { kind: 'notices' })}>
          <Icon name="bell" size={14} />
          {#if ui.history.length}<span>{ui.history.length}</span>{/if}
        </button>
      </div>
    </main>
  </div>

  {#if dialog?.kind === 'host'}
    <HostDialog host={dialog.host} copy={dialog.copy ?? null} defaultFolder={dialog.folder} prefill={dialog.prefill ?? null} onclose={() => (dialog = null)} />
  {:else if dialog?.kind === 'folder'}
    <FolderDialog folder={dialog.folder} defaultParent={dialog.parent} onclose={() => (dialog = null)} />
  {:else if dialog?.kind === 'settings'}
    <SettingsDialog initial={dialog.category} exportFolder={dialog.exportFolder ?? null} onclose={() => (dialog = null)} />
  {:else if dialog?.kind === 'notices'}
    <NotificationsDialog onclose={() => (dialog = null)} />
  {:else if dialog?.kind === 'quick'}
    <QuickConnect onclose={() => (dialog = null)} onlink={openLink} />
  {:else if dialog?.kind === 'link'}
    {@const d = dialog}
    <Modal title={t('shell.app.link_title', { name: d.host.name })} onclose={() => (dialog = null)} width={460}>
      <p class="link-q">
        {#each pieces(t('shell.app.link_text', { protocol: d.host.protocol.toUpperCase() })) as part}
          {#if part === '{host}'}<b>{d.host.name}</b>{:else if part === '{target}'}<span class="mono">{d.target}</span>{:else}{part}{/if}
        {/each}
      </p>
      {#snippet footer()}
        <button class="btn" type="button" onclick={() => (dialog = null)}>{t('common.cancel')}</button>
        <button class="btn primary" type="button" onclick={() => { openHost(d.host); dialog = null; }}>{t('shell.connect')}</button>
      {/snippet}
    </Modal>
  {/if}
  {#if ui.closeConfirm}
    {@const c = ui.closeConfirm}
    <Modal title={c.ids.length > 1 ? t('shell.app.close_tabs_title_many') : t('shell.app.close_tabs_title_one')} onclose={() => answerCloseTabs(false)} width={460}>
      <p class="link-q">{c.live === 1 && c.ids.length === 1 ? t('shell.app.close_tabs_one_live') : t('shell.app.close_tabs_many_live', { n: c.live })}</p>
      {#snippet footer()}
        <button class="btn" type="button" onclick={() => answerCloseTabs(false)}>{t('common.cancel')}</button>
        <button class="btn primary" type="button" onclick={() => answerCloseTabs(true)}>{t('common.close')}</button>
      {/snippet}
    </Modal>
  {/if}
  {#if ui.quitConfirm}
    {@const q = ui.quitConfirm}
    <Modal title={t('shell.app.quit_title')} onclose={() => { ui.quitConfirm = null; void api.answerQuit(false); }} width={460}>
      <p class="link-q">{t('shell.app.quit_text', { n: q.sessions })}</p>
      {#snippet footer()}
        <button class="btn" type="button" onclick={() => { ui.quitConfirm = null; void api.answerQuit(false); }}>{t('common.cancel')}</button>
        <button class="btn primary" type="button" onclick={() => { ui.quitConfirm = null; void api.answerQuit(true); }}>{t('shell.app.quit')}</button>
      {/snippet}
    </Modal>
  {/if}
  {#if trustQueue.length}
    {@const first = trustQueue[0]}
    {#key first.id}
      <TrustDialog request={first} ondone={() => (trustQueue = trustQueue.filter((r) => r.id !== first.id))} />
    {/key}
  {/if}
{/if}

<PasswordPrompt />

{#if tabMenu && menuTab}
  {@const tab = menuTab}
  <div class="menu" role="menu" style="left:{tabMenu.x}px; top:{tabMenu.y}px">
    <button role="menuitem" onclick={() => reconnect(tab.id)}><Icon name="refresh" /> {t('shell.reconnect')}</button>
    <button role="menuitem" disabled={!menuTabHost} onclick={() => menuTabHost && openHost(menuTabHost, { tab: tab.id, stage: stageSize })}><Icon name="copy" /> {t('shell.app.tab_duplicate')}</button>
    {#if tab.protocol === 'ssh'}
      <button role="menuitem" disabled={!tab.live} onclick={() => terminalAction(tab.id)?.pickUpload()}><Icon name="upload" /> {t('shell.upload.menu')}</button>
      <button role="menuitem" disabled={!tab.live} onclick={() => terminalAction(tab.id)?.toggleFiles()}><Icon name="folder" /> {t('shell.files.title')}</button>
    {/if}
    <hr />
    <!-- Podział: karta trafia do nowego panelu obok panelu z fokusem. -->
    <button role="menuitem" disabled={!canSplitWith('row', stageSize, tab.id)} onclick={() => splitAction('row', tab.id)}><Icon name="split-right" /> {t('shell.split.right')}</button>
    <button role="menuitem" disabled={!canSplitWith('column', stageSize, tab.id)} onclick={() => splitAction('column', tab.id)}><Icon name="split-down" /> {t('shell.split.down')}</button>
    {#if ui.layout}
      <button role="menuitem" disabled={!paneList.includes(tab.id)} onclick={() => unsplitTab(tab.id)}><Icon name="close" /> {t('shell.split.remove')}</button>
      <button role="menuitem" onclick={endSplit}><Icon name="fullscreen" /> {t('shell.split.end')}</button>
    {/if}
    <hr />
    <button role="menuitem" disabled={ui.tabs[0]?.id === tab.id} onclick={() => moveTab(tab.id, -1)}><Icon name="chevron-left" /> {t('shell.app.tab_move_left')}</button>
    <button role="menuitem" disabled={ui.tabs[ui.tabs.length - 1]?.id === tab.id} onclick={() => moveTab(tab.id, 1)}><Icon name="chevron-right" /> {t('shell.app.tab_move_right')}</button>
    <hr />
    <button role="menuitem" onclick={() => requestCloseTabs([tab.id])}><Icon name="close" /> {t('shell.close_tab')}</button>
    <button role="menuitem" disabled={ui.tabs.length < 2} onclick={() => closeTabsExcept(tab.id)}><Icon name="close" /> {t('shell.app.tab_close_others')}</button>
    <button role="menuitem" onclick={() => closeTabsExcept(null)}><Icon name="close" /> {t('shell.app.tab_close_all')}</button>
  </div>
{/if}

{#if ui.notice}
  <!-- Błąd odróżnia ikona (kształt), nie sam kolor. -->
  <div class="toast" role={ui.noticeError ? 'alert' : 'status'}><Icon name={ui.noticeError ? 'alert' : 'info'} size={14} /> {ui.notice}</div>
{/if}

<style>
  .center { height: 100%; display: grid; place-items: center; }
  .link-q { margin: 0; overflow-wrap: anywhere; }
  .shell { display: flex; height: 100%; }
  main { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  /* Suwak paska kart jest ukryty: widoczny zabierał wysokość paska i wywoływał drugi, pionowy.
     Pasek przewija się kółkiem myszy, a aktywna karta sama wchodzi w widok (`scroll-padding-right`
     zostawia miejsce na przyklejony przycisk szybkiego łączenia). */
  .tabs { height: 38px; background: var(--panel); border-bottom: 1px solid var(--border); display: flex; align-items: stretch; overflow-x: auto; overflow-y: hidden; scrollbar-width: none; scroll-padding-right: 44px; flex-shrink: 0; }
  .tabs::-webkit-scrollbar { display: none; }
  /* Karty zwężają się do stałej szerokości minimalnej (odznaka, kilka znaków nazwy, przycisk zamknięcia);
     nazwa jest ucinana wielokropkiem, a pełną pokazuje podpowiedź. */
  .tab { display: flex; align-items: center; flex: 0 1 auto; min-width: 9.5rem; border-right: 1px solid var(--border); padding-right: 4px; }
  .tab > button[role='tab'] { background: transparent; border: none; height: 100%; padding: 0 8px 0 12px; display: flex; align-items: center; gap: 8px; flex: 1 1 auto; min-width: 0; max-width: 220px; white-space: nowrap; }
  .tab > button[role='tab'] > .badge { flex-shrink: 0; }
  .tab-title { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .tab > .x { flex-shrink: 0; }
  .tab.active { background: var(--terminal); box-shadow: inset 0 -2px 0 var(--accent); }
  .tab:not(.active):hover { background: var(--hover); }
  /* Przeciąganie: przenoszona karta blednie, a kreska przy krawędzi karty pod wskaźnikiem pokazuje,
     gdzie trafi upuszczona (znaczenie niesie położenie kreski, nie kolor). */
  /* Pasek ma tabindex tylko ze względu na obsługę upuszczania; fokus po kliknięciu wolnego miejsca
     nie ma nic pokazywać. */
  .tabs:focus { outline: none; }
  .tab.dragged { opacity: 0.5; }
  .tab.drop-before { box-shadow: inset 3px 0 0 var(--text); }
  .tab.drop-after { box-shadow: inset -3px 0 0 var(--text); }
  .tab.active.drop-before { box-shadow: inset 3px 0 0 var(--text), inset 0 -2px 0 var(--accent); }
  .tab.active.drop-after { box-shadow: inset -3px 0 0 var(--text), inset 0 -2px 0 var(--accent); }
  /* Numer panelu, w którym widać kartę: obrys jak odznaka RDP (kształt, nie kolor). */
  .pane-mark { flex-shrink: 0; font-size: 11px; line-height: 1; padding: 2px 4px; border: 1px solid var(--border-strong); border-radius: var(--radius-badge); color: var(--text-muted); }
  .tab.active .pane-mark { color: var(--text); border-color: var(--text); }
  .add { position: sticky; right: 0; flex-shrink: 0; display: flex; align-items: center; padding: 0 6px; background: var(--panel); }
  .stage { flex: 1; position: relative; background: var(--terminal); min-height: 0; }
  /* Warstwy podziału nad widokami sesji, ale pod oknami modalnymi (z-index 50) i powiadomieniami.
     Widoki (`.wrap`) nie mają własnego z-index, więc te warstwy leżą nad ich zawartością. */
  .pane-focus { position: absolute; z-index: 4; pointer-events: none; box-shadow: inset 0 0 0 2px var(--accent); }
  .divider { position: absolute; z-index: 5; touch-action: none; }
  .divider.row { cursor: col-resize; }
  .divider.column { cursor: row-resize; }
  /* Linia granicy w środku pasa uchwytu; w trakcie przeciągania i z fokusem jest grubsza i jaśniejsza. */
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
  .welcome { position: absolute; inset: 0; display: flex; flex-direction: column; gap: 8px; align-items: center; justify-content: center; text-align: center; padding: 16px; }
  .welcome p { margin: 0; }
  kbd { font-family: var(--font-mono); font-size: 12px; border: 1px solid var(--border-strong); border-radius: var(--radius-badge); padding: 1px 5px; background: var(--surface); }
  .status { height: 26px; background: var(--panel); border-top: 1px solid var(--border); display: flex; gap: 16px; align-items: center; padding: 0 12px; flex-shrink: 0; }
  .bell { margin-left: auto; background: none; border: none; display: inline-flex; gap: 4px; align-items: center; color: var(--text-muted); padding: 0 4px; height: 100%; }
  .bell:hover { color: var(--text); }
  .toast { position: fixed; bottom: 40px; left: 50%; transform: translateX(-50%); z-index: 80; background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 10px 14px; box-shadow: var(--shadow-float); display: flex; gap: 8px; align-items: center; max-width: 90vw; }
</style>
