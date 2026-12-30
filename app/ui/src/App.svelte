<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { flip } from 'svelte/animate';
  import { fade } from 'svelte/transition';
  import { DUR, duration, easeOut } from './lib/motion';
  import { listen } from '@tauri-apps/api/event';
  import type { FolderView, HostView, Id, QuitRequest, ServerPromptRequest, TrustRequest } from './lib/api';
  import type { SettingsCategory } from './lib/settings/categories';
  import FolderDialog from './lib/FolderDialog.svelte';
  import HostDialog, { type Prefill } from './lib/HostDialog.svelte';
  import NotificationsDialog from './lib/NotificationsDialog.svelte';
  import OldCopiesDialog from './lib/OldCopiesDialog.svelte';
  import PasswordPrompt from './lib/PasswordPrompt.svelte';
  import Icon from './lib/Icon.svelte';
  import Menu from './lib/Menu.svelte';
  import Modal from './lib/Modal.svelte';
  import QuickConnect from './lib/QuickConnect.svelte';
  import SettingsDialog from './lib/SettingsDialog.svelte';
  import SnippetsDialog from './lib/SnippetsDialog.svelte';
  import Sidebar from './lib/Sidebar.svelte';
  import RdpView from './lib/RdpView.svelte';
  import VncView from './lib/VncView.svelte';
  import Terminal from './lib/Terminal.svelte';
  import FilesView from './lib/FilesView.svelte';
  import TrustDialog from './lib/TrustDialog.svelte';
  import ServerPrompt from './lib/ServerPrompt.svelte';
  import Unlock from './lib/Unlock.svelte';
  import UpdateDialog from './lib/UpdateDialog.svelte';
  import { allowedWithModal, binding, isReloadKey, matchAppAction, repeatable, tabNumber } from './lib/shortcuts';
  import { api } from './lib/api';
  import { edgeScrollSpeed } from './lib/tree';
  import { sessionsClosed } from './lib/store.svelte';
  import SplitOverlay from './lib/SplitOverlay.svelte';
  import { paneStyle, panes, placement, rects, type Dir } from './lib/split';
  import { pieces, t, tn } from './lib/i18n/index.svelte';
  import { displayName } from './lib/remoteTree';
  import { answerCloseTabs, answerLock, applyTheme, canSplitWith, cyclePane, endSplit, host as hostById, init, liveCount, mayBeTyping, modalOpen, moveTab, moveTabNextTo, notify, onLocked, openHost, reconnect, selectTab, splitErrorText, splitWith, startUpdate, terminalAction, refreshSync, reportActivity, requestCloseTabs, requestLock, toggleZoom, ui, unsplitTab } from './lib/store.svelte';

  type Dialog =
    | { kind: 'host'; host: HostView | null; folder: Id | null; prefill?: Prefill | null; copy?: HostView | null }
    | { kind: 'folder'; folder: FolderView | null; parent: Id | null }
    | { kind: 'settings'; category?: SettingsCategory; exportFolder?: Id }
    | { kind: 'notices' }
    | { kind: 'quick' }
    | { kind: 'snippets'; tab: string | null }
    | { kind: 'link'; host: HostView; target: string };
  let dialog = $state<Dialog | null>(null);
  let trustQueue = $state<TrustRequest[]>([]);
  /** Questions from SSH servers at login (e.g. for a one-time code), one at a time. */
  let promptQueue = $state<ServerPromptRequest[]>([]);

  /**
   * The question on the screen: about a host key, from an SSH server, or for a password. They come
   * from connections at any moment, so only one is shown at a time and it is never replaced or
   * covered by the next one. A question that needs typing also waits until another window is closed.
   */
  type Question = { kind: 'trust'; id: string } | { kind: 'prompt'; id: string } | { kind: 'password'; id: number };
  let question = $state<(Question & { focus: 'field' | 'window' }) | null>(null);
  let questionRetry = $state(0);
  /** The next question had to wait: whatever the user is doing now, they did not expect it. */
  let questionWaited = false;

  $effect(() => {
    void questionRetry;
    const queued: Question[] = [
      ...trustQueue.map((r) => ({ kind: 'trust' as const, id: r.id })),
      ...promptQueue.map((r) => ({ kind: 'prompt' as const, id: r.id })),
      // A connection started before the lock may still ask; nothing is shown above the unlock screen.
      ...(ui.phase === 'unlocked' ? ui.passwordQueue : []).map((r) => ({ kind: 'password' as const, id: r.id })),
    ];
    const now = question;
    if (now) {
      const others = queued.some((q) => q.kind !== now.kind || q.id !== now.id);
      if (queued.some((q) => q.kind === now.kind && q.id === now.id)) {
        if (others) questionWaited = true;
        return;
      }
      // Answered, cancelled or expired: the window goes away first, then the effect runs again.
      question = null;
      return;
    }
    const next = queued[0];
    if (!next) {
      questionWaited = false;
      return;
    }
    if (next.kind !== 'trust' && modalOpen()) {
      if (!questionWaited) untrack(() => notify(t('shell.prompt.waiting')));
      questionWaited = true;
      const timer = setTimeout(() => questionRetry++, 300);
      return () => clearTimeout(timer);
    }
    question = { ...next, focus: questionWaited || mayBeTyping() ? 'window' : 'field' };
    questionWaited = false;
  });

  onMount(() => {
    // The unlock screen comes before the settings.
    applyTheme(undefined);
    init().catch((e) => notify(String(e), true));
    // A question sent just before the backend got the lock arrives after the queues were emptied. The
    // lock ends its connection without a word, so its window would stay above the unlock screen.
    const unlisten = listen<TrustRequest>('trust-request', (e) => { if (ui.phase === 'unlocked') trustQueue.push(e.payload); });
    // Lock from the tray (or from another place in the backend): we hide the tree, the tabs and the
    // windows.
    const unlistenLock = listen('vault-locked', () => onLocked());
    // The trust question expired on the backend side (120 s): the window disappears, the connection
    // has failed anyway.
    const unlistenExpired = listen<string>('trust-expired', (e) => {
      trustQueue = trustQueue.filter((r) => r.id !== e.payload);
    });
    // An accepted key that could not be saved; the text comes ready from the backend.
    const unlistenNotSaved = listen<string>('trust-not-saved', (e) => {
      if (ui.phase === 'unlocked') notify(e.payload, true);
    });
    const unlistenPrompt = listen<ServerPromptRequest>('ssh-prompt-request', (e) => { if (ui.phase === 'unlocked') promptQueue.push(e.payload); });
    // The server's question expired on the backend side: the window disappears, the login was
    // aborted anyway.
    const unlistenPromptExpired = listen<string>('ssh-prompt-expired', (e) => {
      promptQueue = promptQueue.filter((r) => r.id !== e.payload);
    });
    // Another launch with a link: we pick it up right away, and with the file locked it waits for
    // the unlock.
    const unlistenLink = listen('open-link', () => {
      if (ui.phase === 'unlocked') takeLink();
      else notify(t('shell.app.link_waiting'));
    });
    // The backend asks about quitting the program when sessions are open and `confirm_quit` is on.
    const unlistenQuit = listen<QuitRequest>('quit-requested', (e) => (ui.quitConfirm = e.payload));
    // The installer of an update did not start, after the sessions had been closed for it.
    const unlistenEnded = listen('sessions-closed', () => sessionsClosed());
    // An attempt to quit during the installation of an update, which ends with a restart.
    const unlistenHeld = listen('quit-during-update', () => notify(t('shell.update.quit_waits')));
    // An upload after a save ended in the background.
    const unlistenSync = listen('sync-changed', () => { if (ui.phase === 'unlocked') void refreshSync(); });
    const media = matchMedia('(prefers-color-scheme: light)');
    const onScheme = () => applyTheme(ui.doc?.settings);
    media.addEventListener('change', onScheme);
    return () => {
      void unlisten.then((f) => f());
      void unlistenLock.then((f) => f());
      void unlistenExpired.then((f) => f());
      void unlistenNotSaved.then((f) => f());
      void unlistenPrompt.then((f) => f());
      void unlistenPromptExpired.then((f) => f());
      void unlistenLink.then((f) => f());
      void unlistenQuit.then((f) => f());
      void unlistenEnded.then((f) => f());
      void unlistenHeld.then((f) => f());
      void unlistenSync.then((f) => f());
      media.removeEventListener('change', onScheme);
    };
  });

  /** The middle mouse button on a tab closes it like in a browser (with a question, if that is turned
   *  on). */
  function tabMiddleClick(e: MouseEvent, id: string) {
    if (e.button !== 1) return;
    e.preventDefault();
    requestCloseTabs([id]);
  }

  /** Pressing the middle button turns on scrolling or pasting on some systems: we do not want that on a tab. */
  function tabMiddleDown(e: MouseEvent) {
    if (e.button === 1) e.preventDefault();
  }

  /** A link waits in the backend until the user closes the open window. */
  let linkWaiting = $state(false);

  /**
   * Picks up the link waiting in the backend. A link comes from outside at any moment, so with a
   * window open (a form with unsaved changes, settings with backup codes shown once) it stays in
   * the backend until the window is closed, instead of replacing it.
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

  // A deferred link opens after the last window is closed (windows have different sources, so we
  // check for a window in the document, like `modalOpen`).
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
      // A link never connects by itself: we show the matching host in the tree and ask.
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

  // After a lock no open windows or trust requests remain that would come back after the unlock.
  $effect(() => {
    if (ui.phase !== 'unlocked') {
      dialog = null;
      trustQueue = [];
      promptQueue = [];
      // A deferred link stays in the backend and will open after the unlock.
      linkWaiting = false;
    }
  });

  // A link from the command line waits for the file to be unlocked.
  $effect(() => {
    if (ui.phase === 'unlocked') {
      untrack(takeLink);
      const timer = setInterval(() => void refreshSync(), 30_000);
      return () => clearInterval(timer);
    }
  });

  /** From the session, which takes every other key, to its tab, and from there back to the session. */
  function leaveSession() {
    const tab = tabsEl?.querySelector<HTMLElement>(`[data-tab="${ui.activeTab}"] [role="tab"]`);
    if (tab && document.activeElement !== tab) tab.focus();
    else if (tab) ui.sessionFocus++;
    else document.getElementById('host-search')?.focus();
  }

  function keydown(e: KeyboardEvent) {
    // A reload closes every session; in development (`pnpm dev`) it keeps working.
    if (import.meta.env.PROD && isReloadKey(e)) e.preventDefault();
    if (ui.phase !== 'unlocked') return;
    const action = matchAppAction(ui.doc?.settings, e);
    if (!action) return;
    // With a modal window open only the file lock works. Other keys belong to the window,
    // also when held: Ctrl+Delete in its text field may be somebody's shortcut.
    if (modalOpen() && !allowedWithModal(action)) return;
    // A held key acts once: its repetitions must not close tab after tab or confirm the question
    // about the lock.
    if (e.repeat && !repeatable(action)) {
      e.preventDefault();
      return;
    }
    e.preventDefault();
    const tabs = ui.tabs;
    const i = tabs.findIndex((t) => t.id === ui.activeTab);
    switch (action) {
      case 'quick_connect': dialog = { kind: 'quick' }; break;
      case 'close_tab': if (ui.activeTab) requestCloseTabs([ui.activeTab]); break;
      case 'new_host': dialog = { kind: 'host', host: null, folder: null }; break;
      case 'next_tab': if (tabs.length) selectTab(tabs[(i + 1) % tabs.length].id); break;
      case 'prev_tab': if (tabs.length) selectTab(tabs[(i - 1 + tabs.length) % tabs.length].id); break;
      case 'lock': requestLock(); break;
      case 'settings': dialog = { kind: 'settings' }; break;
      case 'reconnect_tab': if (ui.activeTab) reconnect(ui.activeTab); break;
      case 'duplicate_tab': {
        const host = tabs[i] && hostById(tabs[i].hostId);
        if (host) openHost(host, { tab: tabs[i].id, stage: stageSize }, tabs[i].cli, tabs[i].files);
        break;
      }
      case 'move_tab_left': if (ui.activeTab) moveTab(ui.activeTab, -1); break;
      case 'toggle_files': if (ui.activeTab) terminalAction(ui.activeTab)?.toggleFiles(true); break;
      case 'leave_session': leaveSession(); break;
      case 'find_terminal': if (ui.activeTab) terminalAction(ui.activeTab)?.find(); break;
      case 'send_snippet': dialog = { kind: 'snippets', tab: ui.activeTab }; break;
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

  /** The browser menu (Back, Reload, Print) makes no sense in the application, so it stays only
   * where it gives copy and paste: in text fields and in the terminal (xterm puts its own text
   * field under the pointer). The application's own menus (hosts tree) are handled by their
   * elements. */
  function contextmenu(e: MouseEvent) {
    const target = e.target;
    if (target instanceof Element && target.closest('input, textarea, [contenteditable]')) return;
    e.preventDefault();
  }

  // The status bar cuts these in a narrow window, so they are also the hints of their fields.
  const hostsText = $derived(tn('shell.app.hosts_count', ui.doc?.hosts.length ?? 0));
  const sessionsText = $derived(t('shell.app.open_sessions', { n: liveCount() }));

  // Tab menu under the right mouse button.
  let tabMenu = $state<{ x: number; y: number; tabId: string } | null>(null);
  const menuTab = $derived(tabMenu ? ui.tabs.find((t) => t.id === tabMenu!.tabId) : undefined);
  const menuTabHost = $derived(menuTab ? hostById(menuTab.hostId) : undefined);

  function openTabMenu(e: MouseEvent, tabId: string) {
    e.preventDefault();
    tabMenu = { x: e.clientX, y: e.clientY, tabId };
  }

  /** Closes all tabs except the given one (`null` closes all). */
  function closeTabsExcept(keep: string | null) {
    requestCloseTabs(ui.tabs.filter((t) => t.id !== keep).map((t) => t.id));
  }

  // Tab bar: tabs get narrower, and when even that is not enough, the bar scrolls without a visible
  // scrollbar.
  let tabsEl = $state<HTMLDivElement>();

  /** The mouse wheel scrolls the tab bar horizontally when the tabs do not fit. */
  function tabsWheel(e: WheelEvent) {
    if (!tabsEl || e.deltaY === 0 || tabsEl.scrollWidth <= tabsEl.clientWidth) return;
    e.preventDefault();
    tabsEl.scrollLeft += e.deltaY;
  }

  // Session views in opening order, independent of the tab order: moving a tab then does not move
  // the view in the document, so neither the terminal nor the desktop loses focus. The screen split
  // does not change this order either: a pane only gets a position and a size in the view style.
  const stageTabs = $derived([...ui.tabs].sort((a, b) => a.seq - b.seq));

  // Screen split (`split.ts`). The session area in pixels is used to check the minimum pane size.
  let stageEl = $state<HTMLDivElement>();
  let stageW = $state(0);
  let stageH = $state(0);
  const stageSize = $derived({ width: stageW, height: stageH });
  const paneRects = $derived(rects(ui.layout));
  const paneList = $derived(panes(ui.layout));

  /** Split from the tab menu or from a shortcut; a refusal is reported by a notification. */
  function splitAction(dir: Dir, tab?: string) {
    const e = splitWith(dir, stageSize, tab);
    if (e) notify(splitErrorText(e));
  }

  // Dragging a tab onto the session area: the zone layer (`SplitOverlay`) appears only while a tab
  // is dragged and takes the drop instead of the terminal or the RDP canvas.
  let stageDrag = $state(false);
  let stageDragTimer: ReturnType<typeof setTimeout> | undefined;

  // Dragging tabs on the bar. A custom data type makes the hosts tree not take a tab for a host.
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
    // The zone layer after leaving the `dragstart` handler: changing the page layout during it can
    // abort the drag in some browsers.
    clearTimeout(stageDragTimer);
    stageDragTimer = setTimeout(() => (stageDrag = dragTab !== null));
  }

  function tabDragEnd() {
    dragTab = null;
    dropMark = null;
    tabScrollSpeed = 0;
    clearTimeout(stageDragTimer);
    stageDrag = false;
  }

  /** The tab under the pointer: the left half means insertion before it, the right half after
   *  it. */
  function tabDragOver(e: DragEvent, id: string) {
    if (!dragTab) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    dropMark = id === dragTab ? null : { id, after: e.clientX > r.left + r.width / 2 };
    tabDragScroll(e);
  }

  /** Free room of the bar after the last tab: insertion at the end. */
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

  // While dragging the browser does not deliver wheel events, so the bar scrolls by itself when the
  // pointer is at its left or right edge (like the hosts list vertically).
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

  // The active tab should be visible also after switching by shortcut, opening a new session or
  // moving tabs.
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

<svelte:window
  onkeydown={keydown}
  oncontextmenu={contextmenu}
  onkeydowncapture={() => reportActivity()}
  onpointerdowncapture={() => reportActivity()}
  onpointermovecapture={() => reportActivity()}
  onwheelcapture={() => reportActivity()}
/>

{#if ui.phase === 'loading'}
  <div class="center muted fade-in">{t('shell.app.loading')}</div>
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
      onLock={() => requestLock()}
      onImport={() => (dialog = { kind: 'settings', category: 'transfer' })}
    />
    <main>
      <div class="tabs" role="tablist" aria-label={t('shell.app.sessions')} tabindex="-1" bind:this={tabsEl} onwheel={tabsWheel}
        ondragenter={tabsDragOver} ondragover={tabsDragOver} ondrop={tabDrop}>
        {#each ui.tabs as tb (tb.id)}
          {@const paneNo = paneList.indexOf(tb.id) + 1}
          <div class="tab" class:active={ui.activeTab === tb.id} class:in-pane={paneNo > 0} class:dragged={dragTab === tb.id}
            class:drop-before={dropMark?.id === tb.id && !dropMark.after} class:drop-after={dropMark?.id === tb.id && dropMark.after}
            role="presentation" data-tab={tb.id} draggable="true"
            animate:flip={{ duration: duration(DUR), easing: easeOut }}
            ondragstart={(e) => tabDragStart(e, tb.id)} ondragend={tabDragEnd}
            ondragenter={(e) => tabDragOver(e, tb.id)} ondragover={(e) => tabDragOver(e, tb.id)} ondrop={tabDrop}
            oncontextmenu={(e) => openTabMenu(e, tb.id)}
            onmousedown={tabMiddleDown} onauxclick={(e) => tabMiddleClick(e, tb.id)}>
            <button role="tab" aria-selected={ui.activeTab === tb.id} title={tb.title} onclick={() => selectTab(tb.id)}>
              <span class="badge {tb.protocol}">{tb.cli ? 'CLI' : tb.files && tb.protocol === 'ssh' ? 'SFTP' : tb.protocol.toUpperCase()}</span>
              <!-- The number alone in the button name would be unclear to a screen reader, so it reads a
                   visually hidden description. -->
              {#if paneNo > 0}<span class="pane-mark mono" aria-hidden="true" title={t('shell.split.pane', { n: paneNo })}>{paneNo}</span><span class="sr-only">{t('shell.split.pane', { n: paneNo })}</span>{/if}
              <span class="tab-title">{tb.title}</span>
            </button>
            <button class="icon-btn x" aria-label={t('shell.app.close_tab_named', { title: tb.title })} onclick={() => requestCloseTabs([tb.id])}><Icon name="close" size={14} /></button>
          </div>
        {/each}
        <!-- The button stays at the right edge also when the tab bar is scrolled. -->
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
              <RdpView tabId={t.id} hostId={t.hostId} visible={at.visible} active={ui.activeTab === t.id} place={paneStyle(at.rect)} />
            {:else if t.protocol === 'vnc'}
              <VncView tabId={t.id} hostId={t.hostId} visible={at.visible} active={ui.activeTab === t.id} place={paneStyle(at.rect)} />
            {:else if t.files}
              <FilesView tabId={t.id} hostId={t.hostId} ftp={t.protocol === 'ftp'} visible={at.visible} active={ui.activeTab === t.id} place={paneStyle(at.rect)} />
            {:else}
              <Terminal tabId={t.id} hostId={t.hostId} cli={t.cli ?? false} visible={at.visible} active={ui.activeTab === t.id} place={paneStyle(at.rect)} />
            {/if}
          {/key}
        {/each}
        <SplitOverlay stage={stageEl} {stageSize} {dragTab} zones={stageDrag} onDropped={tabDragEnd} />
        {#if ui.tabs.length === 0}
          <div class="welcome muted fade-in">
            <Icon name="terminal" size={28} />
            {#if (ui.doc?.hosts.length ?? 0) === 0}
              <!-- Without hosts the hint about double-clicking has nothing to refer to. -->
              {#if binding(ui.doc?.settings, 'new_host')}
                <p>{#each pieces(t('shell.app.welcome_empty_with_key')) as part}{#if part === '{key}'}<kbd>{binding(ui.doc?.settings, 'new_host')}</kbd>{:else}{part}{/if}{/each}</p>
              {:else}
                <p>{t('shell.app.welcome_empty')}</p>
              {/if}
            {:else if binding(ui.doc?.settings, 'quick_connect')}
              <p>{#each pieces(t('shell.app.welcome_with_key')) as part}{#if part === '{key}'}<kbd>{binding(ui.doc?.settings, 'quick_connect')}</kbd>{:else}{part}{/if}{/each}</p>
            {:else}
              <p>{t('shell.app.welcome')}</p>
            {/if}
          </div>
        {/if}
      </div>
      <div class="status mono muted">
        <span title={hostsText}>{hostsText}</span>
        <span title={sessionsText}>{sessionsText}</span>
        {#if ui.layout}
          <span>{ui.zoomed ? t('shell.split.status_zoomed', { n: paneList.length }) : t('shell.split.status', { n: paneList.length })}</span>
        {/if}
        {#if ui.update}
          {@const version = ui.update}
          <button class="update" onclick={() => startUpdate(version)}><Icon name="download" size={14} /> {t('shell.update.button', { version })}</button>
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
  {:else if dialog?.kind === 'snippets'}
    <SnippetsDialog tabId={dialog.tab} onclose={() => (dialog = null)} onmanage={() => (dialog = { kind: 'settings', category: 'snippets' })} />
  {:else if dialog?.kind === 'quick'}
    <QuickConnect onclose={() => (dialog = null)} onlink={openLink} />
  {:else if dialog?.kind === 'link'}
    {@const d = dialog}
    <Modal title={t('shell.app.link_title', { name: d.host.name })} onclose={() => (dialog = null)} width={460}>
      <p class="link-q">
        {#each pieces(t('shell.app.link_text', { protocol: d.host.protocol.toUpperCase() })) as part}
          {#if part === '{host}'}<b>{d.host.name}</b>{:else if part === '{target}'}<span class="mono">{displayName(d.target)}</span>{:else}{part}{/if}
        {/each}
      </p>
      {#snippet footer()}
        <button class="btn" type="button" onclick={() => (dialog = null)}>{t('common.cancel')}</button>
        <button class="btn primary" type="button" onclick={() => { openHost(d.host); dialog = null; }}>{t('shell.connect')}</button>
      {/snippet}
    </Modal>
  {/if}
  {#if ui.oldCopies}
    <OldCopiesDialog />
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
  {#if ui.lockConfirm !== null}
    {@const live = ui.lockConfirm}
    <!-- The primary button gets focus, so Enter confirms the lock; pressing the lock shortcut
         again does too. -->
    <Modal title={t('shell.app.lock_title')} onclose={() => answerLock(false)} width={460}>
      <p class="link-q">{t('shell.app.lock_text', { n: live })}</p>
      {#snippet footer()}
        <button class="btn" type="button" onclick={() => answerLock(false)}>{t('common.cancel')}</button>
        <button class="btn primary" type="button" onclick={() => answerLock(true)}><Icon name="lock" /> {t('shell.sidebar.lock')}</button>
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
{/if}

<!-- Also over the unlock screen; it stays when the file is unlocked meanwhile. -->
{#if ui.updating}
  <UpdateDialog version={ui.updating.version} unsaved={ui.updating.unsaved} onclose={() => (ui.updating = null)} />
{/if}

{#if question}
  {@const q = question}
  {#key q.id}
    {#if q.kind === 'trust'}
      {@const request = trustQueue.find((r) => r.id === q.id)}
      {#if request}<TrustDialog {request} focus={q.focus} ondone={() => (trustQueue = trustQueue.filter((r) => r.id !== q.id))} />{/if}
    {:else if q.kind === 'prompt'}
      {@const request = promptQueue.find((r) => r.id === q.id)}
      {#if request}<ServerPrompt {request} focus={q.focus} ondone={() => (promptQueue = promptQueue.filter((r) => r.id !== q.id))} />{/if}
    {:else}
      {@const prompt = ui.passwordQueue.find((r) => r.id === q.id)}
      {#if prompt}<PasswordPrompt {prompt} focus={q.focus} />{/if}
    {/if}
  {/key}
{/if}

{#if tabMenu && menuTab}
  {@const tab = menuTab}
  <Menu x={tabMenu.x} y={tabMenu.y} label={tab.title} onclose={() => (tabMenu = null)}>
    <button role="menuitem" onclick={() => reconnect(tab.id)}><Icon name="refresh" /> {t('shell.reconnect')}</button>
    <button role="menuitem" disabled={!menuTabHost} onclick={() => menuTabHost && openHost(menuTabHost, { tab: tab.id, stage: stageSize }, tab.cli, tab.files)}><Icon name="copy" /> {t('shell.app.tab_duplicate')}</button>
    {#if tab.protocol === 'ssh' || tab.protocol === 'ftp'}
      <button role="menuitem" disabled={!tab.live} onclick={() => terminalAction(tab.id)?.pickUpload()}><Icon name="upload" /> {t('shell.upload.menu')}</button>
      {#if !tab.files}
        <button role="menuitem" disabled={!tab.live} onclick={() => terminalAction(tab.id)?.toggleFiles()}><Icon name="folder" /> {t('shell.files.title')}</button>
        <button role="menuitem" disabled={!tab.live} onclick={() => terminalAction(tab.id)?.find()}><Icon name="search" /> {t('shell.term.search')}</button>
        <button role="menuitem" disabled={!tab.live} onclick={() => (dialog = { kind: 'snippets', tab: tab.id })}><Icon name="clipboard" /> {t('shell.snippets.menu')}</button>
      {/if}
    {/if}
    <hr />
    <!-- Split: the tab goes to a new pane next to the focused pane. -->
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
  </Menu>
{/if}

<!-- The live regions stand here all the time: a screen reader may skip text that appears together with
     its region. -->
<div role="status">{#if ui.notice && !ui.noticeError}{@render toast(ui.notice, 'info')}{/if}</div>
<div role="alert">{#if ui.notice && ui.noticeError}{@render toast(ui.notice, 'alert')}{/if}</div>

{#snippet toast(text: string, icon: string)}
  <!-- An error is told apart by the icon (shape), not color alone. -->
  <!-- Only opacity leaves the element on exit, so the translateX centering stays intact. -->
  <!-- A click on it must not take the focus away from the session: an RDP server that waits for a touch
       of the security key would get a refusal. -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="toast" onmousedown={(e) => e.preventDefault()} out:fade={{ duration: duration(DUR) }}><Icon name={icon} size={14} /> {text}</div>
{/snippet}

<style>
  /* Opacity only: no transform or z-index near the session area. */
  .fade-in { animation: fade-in var(--dur-slow) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
  /* A new tab slides in a few pixels; no fill, so no transform stays on it. */
  .tab { animation: tab-in var(--dur) var(--ease-out); }
  @keyframes tab-in { from { opacity: 0; transform: translateX(-6px); } }
  .center { height: 100%; display: grid; place-items: center; }
  .link-q { margin: 0; overflow-wrap: anywhere; }
  .shell { display: flex; height: 100%; }
  main { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  /* The scrollbar of the tab bar is hidden: a visible one took height from the bar and triggered
     a second, vertical one. The bar scrolls with the mouse wheel, and the active tab comes into
     view by itself (`scroll-padding-right` leaves room for the sticky quick connect button). */
  .tabs { height: 38px; background: var(--panel); border-bottom: 1px solid var(--border); display: flex; align-items: stretch; overflow-x: auto; overflow-y: hidden; scrollbar-width: none; scroll-padding-right: 44px; flex-shrink: 0; }
  .tabs::-webkit-scrollbar { display: none; }
  /* Tabs narrow down to a fixed minimum width (badge, a few characters of the name, close button); the
     name is cut with an ellipsis and the tooltip shows it in full. */
  .tab { display: flex; align-items: center; flex: 0 1 auto; min-width: 9.5rem; border-right: 1px solid var(--border); padding-right: 4px; transition: background var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease-out), opacity var(--dur-fast) var(--ease-out); }
  .tab > button[role='tab'] { background: transparent; border: none; height: 100%; padding: 0 8px 0 12px; display: flex; align-items: center; gap: 8px; flex: 1 1 auto; min-width: 0; max-width: 220px; white-space: nowrap; }
  .tab > button[role='tab'] > .badge { flex-shrink: 0; }
  .tab-title { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .tab > .x { flex-shrink: 0; }
  .tab.active { background: var(--terminal); box-shadow: inset 0 -2px 0 var(--accent); }
  .tab:not(.active):hover { background: var(--hover); }
  /* Dragging: the moved tab fades, and a line at the edge of the tab under the pointer shows
     where the dropped one will land (the meaning is carried by the position of the line, not by
     color). */
  /* The bar has a tabindex only because of drop handling; focus after clicking the free room
     should show nothing. */
  .tabs:focus { outline: none; }
  .tab.dragged { opacity: 0.5; }
  .tab.drop-before { box-shadow: inset 3px 0 0 var(--text); }
  .tab.drop-after { box-shadow: inset -3px 0 0 var(--text); }
  .tab.active.drop-before { box-shadow: inset 3px 0 0 var(--text), inset 0 -2px 0 var(--accent); }
  .tab.active.drop-after { box-shadow: inset -3px 0 0 var(--text), inset 0 -2px 0 var(--accent); }
  /* Number of the pane in which the tab is visible: an outline like the RDP badge (shape, not
     color). */
  .pane-mark { flex-shrink: 0; font-size: 11px; line-height: 1; padding: 2px 4px; border: 1px solid var(--border-strong); border-radius: var(--radius-badge); color: var(--text-muted); }
  .tab.active .pane-mark { color: var(--text); border-color: var(--text); }
  .sr-only { position: absolute; width: 1px; height: 1px; margin: -1px; padding: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; border: 0; }
  .add { position: sticky; right: 0; flex-shrink: 0; display: flex; align-items: center; padding: 0 6px; background: var(--panel); }
  .stage { flex: 1; position: relative; background: var(--terminal); min-height: 0; }
  .welcome { position: absolute; inset: 0; display: flex; flex-direction: column; gap: 8px; align-items: center; justify-content: center; text-align: center; padding: 16px; }
  .welcome p { margin: 0; }
  kbd { font-family: var(--font-mono); font-size: 12px; border: 1px solid var(--border-strong); border-radius: var(--radius-badge); padding: 1px 5px; background: var(--surface); }
  .status { height: 26px; background: var(--panel); border-top: 1px solid var(--border); display: flex; gap: 16px; align-items: center; padding: 0 12px; flex-shrink: 0; }
  .status > span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .update { margin-left: auto; flex-shrink: 0; display: inline-flex; gap: 6px; align-items: center; height: 20px; padding: 0 8px; border: 1px solid var(--accent); border-radius: var(--radius-control); background: none; color: var(--text); font: inherit; white-space: nowrap; }
  .update:hover { background: var(--hover); }
  .update + .bell { margin-left: 0; }
  .bell { margin-left: auto; min-width: 26px; background: none; border: none; display: inline-flex; gap: 4px; align-items: center; justify-content: center; color: var(--text-muted); padding: 0 4px; height: 100%; }
  .bell:hover { color: var(--text); }
  .toast { position: fixed; bottom: 40px; left: 50%; transform: translateX(-50%); z-index: 80; background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 10px 14px; box-shadow: var(--shadow-float); display: flex; gap: 8px; align-items: center; max-width: 90vw; animation: toast-in var(--dur) var(--ease-out); }
  /* The keyframes keep translateX(-50%), the centering of the toast. */
  @keyframes toast-in { from { opacity: 0; transform: translateX(-50%) translateY(8px); } }
</style>
