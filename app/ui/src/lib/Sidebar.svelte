<script lang="ts">
  import { untrack } from 'svelte';
  import { api, type FolderView, type HostView, type Id, type TreeSort } from './api';
  import { slide } from 'svelte/transition';
  import Icon from './Icon.svelte';
  import Menu from './Menu.svelte';
  import Modal from './Modal.svelte';
  import { DUR, duration } from './motion';
  import { pieces, t, tn } from './i18n/index.svelte';
  import { modalOpen, notify, openHost, refresh, ui } from './store.svelte';
  import { baseTop, buildTree, compareText, limitedMatches, treeRows, descendantIds, dropSpot, edgeScrollSpeed, hasShown, placeAmong, siblingOrder, type FolderNode } from './tree';

  let {
    onNewHost, onNewFolder, onEditHost, onDuplicateHost, onEditFolder, onExportFolder, onSettings, onSync, onLock, onImport,
  }: {
    onNewHost: (folder: Id | null) => void;
    onNewFolder: (parent: Id | null) => void;
    onEditHost: (h: HostView) => void;
    /** Opens the new host window filled with the data of an existing one. */
    onDuplicateHost: (h: HostView) => void;
    onEditFolder: (f: FolderView) => void;
    onExportFolder: (folder: Id) => void;
    onSettings: () => void;
    onSync: () => void;
    onLock: () => void;
    /** Opens the settings on the hosts import (from an empty tree). */
    onImport: () => void;
  } = $props();

  type Sel = { kind: 'host' | 'folder'; id: Id } | null;
  /** Text in the search field, and the text the tree is filtered by: it follows after a short pause in
   *  typing, because the first letter builds the rows of nearly every host. */
  let query = $state('');
  let applied = $state('');
  const FILTER_DELAY_MS = 100;
  $effect(() => {
    const text = query;
    if (!text.trim()) {
      applied = '';
      return;
    }
    const timer = setTimeout(() => (applied = text), FILTER_DELAY_MS);
    return () => clearTimeout(timer);
  });
  let searchInput = $state<HTMLInputElement>();

  /** Clears the search field and leaves focus in it, so that typing can go on right away. */
  function clearSearch() {
    query = '';
    searchInput?.focus();
  }
  let selected = $state<Sel>(null);

  // Preview of a host note: a small box next to the row after hovering for a moment or right away
  // after moving to the row with the keyboard. It disappears on leaving, scrolling, dragging and
  // the menu.
  const PEEK_DELAY_MS = 450;
  let peek = $state<{ host: HostView; x: number; y: number } | null>(null);
  /** Height of the note: its top moves up as far as needed to keep the whole note in the window. */
  let peekHeight = $state(0);
  let peekTimer: ReturnType<typeof setTimeout> | undefined;
  function showPeek(h: HostView, row: HTMLElement, delay: number) {
    clearTimeout(peekTimer);
    if (!h.notes.trim()) { peek = null; return; }
    peekTimer = setTimeout(() => {
      const r = row.getBoundingClientRect();
      // To the right of the row; at the right edge of the window below the row.
      const right = r.right + 8 + 320 <= innerWidth;
      peek = { host: h, x: right ? r.right + 8 : Math.max(8, r.left), y: right ? r.top : r.bottom + 4 };
    }, delay);
  }
  function hidePeek() {
    clearTimeout(peekTimer);
    peek = null;
  }
  $effect(() => () => clearTimeout(peekTimer));
  let menu = $state<{ x: number; y: number; target: Sel } | null>(null);
  let confirm = $state<{ kind: 'host' | 'folder'; id: Id; name: string; count: number } | null>(null);
  let dropTarget = $state<Id | 'root' | null>(null);
  // In the custom order: an empty gap before or after the row next to which the dragged element
  // would land (in the tree, not among the favorites, which are always sorted by name).
  type Gap = { kind: 'host' | 'folder'; id: Id; parent: Id | null; after: boolean };
  let gap = $state<Gap | null>(null);
  let sortMenu = $state<{ x: number; y: number } | null>(null);

  const EXPANDED_KEY = 'mrm.expanded';
  const loadExpanded = (): Set<Id> => {
    try { return new Set(JSON.parse(localStorage.getItem(EXPANDED_KEY) ?? '[]')); } catch { return new Set(); }
  };
  let expanded = $state<Set<Id>>(loadExpanded());
  function toggle(id: Id) {
    const next = new Set(expanded);
    if (!next.delete(id)) next.add(id);
    expanded = next;
    try { localStorage.setItem(EXPANDED_KEY, JSON.stringify([...next])); } catch { /* no local storage */ }
  }

  // Showing a host from outside (a link, a new host): we expand the folders above it, select it and
  // scroll to it. The arrows go on from it: after its form closes, focus is back on the row the
  // form was opened from.
  $effect(() => {
    const id = ui.reveal;
    if (!id) return;
    untrack(() => {
      ui.reveal = null;
      const h = (ui.doc?.hosts ?? []).find((x) => x.id === id);
      if (!h) return;
      const next = new Set(expanded);
      for (let f = h.folder; f; f = (ui.doc?.folders ?? []).find((x) => x.id === f)?.parent ?? null) next.add(f);
      expanded = next;
      query = '';
      selected = { kind: 'host', id };
      queueMicrotask(() => {
        document.querySelector(`[data-host="${id}"]`)?.scrollIntoView({ block: 'nearest' });
        const key = `host-${id}`;
        if (!modalOpen() && treeEl.contains(document.activeElement)) rowEl(key)?.focus();
        else rowFocused(key);
      });
    });
  });

  const folders = $derived(ui.doc?.folders ?? []);
  // Selected folder that still exists (after a removal or pulling the remote version the id may be
  // stale).
  const selFolder = $derived(selected?.kind === 'folder' && folders.some((f) => f.id === selected!.id) ? selected.id : null);
  const hosts = $derived(ui.doc?.hosts ?? []);
  const sort = $derived<TreeSort>(ui.doc?.settings.tree_sort ?? 'name');
  const tree = $derived(buildTree(folders, hosts, sort));
  const filtering = $derived(applied.trim().length > 0);
  /** Found hosts, at most `MAX_FOUND` in the order of the tree: more rows only take time to build. */
  const MAX_FOUND = 200;
  const found = $derived(filtering ? limitedMatches(tree, applied, MAX_FOUND) : null);
  const shown = (h: HostView) => !found || found.ids.has(h.id);
  const favorites = $derived(hosts.filter((h) => h.favorite && shown(h)).sort((a, b) => compareText(a.name, b.name)));

  const isOpen = (id: Id) => filtering || expanded.has(id);

  function openMenu(e: MouseEvent | KeyboardEvent, target: Sel, el?: HTMLElement) {
    e.preventDefault();
    const r = el?.getBoundingClientRect();
    const x = e instanceof MouseEvent ? e.clientX : (r?.left ?? 0) + 24;
    const y = e instanceof MouseEvent ? e.clientY : (r?.bottom ?? 0);
    menu = { x, y, target };
    selected = target;
  }

  let treeEl: HTMLDivElement;

  // Keyboard: the tree is one stop of Tab (the row used last), the arrows walk through its rows. A
  // favorite is shown twice, so rows have their own keys.
  const rowKeys = $derived(treeRows(favorites, tree, isOpen, found && shown));
  let lastRow = $state<string | null>(null);
  let lastIndex = 0;
  const stop = $derived(lastRow !== null && rowKeys.some((r) => r.key === lastRow) ? lastRow : rowKeys[0]?.key ?? null);
  const rowEl = (key: string) => treeEl.querySelector<HTMLElement>(`[data-row="${key}"]`);

  function focusRow(i: number) {
    const r = rowKeys[i];
    if (!r) return;
    selected = { kind: r.kind, id: r.id };
    rowEl(r.key)?.focus();
  }

  function rowFocused(key: string) {
    lastRow = key;
    lastIndex = rowKeys.findIndex((r) => r.key === key);
  }

  // A removed row hands focus to the row that took its place. A row moved to another folder is made
  // anew there and keeps the focus: otherwise its neighbor would be the one selected.
  let rowHadFocus = false;
  $effect.pre(() => {
    void rowKeys;
    rowHadFocus = !!treeEl?.contains(document.activeElement);
  });
  $effect(() => {
    if (!rowKeys.length || !rowHadFocus || treeEl.contains(document.activeElement) || modalOpen()) return;
    const moved = rowKeys.findIndex((r) => r.key === untrack(() => lastRow));
    focusRow(moved >= 0 ? moved : Math.min(Math.max(lastIndex, 0), rowKeys.length - 1));
  });

  function openSortMenu(e: MouseEvent) {
    e.stopPropagation();
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    menu = null;
    sortMenu = sortMenu ? null : { x: r.left, y: r.bottom + 4 };
  }

  async function setSort(value: TreeSort) {
    sortMenu = null;
    const settings = ui.doc?.settings;
    if (!settings || settings.tree_sort === value) return;
    await run(() => api.saveSettings({ ...settings, tree_sort: value }));
  }

  async function run(action: () => Promise<unknown>) {
    try { await action(); await refresh(); } catch (e) { if (ui.phase === 'unlocked') notify(String(e), true); }
  }

  function askDelete(kind: 'host' | 'folder', id: Id) {
    if (kind === 'host') {
      confirm = { kind, id, name: hosts.find((h) => h.id === id)?.name ?? '', count: 0 };
    } else {
      const ids = descendantIds(folders, id);
      confirm = {
        kind, id, name: folders.find((f) => f.id === id)?.name ?? '',
        count: hosts.filter((h) => h.folder && ids.has(h.folder)).length,
      };
    }
  }
  async function doDelete() {
    const c = confirm;
    confirm = null;
    if (!c) return;
    await run(() => (c.kind === 'host' ? api.deleteHost(c.id) : api.deleteFolder(c.id)));
  }

  // Dragging: a host or a folder onto a folder (or onto the background = the root). A drop on a
  // host means its folder. A folder cannot be dropped on itself or on its own descendant. In the
  // custom order a host dragged over the upper or lower half of a host row, or a folder over the
  // upper or lower third of a folder row, opens a gap before or after that row, and a drop on the
  // row or on the gap puts it there (#55). The gap moves the rows below it, so the place is computed
  // in the layout without the gap (`baseTop`), and leaving a row does not close the gap: the
  // pointer then is in the gap itself or on the next row.
  let dragging: { kind: 'host' | 'folder'; id: Id; blocked: Set<Id> } | null = null;

  // Folder expand slide; none while dragging (the drop position math assumes rows stand still) or
  // filtering (every matching folder would animate at once). Read when the transition starts.
  const slideDuration = () => duration(dragging || filtering ? 0 : DUR);
  function dragStart(e: DragEvent, kind: 'host' | 'folder', id: Id) {
    e.dataTransfer?.setData('text/plain', JSON.stringify({ kind, id }));
    if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
    dragging = { kind, id, blocked: kind === 'folder' ? descendantIds(folders, id) : new Set() };
  }
  function dragEnd() {
    dragging = null;
    dropTarget = null;
    gap = null;
    scrollSpeed = 0;
  }

  /**
   * Dragging over a row: in the custom order a gap before or after it when the dragged element is
   * of the same kind and the pointer is at that part of the row, otherwise the usual move into a
   * folder (`into`). `open` means an expanded folder with content (no gap right below its row),
   * `fav` a row among the favorites (no gap).
   */
  function rowDragOver(e: DragEvent, kind: 'host' | 'folder', id: Id, parent: Id | null, open = false, fav = false) {
    // Over its own row the element has nowhere to go: no gap and no drop (the event does not reach
    // the folder below either, which would take it as a move into that folder).
    if (dragging?.kind === kind && dragging.id === id) {
      e.stopPropagation();
      gap = null;
      dropTarget = null;
      return;
    }
    const row = e.currentTarget as HTMLElement;
    let spot: 'before' | 'after' | 'into' = 'into';
    if (sort === 'custom' && !fav && dragging?.kind === kind) {
      const shown = treeEl.querySelector('.gap')?.getBoundingClientRect();
      const top = baseTop(row.getBoundingClientRect().top, shown ? { top: shown.top, height: shown.height } : null);
      spot = dropSpot(e.clientY, top, row.offsetHeight, kind === 'folder', open);
    }
    // A folder cannot land next to its own descendant (that would put it inside itself).
    if (spot === 'into' || (parent && dragging?.blocked.has(parent))) {
      dragOver(e, kind === 'folder' ? id : parent ?? 'root');
      return;
    }
    e.stopPropagation();
    e.preventDefault();
    dropTarget = null;
    const after = spot === 'after';
    if (gap?.kind !== kind || gap.id !== id || gap.after !== after) gap = { kind, id, parent, after };
  }

  function rowDrop(e: DragEvent, kind: 'host' | 'folder', id: Id, parent: Id | null) {
    if (dragging?.kind === kind && dragging.id === id) {
      e.preventDefault();
      e.stopPropagation();
      dragEnd();
      return;
    }
    if (gap?.kind === kind && gap.id === id) return gapDrop(e);
    gap = null;
    return drop(e, kind === 'folder' ? id : parent ?? 'root');
  }

  // The gap keeps its place while the pointer is over it.
  function gapDragOver(e: DragEvent) {
    if (!gap) return;
    e.preventDefault();
    e.stopPropagation();
    dropTarget = null;
  }

  function gapDrop(e: DragEvent) {
    e.preventDefault();
    e.stopPropagation();
    const g = gap;
    const moved = dragging?.kind === g?.kind ? dragging?.id : undefined;
    dragEnd();
    if (!g || !moved) return;
    const order = siblingOrder('custom');
    if (g.kind === 'host') {
      const siblings = hosts.filter((h) => h.folder === g.parent).sort(order).map((h) => h.id);
      return run(() => api.placeHost(moved, g.parent, placeAmong(siblings, moved, g.id, g.after)));
    }
    const siblings = folders.filter((f) => f.parent === g.parent).sort(order).map((f) => f.id);
    return run(() => api.placeFolder(moved, g.parent, placeAmong(siblings, moved, g.id, g.after)));
  }

  /** Whether the gap stands before (`after` false) or after the given row. */
  const gapAt = (kind: 'host' | 'folder', id: Id, after: boolean) => gap?.kind === kind && gap.id === id && gap.after === after;

  // Scrolling the list while dragging: the browser does not deliver mouse wheel events then, so the
  // list moves by itself when the dragged element is at its top or bottom edge.
  let scrollSpeed = 0;
  let scrollFrame = 0;

  function dragScroll(e: DragEvent) {
    if (!dragging) return;
    const r = treeEl.getBoundingClientRect();
    scrollSpeed = edgeScrollSpeed(e.clientY, r.top, r.bottom);
    if (scrollSpeed && !scrollFrame) scrollFrame = requestAnimationFrame(scrollStep);
  }

  function scrollStep() {
    scrollFrame = 0;
    if (!dragging || !scrollSpeed) return;
    treeEl.scrollTop += scrollSpeed;
    scrollFrame = requestAnimationFrame(scrollStep);
  }
  function dragOver(e: DragEvent, target: Id | 'root') {
    // A session tab, text or a file is not taken: `dropGuard.ts` shows that and refuses the drop.
    if (!dragging) return;
    e.stopPropagation();
    gap = null;
    if (target !== 'root' && dragging.blocked.has(target)) {
      // Without preventDefault the browser shows that dropping is not allowed here.
      if (e.dataTransfer) e.dataTransfer.dropEffect = 'none';
      dropTarget = null;
      return;
    }
    e.preventDefault();
    dropTarget = target;
  }
  async function drop(e: DragEvent, target: Id | 'root') {
    const moved = dragging;
    if (!moved) return;
    e.preventDefault();
    e.stopPropagation();
    dragEnd();
    const dest = target === 'root' ? null : target;
    await run(() => (moved.kind === 'host' ? api.moveHost(moved.id, dest) : api.moveFolder(moved.id, dest)));
  }

  function rowKey(e: KeyboardEvent, kind: 'host' | 'folder', id: Id, key: string) {
    if (e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey)) return openMenu(e, { kind, id }, e.currentTarget as HTMLElement);
    // The rest are plain keys; combinations belong to the application shortcuts.
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    const i = rowKeys.findIndex((r) => r.key === key);
    const row = rowKeys[i];
    switch (e.key) {
      case 'Enter':
        if (kind === 'host') { const h = hosts.find((x) => x.id === id); if (h) openHost(h); } else toggle(id);
        break;
      case ' ':
        selected = { kind, id };
        if (kind === 'folder') toggle(id);
        break;
      case 'ArrowDown': focusRow(i + 1); break;
      case 'ArrowUp': focusRow(i - 1); break;
      case 'Home': focusRow(0); break;
      case 'End': focusRow(rowKeys.length - 1); break;
      case 'ArrowRight':
        if (kind !== 'folder') return;
        if (!isOpen(id)) toggle(id);
        else if (rowKeys[i + 1]?.parent === key) focusRow(i + 1);
        break;
      case 'ArrowLeft':
        if (kind === 'folder' && !filtering && expanded.has(id)) toggle(id);
        else if (row?.parent) focusRow(rowKeys.findIndex((r) => r.key === row.parent));
        break;
      case 'Delete': askDelete(kind, id); break;
      default: return;
    }
    e.preventDefault();
  }

  const syncLabels = (): Record<string, string> => ({
    in_sync: t('shell.sidebar.sync_ok'), no_file: t('shell.sidebar.sync_no_file'), local_changes: t('shell.sidebar.sync_local'),
    remote_changes: t(ui.sync?.review ? 'shell.sidebar.sync_review' : 'shell.sidebar.sync_remote'), conflict: t('shell.sidebar.sync_conflict'),
  });
  const syncLabel = $derived(!ui.sync ? t('shell.sidebar.sync_checking') : !ui.sync.folder ? t('shell.sidebar.sync_off') : ui.sync.error ? t('shell.sidebar.sync_error') : syncLabels()[ui.sync.status ?? ''] ?? '');
  // A dot (shape, not color) means that something waits for attention.
  const syncPending = $derived(!!ui.sync?.folder && (!!ui.sync.error || (ui.sync.status !== null && ui.sync.status !== 'in_sync')));

  // Locking disconnects sessions, so the button tooltip says so when some are connected.
  const liveSessions = $derived(ui.tabs.filter((tab) => tab.live).length);
  const lockTitle = $derived(liveSessions ? t('shell.sidebar.lock_file_sessions', { n: liveSessions }) : t('shell.sidebar.lock_file'));

  const menuHost = $derived(menu?.target?.kind === 'host' ? hosts.find((h) => h.id === menu!.target!.id) : undefined);
  const menuFolder = $derived(menu?.target?.kind === 'folder' ? folders.find((f) => f.id === menu!.target!.id) : undefined);

  async function copyAddress(address: string) {
    try {
      await navigator.clipboard.writeText(address);
      notify(t('shell.sidebar.address_copied'));
    } catch {
      notify(t('shell.sidebar.address_copy_failed'), true);
    }
  }
</script>

<svelte:window onkeydown={(e) => { if (e.key === 'Escape') hidePeek(); }} />

{#snippet dropGap(depth: number)}
  <!-- An empty place where the dragged element will land; it takes the drop too (#55). -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="gap" style="margin-left:{8 + depth * 16}px" ondragover={gapDragOver} ondrop={gapDrop}></div>
{/snippet}

{#snippet hostRow(h: HostView, depth: number, fav = false)}
  {@const key = fav ? `fav-${h.id}` : `host-${h.id}`}
  {#if !fav && gapAt('host', h.id, false)}{@render dropGap(depth)}{/if}
  <!-- svelte-ignore a11y_click_events_have_key_events -->
  <div
    class="row" data-host={h.id} data-row={key} class:sel={selected?.kind === 'host' && selected.id === h.id}
    role="treeitem" aria-selected={selected?.kind === 'host' && selected.id === h.id} aria-level={depth + 1} tabindex={stop === key ? 0 : -1}
    style="padding-left:{8 + depth * 16}px" title={h.notes.trim() ? undefined : `${h.name} (${h.address})`}
    aria-describedby={peek?.host.id === h.id ? 'host-peek' : undefined}
    onmouseenter={(e) => showPeek(h, e.currentTarget, PEEK_DELAY_MS)} onmouseleave={hidePeek}
    onfocus={(e) => { rowFocused(key); if (e.currentTarget.matches(':focus-visible')) showPeek(h, e.currentTarget, 0); }} onblur={hidePeek}
    draggable="true" ondragstart={(e) => { hidePeek(); dragStart(e, 'host', h.id); }} ondragend={dragEnd}
    ondragover={(e) => rowDragOver(e, 'host', h.id, h.folder, false, fav)} ondragleave={() => (dropTarget = null)} ondrop={(e) => rowDrop(e, 'host', h.id, h.folder)}
    onclick={() => (selected = { kind: 'host', id: h.id })} ondblclick={() => openHost(h)}
    oncontextmenu={(e) => { hidePeek(); openMenu(e, { kind: 'host', id: h.id }); }}
    onkeydown={(e) => rowKey(e, 'host', h.id, key)}
  >
    <span class="chev"></span>
    <span class="badge {h.protocol}">{h.protocol.toUpperCase()}</span>
    <span class="name">{h.name}</span>
    {#if h.notes.trim()}<span class="star" aria-label={t('shell.sidebar.has_note')} role="img"><Icon name="file-text" size={12} /></span>{/if}
    {#if h.favorite}<span class="star"><Icon name="star" size={12} /></span>{/if}
  </div>
  {#if !fav && gapAt('host', h.id, true)}{@render dropGap(depth)}{/if}
{/snippet}

{#snippet folderRow(n: FolderNode, depth: number)}
  {#if !filtering || hasShown(n, shown)}
    {@const open = isOpen(n.folder.id)}
    {@const full = open && (n.folders.length > 0 || n.hosts.length > 0)}
    {#if gapAt('folder', n.folder.id, false)}{@render dropGap(depth)}{/if}
    {@const key = `folder-${n.folder.id}`}
    <!-- svelte-ignore a11y_click_events_have_key_events -->
    <div
      class="row" data-row={key} class:sel={selected?.kind === 'folder' && selected.id === n.folder.id} class:drop={dropTarget === n.folder.id}
      role="treeitem" aria-expanded={open} aria-selected={selected?.kind === 'folder' && selected.id === n.folder.id} aria-level={depth + 1} tabindex={stop === key ? 0 : -1}
      onfocus={() => rowFocused(key)}
      style="padding-left:{8 + depth * 16}px" title={n.folder.name}
      draggable="true" ondragstart={(e) => dragStart(e, 'folder', n.folder.id)} ondragend={dragEnd}
      ondragover={(e) => rowDragOver(e, 'folder', n.folder.id, n.folder.parent, full)} ondragleave={() => (dropTarget = null)} ondrop={(e) => rowDrop(e, 'folder', n.folder.id, n.folder.parent)}
      onclick={() => { selected = { kind: 'folder', id: n.folder.id }; toggle(n.folder.id); }}
      oncontextmenu={(e) => openMenu(e, { kind: 'folder', id: n.folder.id })}
      onkeydown={(e) => rowKey(e, 'folder', n.folder.id, key)}
    >
      <span class="chev" class:open><Icon name="chevron-right" size={14} /></span>
      <Icon name={open ? 'folder-open' : 'folder'} size={16} />
      <span class="name">{n.folder.name}</span>
    </div>
    {#if open}
      <!-- Folders only open by click, key or reveal, never during a drag; still no slide while
           dragging or filtering, so rows are not left mid-move under the pointer. -->
      <div role="group" transition:slide={{ duration: slideDuration() }}>
        {#each n.folders as c (c.folder.id)}{@render folderRow(c, depth + 1)}{/each}
        {#each n.hosts.filter(shown) as h (h.id)}{@render hostRow(h, depth + 1)}{/each}
      </div>
    {/if}
    {#if gapAt('folder', n.folder.id, true)}{@render dropGap(depth)}{/if}
  {/if}
{/snippet}

<aside>
  <div class="head">
    <div class="title">{t('shell.sidebar.hosts')}</div>
    <div class="tools">
      <button class="icon-btn" aria-label={t('shell.sidebar.sort')} title={t('shell.sidebar.sort')} aria-haspopup="menu" aria-expanded={!!sortMenu} onclick={openSortMenu}><Icon name="sort" /></button>
      <button class="icon-btn" aria-label={t('shell.sidebar.new_host')} title={t('shell.sidebar.new_host')} onclick={() => onNewHost(selFolder)}><Icon name="plus" /></button>
      <button class="icon-btn" aria-label={t('shell.sidebar.new_folder')} title={t('shell.sidebar.new_folder')} onclick={() => onNewFolder(selFolder)}><Icon name="folder" /></button>
    </div>
  </div>
  <div class="search">
    <Icon name="search" size={14} />
    <input id="host-search" type="text" bind:value={query} bind:this={searchInput} placeholder={t('shell.sidebar.search')} aria-label={t('shell.sidebar.search_hosts')} />
    {#if query}
      <button type="button" class="clear" aria-label={t('shell.sidebar.search_clear')} title={t('shell.sidebar.search_clear')} onclick={clearSearch}>
        <Icon name="close" size={14} />
      </button>
    {/if}
  </div>

  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div
    class="tree" class:drop={dropTarget === 'root'} role="tree" aria-label={t('shell.sidebar.hosts')} tabindex="-1" bind:this={treeEl}
    onscroll={hidePeek}
    ondragovercapture={dragScroll}
    ondragover={(e) => dragOver(e, 'root')} ondrop={(e) => drop(e, 'root')}
    ondragleave={(e) => {
      dropTarget = null;
      // The gap closes when the pointer leaves the list, not when it passes between its rows.
      if (e.relatedTarget instanceof Node && !treeEl.contains(e.relatedTarget)) gap = null;
    }}
    oncontextmenu={(e) => e.target === e.currentTarget && openMenu(e, null)}
  >
    {#if hosts.length === 0 && folders.length === 0}
      <div class="empty">
        <Icon name="host" size={28} />
        <p>{t('shell.sidebar.no_hosts')}</p>
        <p class="hint">{t('shell.sidebar.no_hosts_hint')}</p>
        <button class="btn compact" onclick={() => onNewHost(null)}>
          <Icon name="plus" size={14} />{t('shell.sidebar.new_host')}
        </button>
        <button class="btn compact" onclick={() => onNewFolder(null)}>
          <Icon name="folder" size={14} />{t('shell.sidebar.new_folder')}
        </button>
        <button class="btn compact" onclick={onImport}>
          <Icon name="download" size={14} />{t('shell.sidebar.import_hosts')}
        </button>
      </div>
    {:else}
      {#if favorites.length}
        <div class="section">{t('shell.sidebar.favorites')}</div>
        {#each favorites as h (h.id)}{@render hostRow(h, 0, true)}{/each}
        <div class="section">{t('shell.sidebar.all')}</div>
      {/if}
      {#each tree.roots as n (n.folder.id)}{@render folderRow(n, 0)}{/each}
      {#each tree.rootHosts.filter(shown) as h (h.id)}{@render hostRow(h, 0)}{/each}
      {#if found && found.total === 0}
        <div class="empty"><Icon name="search" size={28} /><p>{t('shell.sidebar.no_results', { query: applied })}</p></div>
      {:else if found && found.total > found.ids.size}
        <p class="more" role="status">{t('shell.sidebar.search_more', { shown: found.ids.size, total: found.total })}</p>
      {/if}
    {/if}
  </div>

  <div class="foot">
    <button class="icon-btn" aria-label={t('shell.sidebar.settings')} title={t('shell.sidebar.settings')} onclick={onSettings}><Icon name="sliders" /></button>
    <button class="icon-btn sync" aria-label={t('shell.sidebar.sync', { state: syncLabel })} title={t('shell.sidebar.sync', { state: syncLabel })} onclick={onSync}>
      <Icon name={ui.sync?.status === 'conflict' ? 'alert' : 'sync'} />
      {#if syncPending}<span class="dot"></span>{/if}
    </button>
    <button class="icon-btn" aria-label={lockTitle} title={lockTitle} onclick={onLock}><Icon name="lock" /></button>
  </div>
</aside>

{#if peek}
  <div id="host-peek" class="peek" role="tooltip" bind:offsetHeight={peekHeight} style="left:{peek.x}px; top:{Math.max(8, Math.min(peek.y, innerHeight - peekHeight - 8))}px">
    <div class="peek-head"><span class="badge {peek.host.protocol}">{peek.host.protocol.toUpperCase()}</span> <b>{peek.host.name}</b></div>
    <div class="peek-addr mono">{peek.host.address}</div>
    <p class="peek-note">{peek.host.notes}</p>
  </div>
{/if}

{#if menu}
  <Menu x={menu.x} y={menu.y} label={menuHost?.name ?? menuFolder?.name ?? t('shell.sidebar.hosts')} onclose={() => (menu = null)}>
    {#if menuHost}
      <button role="menuitem" onclick={() => openHost(menuHost)}><Icon name={menuHost.protocol === 'ftp' ? 'folder' : 'terminal'} /> {t('shell.connect')}</button>
      {#if menuHost.protocol === 'rdp'}
        <button role="menuitem" onclick={() => openHost(menuHost, undefined, true)}><Icon name="terminal" /> {t('shell.sidebar.connect_cli')}</button>
      {:else if menuHost.protocol === 'ssh'}
        <button role="menuitem" onclick={() => openHost(menuHost, undefined, false, true)}><Icon name="folder" /> {t('shell.sidebar.connect_files')}</button>
      {/if}
      <button role="menuitem" onclick={() => onEditHost(menuHost)}><Icon name="pencil" /> {t('common.edit')}</button>
      <button role="menuitem" onclick={() => onDuplicateHost(menuHost)}><Icon name="host" /> {t('shell.sidebar.duplicate')}</button>
      <button role="menuitem" onclick={() => run(() => api.setFavorite(menuHost.id, !menuHost.favorite))}>
        <Icon name="star" /> {menuHost.favorite ? t('shell.sidebar.remove_favorite') : t('shell.sidebar.add_favorite')}
      </button>
      <button role="menuitem" onclick={() => copyAddress(menuHost.address)}><Icon name="copy" /> {t('shell.sidebar.copy_address')}</button>
      <hr />
      <button role="menuitem" class="danger" onclick={() => askDelete('host', menuHost.id)}><Icon name="trash" /> {t('common.delete')}</button>
    {:else if menuFolder}
      <button role="menuitem" onclick={() => onNewHost(menuFolder.id)}><Icon name="plus" /> {t('shell.sidebar.new_host_here')}</button>
      <button role="menuitem" onclick={() => onNewFolder(menuFolder.id)}><Icon name="folder" /> {t('shell.sidebar.new_subfolder')}</button>
      <button role="menuitem" onclick={() => onEditFolder(menuFolder)}><Icon name="sliders" /> {t('shell.sidebar.properties')}</button>
      <button role="menuitem" onclick={() => onExportFolder(menuFolder.id)}><Icon name="upload" /> {t('shell.sidebar.export')}</button>
      <hr />
      <button role="menuitem" class="danger" onclick={() => askDelete('folder', menuFolder.id)}><Icon name="trash" /> {t('common.delete')}</button>
    {:else}
      <button role="menuitem" onclick={() => onNewHost(null)}><Icon name="plus" /> {t('shell.sidebar.new_host')}</button>
      <button role="menuitem" onclick={() => onNewFolder(null)}><Icon name="folder" /> {t('shell.sidebar.new_folder')}</button>
    {/if}
  </Menu>
{/if}

{#if sortMenu}
  <Menu x={sortMenu.x} y={sortMenu.y} label={t('shell.sidebar.sort')} onclose={() => (sortMenu = null)}>
    {#each [['name', t('shell.sidebar.sort_name')], ['name_desc', t('shell.sidebar.sort_name_desc')], ['custom', t('shell.sidebar.sort_custom')]] as [value, label] (value)}
      <button role="menuitemradio" aria-checked={sort === value} onclick={() => setSort(value as TreeSort)}>
        <span class="mark">{#if sort === value}<Icon name="check-circle" size={14} />{/if}</span>{label}
      </button>
    {/each}
  </Menu>
{/if}

{#if confirm}
  <Modal title={t('shell.sidebar.confirm_delete')} onclose={() => (confirm = null)} width={440}>
    <p style="margin:0">
      {#if confirm.kind === 'host'}
        {#each pieces(t('shell.sidebar.delete_host')) as part}{#if part === '{name}'}<b>{confirm.name}</b>{:else}{part}{/if}{/each}
      {:else}
        {#each pieces(tn('shell.sidebar.delete_folder', confirm.count)) as part}{#if part === '{name}'}<b>{confirm.name}</b>{:else}{part}{/if}{/each}
      {/if}
    </p>
    {#snippet footer()}
      <button class="btn" onclick={() => (confirm = null)}>{t('common.cancel')}</button>
      <button class="btn danger" onclick={doDelete}><Icon name="trash" /> {t('common.delete')}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  aside { width: 300px; background: var(--panel); border-right: 1px solid var(--border); display: flex; flex-direction: column; flex-shrink: 0; }
  .head { display: flex; align-items: center; justify-content: space-between; padding: 12px 12px 8px 16px; }
  .title { font-size: 16px; font-weight: 600; }
  .tools { display: flex; gap: 2px; }
  .search { display: flex; align-items: center; gap: 8px; margin: 0 12px 8px; padding: 0 10px; height: 32px; border: 1px solid var(--border-control); border-radius: var(--radius-control); background: var(--surface); transition: border-color var(--dur-fast) var(--ease-out); }
  .search:focus-within { border-color: var(--accent); }
  .search input { border: none; background: transparent; height: 100%; padding: 0; outline: none; flex: 1; min-width: 0; }
  /* The clear button fits inside the field: without its own background and frame, the lightness
     of the icon sets it apart. */
  .search .clear { flex: none; display: grid; place-items: center; width: 20px; height: 20px; margin-right: -4px; padding: 0; border: none; background: transparent; color: var(--text-muted); border-radius: 4px; cursor: pointer; }
  .search .clear:hover { color: var(--text); background: var(--hover); }
  .tree { flex: 1; overflow: auto; padding: 4px 6px; }
  .tree.drop { outline: 2px dashed var(--border-strong); outline-offset: -4px; }
  .section { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); padding: 10px 10px 4px; }
  .row { transition: background-color var(--dur-fast) var(--ease-out); height: 32px; display: flex; align-items: center; gap: 8px; border-radius: var(--radius-control); cursor: default; user-select: none; padding-right: 8px; }
  .row:hover { background: var(--hover); }
  /* The accent bar sets the selected row apart from the hovered one, like in the settings tabs. */
  .row.sel { background: var(--hover); box-shadow: inset 2px 0 0 var(--accent); }
  .row.drop { background: var(--hover); outline: 2px solid var(--accent); outline-offset: -2px; }
  /* Place in the custom order: an empty dotted gap between the rows (shape, not color), indented
     like the row it stands next to. Its height moves the rows below it (`baseTop`). */
  .gap { height: 12px; margin-right: 8px; box-sizing: border-box; border: 2px dotted var(--accent); border-radius: var(--radius-control); }
  .mark { width: 14px; display: inline-flex; }
  .row:focus-visible { outline-offset: -2px; }
  .chev { width: 14px; display: inline-flex; flex-shrink: 0; transition: transform var(--dur) var(--ease-out); }
  .chev.open { transform: rotate(90deg); }
  .name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; }
  .star { color: var(--text-muted); display: inline-flex; }
  /* Note preview: like a menu (panel, border, shadow), read only; it does not capture the mouse. */
  .peek { animation: fade-in var(--dur-fast) var(--ease-out); position: fixed; z-index: 40; width: 320px; max-width: calc(100vw - 16px); background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-menu); box-shadow: var(--shadow-float); padding: 10px 12px; pointer-events: none; font-size: 13px; }
  .peek-head { display: flex; gap: 8px; align-items: center; min-width: 0; }
  /* The whole name: the row of a host with a note has no hint of its own with it. */
  .peek-head b { min-width: 0; overflow-wrap: anywhere; font-weight: 600; }
  .peek-addr { color: var(--text-muted); font-size: 12px; margin-top: 2px; overflow-wrap: anywhere; }
  .peek-note { margin: 8px 0 0; padding-top: 8px; border-top: 1px solid var(--border); white-space: pre-wrap; overflow-wrap: anywhere; max-height: 160px; overflow: hidden; }
  .empty { animation: fade-in var(--dur) var(--ease-out); display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 32px 12px; color: var(--text-muted); text-align: center; }
  .empty p { margin: 0; overflow-wrap: anywhere; }
  .more { margin: 0; padding: 8px 10px 12px; font-size: 12px; color: var(--text-muted); }
  .empty .hint { font-size: 12px; }
  .sync { position: relative; }
  .dot { animation: dot-in var(--dur) var(--ease-out); position: absolute; top: 3px; right: 3px; width: 7px; height: 7px; border-radius: 50%; background: var(--accent); border: 1px solid var(--panel); }
  .foot { display: flex; gap: 4px; padding: 8px 12px; border-top: 1px solid var(--border); }

  @keyframes fade-in { from { opacity: 0; } }
  @keyframes dot-in { from { opacity: 0; transform: scale(0.4); } }

  /* Below 900 px the sidebar gets narrower, but the names stay: badges alone do not tell hosts
     apart. */
  @media (max-width: 899px) {
    aside { width: 190px; }
    .head { padding: 10px 8px 6px 12px; }
    .search { margin: 0 8px 6px; }
    .tree { padding: 4px; }
    .row { gap: 6px; padding-right: 6px; }
  }
</style>
