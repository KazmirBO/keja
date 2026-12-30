<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { SvelteMap, SvelteSet } from 'svelte/reactivity';
  import Icon from './Icon.svelte';
  import Menu from './Menu.svelte';
  import { api } from './api';
  import { modalOpen, notify } from './store.svelte';
  import { dateLocale, t, tn } from './i18n/index.svelte';
  import { ancestors, displayName, isDir, openDirs, parentPath, refreshOrder, ROOT, rows, sameListing, type DirState, type EntryKind, type Row } from './remoteTree';
  import { droppedFiles, formatSize, hasFiles } from './upload';
  import { hasControl } from './paste';

  // Panel of files on the server: a tree from `/` expanded to the current directory of the
  // terminal. Directories load only when expanded (SFTP). Dropping files on a directory or "Upload
  // files here..." hands the upload to `UploadFiles` through `onupload` and `onpick`, and a new
  // folder, a new name and removal go to `RemoteChange` through `onmanage` (its windows must stand
  // outside this panel, which has its own stacking context). In a files tab (`terminal` false) the
  // panel fills the view, starts in the home directory and has no close button. SFTP does not report changes in directories, so the list refreshes on the header
  // button and by itself after terminal events that are usually followed by a change: after a sent
  // Enter (when the output goes quiet) and after a new prompt reported with the OSC 7 sequence.
  let {
    sessionId, cwdHint, onclose, onupload, onpick, ondownload, onmanage, terminal = true, plain = false,
  }: {
    sessionId: string | null;
    /** Directory reported by the shell with the OSC 7 sequence (when the shell does that). */
    cwdHint: string | null;
    /** Closing the panel; without it (files tab) there is no close button. */
    onclose?: () => void;
    /** A change on the server: a new folder in a directory, a new name or removal of an entry. */
    onmanage: (action: 'mkdir' | 'rename' | 'remove', path: string) => void;
    /** The panel stands next to a terminal (`false`: a files tab without a shell). */
    terminal?: boolean;
    /** The files go over plain FTP: the header says that nothing is encrypted. */
    plain?: boolean;
    onupload: (files: File[], dir: string) => void;
    onpick: (dir: string) => void;
    /** Download of a file or directory to the local disk. */
    ondownload: (path: string) => void;
  } = $props();

  const dirs = new SvelteMap<string, DirState>();
  const expanded = new SvelteSet<string>();
  let showHidden = $state(false);
  let current = $state<string | null>(null);
  let focused = $state<string>(ROOT);
  let locating = $state(false);
  let refreshing = $state(false);
  /** After Enter: the refresh waits until the terminal output goes quiet. */
  let awaitingQuiet = false;
  let refreshTimer: ReturnType<typeof setTimeout> | undefined;

  /** An automatic pass reads at most this many directories; the button refreshes all visible
   *  ones. */
  const AUTO_DIRS = 12;
  /** Silence in the terminal output after Enter after which we consider the command finished. */
  const QUIET_MS = 1000;
  /** Delay after a prompt from OSC 7 (the shell prints it right after the command ends). */
  const PROMPT_MS = 300;
  let dropTarget = $state<string | null>(null);
  let menu = $state<{ x: number; y: number; path: string; dir: boolean; kind: EntryKind } | null>(null);

  const list = $derived(rows(dirs, expanded, showHidden, current));
  const entries = $derived(list.filter((r): r is Extract<Row, { type: 'entry' }> => r.type === 'entry'));

  // Every open panel has rows of its own under the same paths, so the ids carry the panel too:
  // otherwise focus and scrolling would go to the first panel in the document.
  const panelId = $props.id();
  const rowId = (path: string) => `rf-${panelId}-${encodeURIComponent(path)}`;

  async function load(path: string, force = false) {
    const id = sessionId;
    if (!id) return;
    const known = dirs.get(path);
    if (!force && known && known.status !== 'error') return;
    // Re-reading a directory keeps the old list, or the old error (the way to the current directory
    // may lead through one that cannot be read), until the server replies, so that the tree does
    // not flicker with a "Loading" row after every command in the terminal.
    if (!known || !force) dirs.set(path, { status: 'loading' });
    try {
      const r = await api.remoteList(id, path);
      const shown = dirs.get(path);
      if (shown?.status === 'ok' && sameListing(shown, r)) return;
      dirs.set(path, { status: 'ok', entries: r.entries, more: r.more });
    } catch (e) {
      // A session that ended during a read does not turn a loaded list into an error.
      if (id !== sessionId && known?.status === 'ok') return;
      dirs.set(path, { status: 'error', error: String(e) });
    }
  }

  /** Re-reads the visible expanded directories, parent before children, one after another. */
  async function refreshAll(limit = Infinity) {
    if (!sessionId || refreshing) return;
    refreshing = true;
    try {
      for (const p of refreshOrder(openDirs(list), current, limit)) {
        // The refreshed parent may no longer have this directory, and the first read may still be
        // running.
        if (!openDirs(rows(dirs, expanded, showHidden, current)).includes(p) || dirs.get(p)?.status === 'loading') continue;
        await load(p, true);
      }
    } finally {
      refreshing = false;
    }
  }

  function refreshIn(delay: number) {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      // A running pass may already have gone past the changed directory: the next one starts after
      // it.
      if (refreshing) return refreshIn(delay);
      awaitingQuiet = false;
      void refreshAll(AUTO_DIRS);
    }, delay);
  }

  /** The terminal sent Enter: the list refreshes when the terminal output goes quiet. */
  export function commandSent() {
    awaitingQuiet = true;
    refreshIn(QUIET_MS);
  }

  /** The terminal got data from the server: the command after Enter is still writing, so we keep
   *  waiting. */
  export function outputSeen() {
    if (awaitingQuiet) refreshIn(QUIET_MS);
  }

  /** The shell reported a prompt (OSC 7), that is the command has ended. */
  export function promptSeen() {
    refreshIn(PROMPT_MS);
  }

  /** Refreshes a directory if it is loaded (e.g. after uploading files to it). */
  export function refresh(path: string) {
    if (dirs.has(path)) void load(path, true);
  }

  /** Forgets a removed or renamed entry with everything below it: a new directory of the same name
   *  must not show the old contents. */
  export function forget(path: string) {
    for (const p of [...dirs.keys(), ...expanded]) {
      if (p !== path && !p.startsWith(`${path}/`)) continue;
      dirs.delete(p);
      expanded.delete(p);
    }
  }

  let tree: HTMLDivElement;
  /** Focus waits for the tree to be read. */
  let focusWanted = false;

  /** Moves focus to the tree: to its current row, or to the tree itself until the rows are there. */
  export function focusTree() {
    const row = document.getElementById(rowId(focused));
    focusWanted = !row;
    (row ?? tree).focus({ preventScroll: true });
  }

  // A focused row that disappears (removed, renamed, a changed list) hands focus to the nearest
  // directory that is still there.
  let rowHadFocus = false;
  $effect.pre(() => {
    void list;
    rowHadFocus = !!tree?.contains(document.activeElement);
  });
  $effect(() => {
    if (!entries.length) return;
    if (!entries.some((r) => r.path === focused)) {
      let p = focused;
      while (p !== ROOT && !entries.some((r) => r.path === p)) p = parentPath(p);
      focused = p;
    }
    if (rowHadFocus && !tree.contains(document.activeElement) && !modalOpen()) focusRow(focused);
  });

  /** Determines the current directory of the terminal and expands the tree to it. */
  async function locate() {
    const id = sessionId;
    if (!id || locating) return;
    locating = true;
    let cwd = terminal ? cwdHint ?? (await api.remoteCwd(id).catch(() => null)) : null;
    if (!cwd) {
      cwd = await api.sftpHome(id).catch(() => null);
      if (cwd && terminal) notify(t('shell.files.cwd_unknown'));
    }
    cwd ??= ROOT;
    current = cwd;
    for (const p of ancestors(cwd)) {
      expanded.add(p);
      await load(p);
      if (p === cwd || dirs.get(p)?.status === 'ok') continue;
      // A directory on the way may be closed to this account while the one below it is open
      // (`/home` with 0711). When that one cannot be read either, there is nothing to go on to.
      await load(cwd);
      if (dirs.get(cwd)?.status !== 'ok') break;
    }
    locating = false;
    focused = cwd;
    await tick();
    document.getElementById(rowId(cwd))?.scrollIntoView({ block: 'center' });
    if (focusWanted && document.activeElement === tree) focusTree();
    focusWanted = false;
  }

  function toggle(path: string) {
    if (expanded.has(path)) {
      expanded.delete(path);
    } else {
      expanded.add(path);
      void load(path);
    }
  }

  function focusRow(path: string) {
    focused = path;
    void tick().then(() => document.getElementById(rowId(path))?.focus());
  }

  function keydown(e: KeyboardEvent, r: Extract<Row, { type: 'entry' }>) {
    const i = entries.findIndex((x) => x.path === r.path);
    const dir = isDir(r.kind);
    switch (e.key) {
      case 'ArrowDown': if (entries[i + 1]) focusRow(entries[i + 1].path); break;
      case 'ArrowUp': if (entries[i - 1]) focusRow(entries[i - 1].path); break;
      case 'ArrowRight': if (dir && !r.expanded) toggle(r.path); break;
      case 'ArrowLeft':
        if (dir && r.expanded) toggle(r.path);
        else if (r.path !== ROOT) focusRow(parentPath(r.path));
        break;
      case 'Enter': case ' ': if (dir) toggle(r.path); break;
      case 'Home': if (entries[0]) focusRow(entries[0].path); break;
      case 'End': if (entries.length) focusRow(entries[entries.length - 1].path); break;
      case 'ContextMenu': {
        const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
        openMenu(rect.left + 24, rect.bottom, r.path, r.kind);
        break;
      }
      case 'Escape': onclose?.(); break;
      case 'Delete': if (r.path !== ROOT && sessionId) onmanage('remove', r.path); break;
      case 'F2': if (r.path !== ROOT && sessionId) onmanage('rename', r.path); break;
      default: return;
    }
    e.preventDefault();
    e.stopPropagation();
  }

  /** Escape closes the panel also from its header buttons. */
  function panelKey(e: KeyboardEvent) {
    if (e.key !== 'Escape' || !onclose) return;
    e.preventDefault();
    e.stopPropagation();
    onclose();
  }

  function openMenu(x: number, y: number, path: string, kind: EntryKind) {
    menu = { x, y, path, dir: isDir(kind), kind };
  }

  function copyPath(path: string) {
    // Names from the server may contain control characters (end of line, ESC) that are not visible
    // in the panel and after pasting into the terminal would run a command.
    if (hasControl(path)) {
      notify(t('shell.files.copy_control'), true);
      return;
    }
    navigator.clipboard?.writeText(path).then(() => notify(t('shell.files.copied')), () => notify(t('shell.files.copy_failed'), true));
  }

  // Dropping files on a row uploads them to that directory (on a file: to the file's directory),
  // and on the panel background to the current directory of the terminal. The events do not go on
  // to the terminal.
  function dragOver(e: DragEvent, target: string | null) {
    if (!hasFiles(e.dataTransfer)) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer) e.dataTransfer.dropEffect = sessionId ? 'copy' : 'none';
    dropTarget = target;
  }

  function drop(e: DragEvent, target: string | null) {
    if (!hasFiles(e.dataTransfer) || !e.dataTransfer) return;
    e.preventDefault();
    e.stopPropagation();
    dropTarget = null;
    const dir = target ?? current;
    if (!dir) return;
    const { files, folders } = droppedFiles(e.dataTransfer);
    if (folders) notify(t('shell.upload.folders_skipped', { n: folders }), !files.length);
    if (files.length) onupload(files, dir);
  }

  const targetOf = (r: Extract<Row, { type: 'entry' }>) => (isDir(r.kind) ? r.path : parentPath(r.path));

  onMount(() => {
    void locate();
    return () => clearTimeout(refreshTimer);
  });
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<aside
  class="panel" class:full={!terminal} aria-label={t('shell.files.title')}
  onkeydown={panelKey}
  ondragenter={(e) => dragOver(e, null)} ondragover={(e) => dragOver(e, null)}
  ondragleave={() => (dropTarget = null)} ondrop={(e) => drop(e, null)}
>
  <header>
    <span class="title">{t('shell.files.title')}</span>
    {#if plain}<span class="plain" title={t('shell.files.plain_hint')}><Icon name="alert" size={12} /> {t('shell.files.plain')}</span>{/if}
    {#if terminal}
      <button class="icon-btn" type="button" aria-label={t('shell.files.locate')} title={t('shell.files.locate')} disabled={locating} onclick={() => void locate()}>
        <Icon name="terminal" size={14} />
      </button>
    {/if}
    <button class="icon-btn" type="button" aria-label={t('shell.files.refresh_all')} title={t('shell.files.refresh_all')} disabled={!sessionId || refreshing} onclick={() => void refreshAll()}>
      <Icon name="refresh" size={14} />
    </button>
    <button
      class="icon-btn" type="button" aria-pressed={showHidden}
      aria-label={showHidden ? t('shell.files.hidden_hide') : t('shell.files.hidden_show')}
      title={showHidden ? t('shell.files.hidden_hide') : t('shell.files.hidden_show')}
      onclick={() => (showHidden = !showHidden)}
    >
      <Icon name={showHidden ? 'eye' : 'eye-off'} size={14} />
    </button>
    {#if onclose}
      <button class="icon-btn" type="button" aria-label={t('shell.files.close')} title={t('shell.files.close')} onclick={onclose}>
        <Icon name="close" size={14} />
      </button>
    {/if}
  </header>
  {#if current}
    <div class="cwd mono" title={displayName(current)}><span>{displayName(current)}</span></div>
  {/if}
  <div class="tree" role="tree" tabindex="-1" aria-label={t('shell.files.title')} bind:this={tree}>
    {#each list as r (`${r.type}:${r.path}`)}
      {#if r.type === 'entry'}
        {@const dir = isDir(r.kind)}
        <div
          id={rowId(r.path)} role="treeitem" tabindex={focused === r.path ? 0 : -1}
          aria-level={r.depth + 1} aria-expanded={dir ? r.expanded : undefined} aria-selected={r.path === current}
          class="row" class:current={r.path === current} class:drop={dir && dropTarget === r.path}
          style="padding-left:{6 + r.depth * 14}px"
          title={r.kind === 'link' || r.kind === 'link_dir' ? `${displayName(r.name)} (${t('shell.files.link')})` : displayName(r.name)}
          onclick={() => { focused = r.path; if (dir) toggle(r.path); }}
          onkeydown={(e) => keydown(e, r)}
          oncontextmenu={(e) => { e.preventDefault(); e.stopPropagation(); focused = r.path; openMenu(e.clientX, e.clientY, r.path, r.kind); }}
          ondragenter={(e) => dragOver(e, targetOf(r))} ondragover={(e) => dragOver(e, targetOf(r))} ondrop={(e) => drop(e, targetOf(r))}
        >
          <span class="chev" class:open={dir && r.expanded}>{#if dir}<Icon name="chevron-right" size={12} />{/if}</span>
          <Icon name={dir ? (r.expanded ? 'folder-open' : 'folder') : r.kind === 'link' ? 'link' : 'file-text'} size={14} />
          <span class="name">{displayName(r.name)}</span>
          {#if r.kind === 'link_dir'}<Icon name="link" size={12} />{/if}
          {#if r.path === current && terminal}<span class="tag" aria-label={t('shell.files.current')} title={t('shell.files.current')}><Icon name="terminal" size={12} /></span>{/if}
          {#if r.size !== null}<span class="size muted">{formatSize(r.size, dateLocale())}</span>{/if}
        </div>
      {:else}
        <div class="info muted" class:loading={r.type === 'loading'} class:error={r.type === 'error'} style="padding-left:{26 + r.depth * 14}px" role={r.type === 'error' ? 'alert' : undefined}>
          {#if r.type === 'loading'}{t('shell.files.loading')}
          {:else if r.type === 'empty'}{t('shell.files.empty')}
          {:else if r.type === 'hidden'}{t('shell.files.only_hidden')}
          {:else if r.type === 'more'}{tn('shell.files.more', r.count ?? 0)}
          {:else}<Icon name="alert" size={12} /> {r.text}{/if}
        </div>
      {/if}
    {/each}
  </div>
</aside>

{#if menu}
  {@const m = menu}
  <Menu x={m.x} y={m.y} label={displayName(m.path)} onclose={() => (menu = null)}>
    <button role="menuitem" disabled={!sessionId || m.kind === 'other'} onclick={() => ondownload(m.path)}><Icon name="download" /> {t('shell.download.menu')}</button>
    <button role="menuitem" disabled={!sessionId} onclick={() => onpick(m.dir ? m.path : parentPath(m.path))}><Icon name="upload" /> {t('shell.files.upload_here')}</button>
    {#if m.dir}
      <button role="menuitem" onclick={() => { expanded.add(m.path); void load(m.path, true); }}><Icon name="refresh" /> {t('shell.files.refresh')}</button>
    {/if}
    <button role="menuitem" onclick={() => copyPath(m.path)}><Icon name="copy" /> {t('shell.files.copy_path')}</button>
    <button role="menuitem" disabled={!sessionId} onclick={() => onmanage('mkdir', m.dir ? m.path : parentPath(m.path))}><Icon name="plus" /> {t('shell.files.new_folder')}</button>
    <button role="menuitem" disabled={!sessionId || m.path === ROOT} onclick={() => onmanage('rename', m.path)}><Icon name="pencil" /> {t('shell.files.rename')}</button>
    <button role="menuitem" disabled={!sessionId || m.path === ROOT} onclick={() => onmanage('remove', m.path)}><Icon name="trash" /> {t('shell.files.delete')}</button>
  </Menu>
{/if}

<style>
  .panel {
    position: absolute; top: 0; right: 0; bottom: 0; width: var(--files-w, 300px); z-index: 2;
    display: flex; flex-direction: column; background: var(--panel); border-left: 1px solid var(--border);
  }
  /* Files tab: the panel is the whole view, without its own stacking context, so that the progress
     bars of transfers placed after it in the document stay above it. */
  .panel.full { width: auto; left: 0; border-left: none; z-index: auto; }
  header { display: flex; align-items: center; gap: 2px; padding: 6px 6px 6px 12px; border-bottom: 1px solid var(--border); }
  .title { flex: 1; min-width: 0; font-weight: 600; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .plain { display: inline-flex; align-items: center; gap: 4px; flex: none; margin-right: 6px; padding: 2px 6px; font-size: 11px; font-weight: 600; border: 1px dashed var(--text); border-radius: var(--radius-badge); }
  .tree:focus-visible { outline: none; }
  /* A long path is cut from the left: its end matters more. */
  .cwd { padding: 6px 12px; border-bottom: 1px solid var(--border); overflow: hidden; white-space: nowrap; text-overflow: ellipsis; direction: rtl; text-align: left; color: var(--text-muted); }
  .cwd span { direction: ltr; unicode-bidi: plaintext; }
  .tree { flex: 1; overflow: auto; padding: 4px; }
  .row { height: 26px; display: flex; align-items: center; gap: 6px; border-radius: var(--radius-control); cursor: default; user-select: none; padding-right: 8px; font-size: 13px; transition: background var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease-out), outline-color var(--dur-fast) var(--ease-out); animation: row-in var(--dur) var(--ease-out); }
  /* Only newly mounted rows (an expanded directory) animate; cheap: opacity and a 3 px shift, and no
     fill, so no transform is left on the row. */
  @keyframes row-in { from { opacity: 0; transform: translateY(-3px); } }
  .row:hover { background: var(--hover); }
  .row.current { box-shadow: inset 2px 0 0 var(--accent); font-weight: 600; }
  .row.drop { background: var(--hover); outline: 2px solid var(--accent); outline-offset: -2px; }
  .row:focus-visible { outline-offset: -2px; }
  .chev { width: 12px; flex: none; display: inline-flex; transition: transform var(--dur-fast) var(--ease-out); }
  .chev.open { transform: rotate(90deg); }
  .name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tag { display: inline-flex; }
  .size { font-size: 11px; flex: none; }
  .info { font-size: 12px; min-height: 22px; display: flex; align-items: center; gap: 6px; padding-right: 8px; overflow-wrap: anywhere; }
  .info.loading { animation-delay: 150ms; }
  .info.error { color: var(--text); }
  /* The delay keeps a fast read from flashing "Loading"; the backwards fill hides the row until then. */
  .info { animation: info-in var(--dur) var(--ease-out) backwards; }
  @keyframes info-in { from { opacity: 0; } }
</style>
