<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { SvelteMap, SvelteSet } from 'svelte/reactivity';
  import Icon from './Icon.svelte';
  import { api } from './api';
  import { notify } from './store.svelte';
  import { dateLocale, t, tn } from './i18n/index.svelte';
  import { ancestors, displayName, isDir, parentPath, ROOT, rows, type DirState, type EntryKind, type Row } from './remoteTree';
  import { droppedFiles, formatSize, hasFiles } from './upload';
  import { hasControl } from './paste';

  // Panel plików na serwerze: drzewo od `/` rozwinięte do bieżącego katalogu terminala. Katalogi
  // wczytują się dopiero przy rozwinięciu (SFTP). Panel tylko czyta; upuszczenie plików na katalog
  // albo "Wyślij pliki tutaj..." przekazuje wysyłkę do `UploadFiles` przez `onupload` i `onpick`.
  let {
    sessionId, cwdHint, onclose, onupload, onpick, ondownload,
  }: {
    sessionId: string | null;
    /** Katalog zgłoszony przez powłokę sekwencją OSC 7 (gdy powłoka to robi). */
    cwdHint: string | null;
    onclose: () => void;
    onupload: (files: File[], dir: string) => void;
    onpick: (dir: string) => void;
    /** Pobranie pliku albo katalogu na dysk lokalny. */
    ondownload: (path: string) => void;
  } = $props();

  const dirs = new SvelteMap<string, DirState>();
  const expanded = new SvelteSet<string>();
  let showHidden = $state(false);
  let current = $state<string | null>(null);
  let focused = $state<string>(ROOT);
  let locating = $state(false);
  let dropTarget = $state<string | null>(null);
  let menu = $state<{ x: number; y: number; path: string; dir: boolean; kind: EntryKind } | null>(null);

  const list = $derived(rows(dirs, expanded, showHidden));
  const entries = $derived(list.filter((r): r is Extract<Row, { type: 'entry' }> => r.type === 'entry'));

  const rowId = (path: string) => `rf-${encodeURIComponent(path)}`;

  async function load(path: string, force = false) {
    const id = sessionId;
    if (!id) return;
    const known = dirs.get(path);
    if (!force && known && known.status !== 'error') return;
    dirs.set(path, { status: 'loading' });
    try {
      const r = await api.remoteList(id, path);
      dirs.set(path, { status: 'ok', entries: r.entries, more: r.more });
    } catch (e) {
      dirs.set(path, { status: 'error', error: String(e) });
    }
  }

  /** Odświeża katalog, jeśli jest wczytany (np. po wysłaniu do niego plików). */
  export function refresh(path: string) {
    if (dirs.has(path)) void load(path, true);
  }

  /** Ustala bieżący katalog terminala i rozwija drzewo do niego. */
  async function locate() {
    const id = sessionId;
    if (!id || locating) return;
    locating = true;
    let cwd = cwdHint ?? (await api.remoteCwd(id).catch(() => null));
    if (!cwd) {
      cwd = await api.sftpHome(id).catch(() => null);
      if (cwd) notify(t('shell.files.cwd_unknown'));
    }
    cwd ??= ROOT;
    current = cwd;
    for (const p of ancestors(cwd)) {
      expanded.add(p);
      await load(p);
      if (dirs.get(p)?.status !== 'ok') break;
    }
    locating = false;
    focused = cwd;
    await tick();
    document.getElementById(rowId(cwd))?.scrollIntoView({ block: 'center' });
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
      case 'Escape': onclose(); break;
      default: return;
    }
    e.preventDefault();
    e.stopPropagation();
  }

  function openMenu(x: number, y: number, path: string, kind: EntryKind) {
    menu = { x: Math.min(x, innerWidth - 220), y: Math.min(y, innerHeight - 180), path, dir: isDir(kind), kind };
  }

  function copyPath(path: string) {
    // Nazwy z serwera mogą mieć znaki sterujące (koniec wiersza, ESC), których nie widać w panelu,
    // a po wklejeniu do terminala wykonałyby polecenie.
    if (hasControl(path)) {
      notify(t('shell.files.copy_control'), true);
      return;
    }
    navigator.clipboard?.writeText(path).then(() => notify(t('shell.files.copied')), () => {});
  }

  // Upuszczenie plików na wiersz wysyła je do tego katalogu (na plik: do katalogu pliku), a na tło
  // panelu do bieżącego katalogu terminala. Zdarzenia nie idą dalej do terminala.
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
  });
</script>

<svelte:window onclick={() => (menu = null)} onkeydown={(e) => e.key === 'Escape' && (menu = null)} />

<!-- svelte-ignore a11y_no_static_element_interactions -->
<aside
  class="panel" aria-label={t('shell.files.title')}
  ondragenter={(e) => dragOver(e, null)} ondragover={(e) => dragOver(e, null)}
  ondragleave={() => (dropTarget = null)} ondrop={(e) => drop(e, null)}
>
  <header>
    <span class="title">{t('shell.files.title')}</span>
    <button class="icon-btn" type="button" aria-label={t('shell.files.locate')} title={t('shell.files.locate')} disabled={locating} onclick={() => void locate()}>
      <Icon name="terminal" size={14} />
    </button>
    <button
      class="icon-btn" type="button" aria-pressed={showHidden}
      aria-label={showHidden ? t('shell.files.hidden_hide') : t('shell.files.hidden_show')}
      title={showHidden ? t('shell.files.hidden_hide') : t('shell.files.hidden_show')}
      onclick={() => (showHidden = !showHidden)}
    >
      <Icon name={showHidden ? 'eye' : 'eye-off'} size={14} />
    </button>
    <button class="icon-btn" type="button" aria-label={t('shell.files.close')} title={t('shell.files.close')} onclick={onclose}>
      <Icon name="close" size={14} />
    </button>
  </header>
  {#if current}
    <div class="cwd mono" title={displayName(current)}><span>{displayName(current)}</span></div>
  {/if}
  <div class="tree" role="tree" aria-label={t('shell.files.title')}>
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
          <span class="chev">{#if dir}<Icon name={r.expanded ? 'chevron-down' : 'chevron-right'} size={12} />{/if}</span>
          <Icon name={dir ? (r.expanded ? 'folder-open' : 'folder') : r.kind === 'link' ? 'link' : 'file-text'} size={14} />
          <span class="name">{displayName(r.name)}</span>
          {#if r.kind === 'link_dir'}<Icon name="link" size={12} />{/if}
          {#if r.path === current}<span class="tag" aria-label={t('shell.files.current')} title={t('shell.files.current')}><Icon name="terminal" size={12} /></span>{/if}
          {#if r.size !== null}<span class="size muted">{formatSize(r.size, dateLocale())}</span>{/if}
        </div>
      {:else}
        <div class="info muted" class:error={r.type === 'error'} style="padding-left:{26 + r.depth * 14}px" role={r.type === 'error' ? 'alert' : undefined}>
          {#if r.type === 'loading'}{t('shell.files.loading')}
          {:else if r.type === 'empty'}{t('shell.files.empty')}
          {:else if r.type === 'more'}{tn('shell.files.more', r.count ?? 0)}
          {:else}<Icon name="alert" size={12} /> {r.text}{/if}
        </div>
      {/if}
    {/each}
  </div>
</aside>

{#if menu}
  {@const m = menu}
  <div class="menu" role="menu" style="left:{m.x}px; top:{m.y}px">
    <button role="menuitem" disabled={!sessionId || m.kind === 'other'} onclick={() => ondownload(m.path)}><Icon name="download" /> {t('shell.download.menu')}</button>
    <button role="menuitem" disabled={!sessionId} onclick={() => onpick(m.dir ? m.path : parentPath(m.path))}><Icon name="upload" /> {t('shell.files.upload_here')}</button>
    {#if m.dir}
      <button role="menuitem" onclick={() => { expanded.add(m.path); void load(m.path, true); }}><Icon name="refresh" /> {t('shell.files.refresh')}</button>
    {/if}
    <button role="menuitem" onclick={() => copyPath(m.path)}><Icon name="copy" /> {t('shell.files.copy_path')}</button>
  </div>
{/if}

<style>
  .panel {
    position: absolute; top: 0; right: 0; bottom: 0; width: var(--files-w, 300px); z-index: 2;
    display: flex; flex-direction: column; background: var(--panel); border-left: 1px solid var(--border);
  }
  header { display: flex; align-items: center; gap: 2px; padding: 6px 6px 6px 12px; border-bottom: 1px solid var(--border); }
  .title { flex: 1; min-width: 0; font-weight: 600; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  /* Długa ścieżka przycina się z lewej: ważniejszy jest jej koniec. */
  .cwd { padding: 6px 12px; border-bottom: 1px solid var(--border); overflow: hidden; white-space: nowrap; text-overflow: ellipsis; direction: rtl; text-align: left; color: var(--text-muted); }
  .cwd span { direction: ltr; unicode-bidi: plaintext; }
  .tree { flex: 1; overflow: auto; padding: 4px; }
  .row { height: 26px; display: flex; align-items: center; gap: 6px; border-radius: var(--radius-control); cursor: default; user-select: none; padding-right: 8px; font-size: 13px; }
  .row:hover { background: var(--hover); }
  .row.current { box-shadow: inset 0 0 0 1px var(--border-strong); font-weight: 600; }
  .row.drop { background: var(--hover); outline: 2px solid var(--accent); outline-offset: -2px; }
  .row:focus-visible { outline-offset: -2px; }
  .chev { width: 12px; flex: none; display: inline-flex; }
  .name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tag { display: inline-flex; }
  .size { font-size: 11px; flex: none; }
  .info { font-size: 12px; min-height: 22px; display: flex; align-items: center; gap: 6px; padding-right: 8px; overflow-wrap: anywhere; }
  .info.error { color: var(--text); }
</style>
