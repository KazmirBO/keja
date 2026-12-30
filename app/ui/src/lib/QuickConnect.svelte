<script lang="ts">
  import Icon from './Icon.svelte';
  import { openHost, ui } from './store.svelte';
  import { quickResults } from './recent';
  import { t } from './i18n/index.svelte';
  import { isTopWindow, keepFocus, trackWindow, windowLayer } from './windowStack.svelte';
  import type { HostView } from './api';

  let { onclose, onlink }: { onclose: () => void; onlink: (url: string) => void } = $props();
  let query = $state('');
  let index = $state(0);
  let input: HTMLInputElement;
  let box: HTMLDivElement;
  const me = trackWindow();

  const isLink = $derived(/^(ssh|rdp):\/\//i.test(query.trim()));
  // Without a query the list starts with recently used hosts (`recent.ts`).
  const results = $derived(quickResults(ui.doc?.hosts ?? [], query, ui.recent));
  const recent = $derived(new Set(query.trim() ? [] : ui.recent));
  $effect(() => { query; index = 0; });
  /** Option read by a screen reader as the current one; focus stays in the field. */
  const current = $derived(isLink ? 'qc-link' : results[index] ? `qc-${index}` : undefined);
  $effect(() => { if (current) document.getElementById(current)?.scrollIntoView({ block: 'nearest' }); });
  // Focus returns to where it was (e.g. the terminal), unless the chosen host took it over.
  $effect(() => {
    const giveBack = keepFocus(me, box);
    input.focus();
    return giveBack;
  });

  function choose(h: HostView) {
    openHost(h);
    onclose();
  }
  function key(e: KeyboardEvent) {
    if (!isTopWindow(me)) return;
    if (e.key === 'Escape') { e.preventDefault(); onclose(); }
    // The list is walked with the arrows; Tab must not leave the window.
    else if (e.key === 'Tab') e.preventDefault();
    else if (e.key === 'ArrowDown') { e.preventDefault(); index = Math.min(index + 1, results.length - 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); index = Math.max(index - 1, 0); }
    else if (e.key === 'Enter' && isLink) { onlink(query.trim()); onclose(); }
    else if (e.key === 'Enter' && results[index]) choose(results[index]);
  }
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="backdrop" style:z-index={windowLayer(me)} onmousedown={(e) => e.target === e.currentTarget && onclose()} onkeydown={key}>
  <div class="box" bind:this={box} role="dialog" aria-modal="true" aria-label={t('shell.quick_connect')}>
    <div class="search">
      <Icon name="search" size={16} />
      <input bind:this={input} bind:value={query} type="text" role="combobox" aria-expanded="true" aria-controls="qc-results" aria-activedescendant={current} autocomplete="off" placeholder={t('shell.quick.placeholder')} aria-label={t('shell.quick.search_label')} />
    </div>
    <ul id="qc-results" role="listbox" aria-label={t('shell.quick_connect')}>
      {#if isLink}
        <li id="qc-link" role="option" aria-selected="true" class="in">
          <button tabindex="-1" class="sel" onclick={() => { onlink(query.trim()); onclose(); }}>
            <Icon name="link" size={16} />
            <span class="name">{t('shell.quick.open_link')}</span>
            <span class="addr mono muted" title={query.trim()}>{query.trim()}</span>
          </button>
        </li>
      {/if}
      {#each results as h, i (h.id)}
        <li id="qc-{i}" role="option" aria-selected={!isLink && i === index} class="in" style:animation-delay="{i < 6 ? i * 25 : 0}ms">
          <button tabindex="-1" class:sel={i === index} onclick={() => choose(h)} onmousemove={() => (index = i)}>
            <span class="badge {h.protocol}">{h.protocol.toUpperCase()}</span>
            <span class="name" title={h.name}>{h.name}</span>
            {#if recent.has(h.id)}<span class="recent muted" role="img" aria-label={t('shell.quick.recent')} title={t('shell.quick.recent')}><Icon name="clock" size={12} /></span>{/if}
            <span class="addr mono muted" title={h.address}>{h.address}</span>
          </button>
        </li>
      {:else}
        {#if !isLink}<li class="empty muted">{t('shell.quick.no_results')}</li>{/if}
      {/each}
    </ul>
  </div>
</div>

<style>
  .backdrop { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.45); display: flex; justify-content: center; padding-top: 12vh; }
  .backdrop { animation: qc-fade var(--dur-fast) var(--ease-out); }
  .box { width: min(560px, 94vw); height: fit-content; background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-window); box-shadow: var(--shadow-float); overflow: hidden; }
  .search { display: flex; align-items: center; gap: 10px; padding: 0 14px; border-bottom: 1px solid var(--border); }
  /* The focus sign of the field: its line in the accent color. */
  .search { transition: border-color var(--dur-fast) var(--ease-out); }
  .search:focus-within { border-bottom-color: var(--accent); }
  .search input { border: none; background: transparent; height: 48px; padding: 0; outline: none; }
  ul { list-style: none; margin: 0; padding: 6px; max-height: 50vh; overflow: auto; }
  li button { width: 100%; height: 44px; display: flex; align-items: center; gap: 10px; padding: 0 10px; background: transparent; border: none; border-radius: var(--radius-control); text-align: left; }
  li button { transition: background-color var(--dur-fast) var(--ease-out); }
  li button.sel { background: var(--hover); box-shadow: inset 2px 0 0 var(--accent); }
  /* Backwards fill keeps staggered items hidden until their delay ends; no fill after, so nothing lingers. */
  li.in { animation: qc-fade var(--dur) var(--ease-out) backwards; }
  @keyframes qc-fade { from { opacity: 0; } }
  /* A long name must not push the address out: every result stays on one line. */
  .name, .addr { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .name { font-weight: 500; }
  .recent { display: inline-flex; }
  .addr { margin-left: auto; flex: none; max-width: 50%; }
  .empty { padding: 14px; text-align: center; }
</style>
