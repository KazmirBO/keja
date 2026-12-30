<script lang="ts">
  import { tick } from 'svelte';
  import type { Id, Snippet } from './api';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { t, tn } from './i18n/index.svelte';
  import { panes } from './split';
  import { filterSnippets, hasControlChars, previewText, snippetSend, targetTabs, textTabs, type SnippetTarget } from './snippets';
  import { notify, terminalAction, ui } from './store.svelte';

  // The window sends a snippet, or text typed only for this once, to the terminal sessions. The
  // text can be changed before sending; the snippets themselves are edited in Settings.
  let { tabId, onclose, onmanage }: {
    /** The tab the window was opened for (the tab menu or the active tab). */
    tabId: string | null;
    onclose: () => void;
    /** Opens the list of snippets in Settings. */
    onmanage: () => void;
  } = $props();

  let filter = $state('');
  let chosenSnippet = $state<Id | null>(null);
  let text = $state('');
  let enter = $state(true);
  // A pane enlarged to the whole area hides the other ones, so the screen shows only that session.
  const paneIds = $derived(ui.layout && !ui.zoomed ? panes(ui.layout) : []);
  // The tab the window was opened for; more sessions are chosen on purpose, because a sent command
  // cannot be taken back.
  // svelte-ignore state_referenced_locally
  let target = $state<SnippetTarget>(tabId ? 'tab' : 'chosen');
  // svelte-ignore state_referenced_locally
  let chosen = $state<Set<string>>(new Set(tabId ? [tabId] : []));

  const list = $derived(filterSnippets(ui.doc?.snippets ?? [], filter));
  const sessions = $derived(textTabs(ui.tabs));
  const tabTitle = $derived(ui.tabs.find((x) => x.id === tabId)?.title ?? '');
  const targets = $derived(targetTabs(target, ui.tabs, tabId, paneIds, chosen));
  /** Terminals on the screen; the other panes (a desktop, files) take no text. */
  const paneCount = $derived(targetTabs('panes', ui.tabs, tabId, paneIds, chosen).length);
  const raw = $derived(hasControlChars(text));

  let modal = $state<ReturnType<typeof Modal>>();
  let managing = false;
  let leave = () => onclose();
  /** Text typed here is nowhere else, so leaving the window without sending it asks first. */
  function guard(): string | null {
    leave = managing ? onmanage : onclose;
    const saved = (ui.doc?.snippets ?? []).some((s) => s.id === chosenSnippet && s.text === text);
    return text.trim() && !saved ? t('shell.snippets.discard') : null;
  }
  function manage() {
    managing = true;
    modal?.requestClose();
    managing = false;
  }

  function pick(s: Snippet) {
    chosenSnippet = s.id;
    text = s.text;
    enter = s.enter;
  }

  // Enter in the filter chooses the first result. It must not submit the form: the text to send
  // may still be the one chosen before.
  function filterKey(e: KeyboardEvent) {
    if (e.key !== 'Enter' || e.ctrlKey || e.metaKey) return;
    e.preventDefault();
    if (list[0]) pick(list[0]);
  }

  function toggle(id: string, on: boolean) {
    const next = new Set(chosen);
    if (on) next.add(id);
    else next.delete(id);
    chosen = next;
  }

  function send(e?: Event) {
    e?.preventDefault();
    if (!text || !targets.length) return;
    const what = snippetSend(text, enter);
    let sent = 0;
    for (const id of targets) if (terminalAction(id)?.send?.(what)) sent++;
    if (sent) notify(tn('shell.snippets.sent', sent));
    else notify(t('shell.snippets.none_sent'), true);
    const here = sent > 0 && ui.activeTab !== null && targets.includes(ui.activeTab);
    onclose();
    // Opened from the menu of a tab, the window would give focus back to the tab.
    if (here) void tick().then(() => ui.sessionFocus++);
  }

  function key(e: KeyboardEvent) {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) send(e);
  }
</script>

<Modal bind:this={modal} title={t('shell.snippets.title')} onclose={() => leave()} {guard} width={680}>
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <form id="snippet-send" class="layout" novalidate onsubmit={send} onkeydown={key}>
    <div class="list">
      <input type="search" bind:value={filter} onkeydown={filterKey} placeholder={t('shell.snippets.filter')} aria-label={t('shell.snippets.filter')} />
      <ul aria-label={t('shell.snippets.list')}>
        {#each list as s (s.id)}
          <li>
            <button type="button" class:sel={s.id === chosenSnippet} aria-pressed={s.id === chosenSnippet} onclick={() => pick(s)}>
              <span class="name">{s.name}</span>
              <span class="preview mono muted">{previewText(s.text)}</span>
            </button>
          </li>
        {:else}
          <li class="empty muted">{ui.doc?.snippets.length ? t('shell.snippets.no_match') : t('shell.snippets.empty')}</li>
        {/each}
      </ul>
      <button type="button" class="btn compact" onclick={manage}><Icon name="pencil" size={14} /> {t('shell.snippets.manage')}</button>
    </div>
    <div class="send">
      <div class="field">
        <label for="snippet-text">{t('shell.snippets.text')}</label>
        <textarea id="snippet-text" class="mono" rows="6" bind:value={text} spellcheck="false"></textarea>
        {#if raw}<span class="hint"><Icon name="info" size={12} /> {t('shell.snippets.raw')}</span>{/if}
      </div>
      <label class="check"><input type="checkbox" bind:checked={enter} /> <span>{t('shell.snippets.enter')}</span></label>
      <fieldset>
        <legend>{t('shell.snippets.target')}</legend>
        <label class="check"><input type="radio" bind:group={target} value="tab" disabled={!tabId} /> <span>{t('shell.snippets.target_tab', { name: tabTitle })}</span></label>
        {#if paneCount > 1 || target === 'panes'}
          <label class="check"><input type="radio" bind:group={target} value="panes" /> <span>{tn('shell.snippets.target_panes', paneCount)}</span></label>
        {/if}
        <label class="check"><input type="radio" bind:group={target} value="chosen" /> <span>{t('shell.snippets.target_chosen')}</span></label>
        {#if target === 'chosen'}
          <ul class="sessions">
            {#each sessions as s (s.id)}
              <li><label class="check"><input type="checkbox" checked={chosen.has(s.id)} onchange={(e) => toggle(s.id, e.currentTarget.checked)} /> <span>{s.title}</span></label></li>
            {:else}
              <li class="muted">{t('shell.snippets.no_sessions')}</li>
            {/each}
          </ul>
        {/if}
      </fieldset>
    </div>
  </form>
  {#snippet footer()}
    <button class="btn" type="button" onclick={onclose}>{t('common.cancel')}</button>
    <button class="btn primary" type="submit" form="snippet-send" disabled={!text || !targets.length}>
      <Icon name="terminal" size={14} /> {tn('shell.snippets.send', targets.length)}
    </button>
  {/snippet}
</Modal>

<style>
  .layout { display: grid; grid-template-columns: 220px 1fr; gap: 16px; min-height: 300px; }
  .list { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
  .list ul { list-style: none; margin: 0; padding: 0; flex: 1; max-height: 320px; overflow: auto; border: 1px solid var(--border); border-radius: var(--radius-control); }
  .list li button { width: 100%; display: flex; flex-direction: column; align-items: flex-start; gap: 2px; padding: 6px 8px; background: transparent; border: none; border-left: 2px solid transparent; text-align: left; }
  .list li button:hover { background: var(--hover); }
  .list li button.sel { background: var(--hover); border-left-color: var(--accent); }
  .name { font-weight: 500; font-size: 13px; }
  .preview { max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .empty { padding: 10px; font-size: 12px; }
  .send { min-width: 0; }
  textarea { width: 100%; resize: vertical; }
  fieldset { border: none; margin: 0; padding: 0; }
  legend { font-size: 13px; font-weight: 500; margin-bottom: 8px; }
  fieldset .check { margin-bottom: 8px; }
  .sessions { list-style: none; margin: 0 0 0 24px; padding: 0; max-height: 140px; overflow: auto; }
</style>
