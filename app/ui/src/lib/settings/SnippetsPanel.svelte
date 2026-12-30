<script lang="ts">
  import { tick } from 'svelte';
  import { api, type Id, type Snippet } from '../api';
  import Icon from '../Icon.svelte';
  import Modal from '../Modal.svelte';
  import { pieces, t } from '../i18n/index.svelte';
  import { filterSnippets, previewText } from '../snippets';
  import { notify, refresh, ui } from '../store.svelte';

  // The list of command snippets. Every change is saved at once (like the security keys), apart
  // from the Save button of the Settings window.
  let editing = $state<Id | null>(null);
  let name = $state('');
  let text = $state('');
  let enter = $state(true);
  let error = $state('');
  let busy = $state(false);

  const list = $derived(filterSnippets(ui.doc?.snippets ?? [], ''));

  let nameInput = $state<HTMLInputElement>();

  /** Fills the editor and shows it: with a longer list it is below the visible part. */
  function open(s: Snippet) {
    // Already in the editor: what was changed there stays.
    if (s.id !== editing) edit(s);
    nameInput?.focus({ preventScroll: true });
    nameInput?.closest('.editor')?.scrollIntoView({ block: 'nearest' });
  }

  /** The snippet to open after the question about the one typed and not saved. */
  let replacing = $state<Snippet | null>(null);
  function askOpen(s: Snippet) {
    if (hasDraft() && s.id !== editing) replacing = s;
    else open(s);
  }

  function edit(s: Snippet | null) {
    editing = s?.id ?? null;
    name = s?.name ?? '';
    text = s?.text ?? '';
    enter = s?.enter ?? true;
    error = '';
  }

  async function run(action: () => Promise<void>) {
    busy = true;
    error = '';
    try {
      await action();
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  const save = () => run(async () => {
    await api.saveSnippet({ id: editing, name, text, enter });
    await refresh();
    notify(t('settings.snippets.saved', { name: name.trim() }));
    edit(null);
  });

  /** Whether a snippet is typed and not saved yet. */
  export function hasDraft(): boolean {
    const saved = ui.doc?.snippets.find((s) => s.id === editing);
    return saved ? name !== saved.name || text !== saved.text || enter !== saved.enter : !!(name.trim() || text);
  }

  /**
   * For the Save button of the Settings window, which closes it: saves a snippet typed and not saved
   * yet. Returns false when it cannot be saved; the panel then shows why.
   */
  export async function saveDraft(): Promise<boolean> {
    if (!hasDraft()) return true;
    if (!name.trim() || !text) {
      error = t('settings.snippets.incomplete');
      return false;
    }
    await save();
    return !error;
  }

  // The panel is inside the form of the Settings window, so Enter in the name field saves the
  // snippet instead of submitting that form.
  function nameKey(e: KeyboardEvent) {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    if (name.trim() && text) void save();
  }

  /** The removal is saved at once and cannot be taken back, so it asks first. */
  let removing = $state<Snippet | null>(null);
  const remove = (s: Snippet) => run(async () => {
    const at = list.findIndex((x) => x.id === s.id);
    removing = null;
    await api.deleteSnippet(s.id);
    await refresh();
    if (editing === s.id) edit(null);
    notify(t('settings.snippets.removed', { name: s.name }));
    // Focus goes to the next snippet instead of getting lost with the removed row. The buttons are
    // disabled until the end of the action, and a disabled one takes no focus.
    busy = false;
    await tick();
    const next = list[Math.min(at, list.length - 1)];
    (next ? document.getElementById(`snippet-remove-${next.id}`) : nameInput)?.focus();
  });
</script>

<p class="form-note">{t('settings.snippets.intro')}</p>
<ul class="snippets" aria-label={t('settings.category.snippets')}>
  {#each list as s (s.id)}
    <li class:sel={s.id === editing}>
      <div class="what">
        <span class="name">{s.name}</span>
        <span class="preview mono muted">{previewText(s.text)}</span>
      </div>
      <button type="button" class="btn compact" disabled={busy} onclick={() => askOpen(s)}><Icon name="pencil" size={14} /> {t('settings.snippets.edit')}</button>
      <button type="button" id="snippet-remove-{s.id}" class="btn compact" disabled={busy} onclick={() => (removing = s)}><Icon name="trash" size={14} /> {t('settings.snippets.remove')}</button>
    </li>
  {:else}
    <li class="muted">{t('settings.snippets.none')}</li>
  {/each}
</ul>

<!-- No <form> element here: the panel stands inside the form of the Settings window. -->
<div class="editor">
  <h3 class="section-title">{editing ? t('settings.snippets.edit_title') : t('settings.snippets.new')}</h3>
  <div class="field">
    <label for="snippet-name">{t('settings.snippets.name')}</label>
    <input id="snippet-name" type="text" maxlength="100" bind:this={nameInput} bind:value={name} autocomplete="off" onkeydown={nameKey} />
  </div>
  <div class="field">
    <label for="snippet-body">{t('settings.snippets.text')}</label>
    <textarea id="snippet-body" class="mono" rows="5" bind:value={text} spellcheck="false"></textarea>
    <span class="hint">{t('settings.snippets.text_hint')}</span>
  </div>
  <label class="check"><input type="checkbox" bind:checked={enter} /> <span>{t('settings.snippets.enter')}</span></label>
  <div class="actions">
    {#if editing}<button type="button" class="btn compact" disabled={busy} onclick={() => edit(null)}>{t('common.cancel')}</button>{/if}
    <button type="button" class="btn compact primary" disabled={busy || !name.trim() || !text} onclick={save}><Icon name="check-circle" size={14} /> {t('settings.snippets.save')}</button>
  </div>
  {#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
</div>

{#if replacing}
  {@const s = replacing}
  <Modal title={t('settings.snippets.replace_title')} onclose={() => (replacing = null)} width={440}>
    <p class="question">{#each pieces(t('settings.snippets.replace_text')) as part}{#if part === '{name}'}<b>{s.name}</b>{:else}{part}{/if}{/each}</p>
    {#snippet footer()}
      <button class="btn primary" type="button" onclick={() => (replacing = null)}>{t('common.go_back')}</button>
      <button class="btn danger" type="button" onclick={() => { open(s); replacing = null; }}>{t('settings.snippets.replace')}</button>
    {/snippet}
  </Modal>
{/if}

{#if removing}
  {@const s = removing}
  <Modal title={t('settings.snippets.remove_title')} onclose={() => (removing = null)} width={440}>
    <p class="question">{#each pieces(t('settings.snippets.remove_text')) as part}{#if part === '{name}'}<b>{s.name}</b>{:else}{part}{/if}{/each}</p>
    {#snippet footer()}
      <button class="btn" type="button" onclick={() => (removing = null)}>{t('common.cancel')}</button>
      <button class="btn danger" type="button" disabled={busy} onclick={() => remove(s)}><Icon name="trash" /> {t('settings.snippets.remove')}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .question { margin: 0; overflow-wrap: anywhere; }
  .snippets { list-style: none; margin: 0 0 16px; padding: 0; display: flex; flex-direction: column; gap: 6px; }
  .snippets li { display: flex; align-items: center; gap: 8px; padding: 6px 8px; border: 1px solid var(--border); border-radius: var(--radius-control); }
  .snippets li.sel { border-color: var(--text); }
  .what { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
  .name { font-weight: 500; font-size: 13px; }
  .preview { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  textarea { width: 100%; resize: vertical; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; }
  .error { margin-top: 10px; font-size: 12px; display: flex; gap: 6px; align-items: center; }
</style>
