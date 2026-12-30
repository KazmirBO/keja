<script lang="ts">
  import { api } from './api';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { t, tn } from './i18n/index.svelte';
  import { notify, ui } from './store.svelte';

  let busy = $state(false);
  let error = $state('');
  const copies = $derived(ui.oldCopies?.copies ?? []);
  const groups = $derived([
    { title: t('shell.old_copies.local'), items: copies.filter((c) => !c.remote) },
    { title: t('shell.old_copies.remote'), items: copies.filter((c) => c.remote) },
  ].filter((g) => g.items.length));

  const close = () => (ui.oldCopies = null);

  async function remove() {
    busy = true;
    error = '';
    try {
      const n = await api.deleteOldCopies();
      notify(tn('shell.old_copies.deleted', n));
      close();
    } catch (e) {
      error = String(e);
      // Some of the copies may be gone already.
      const left = await api.oldCopies().catch(() => null);
      if (left && ui.oldCopies) ui.oldCopies = left;
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={t('shell.old_copies.title')} onclose={close} width={560}>
  <p>{t('shell.old_copies.intro')}</p>
  {#each groups as g (g.title)}
    <h3 class="section-title">{g.title}</h3>
    <ul>
      {#each g.items as c (c.name)}<li class="mono">{c.name}</li>{/each}
    </ul>
  {/each}
  {#if ui.oldCopies?.folder_error}
    <div class="form-error unchecked" role="alert"><Icon name="alert" size={14} /> {t('shell.old_copies.folder_error', { error: ui.oldCopies.folder_error })}</div>
  {/if}
  <p class="muted note">{t('shell.old_copies.warning')}</p>
  {#if error}<div class="form-error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
  {#snippet footer()}
    <button class="btn" onclick={close}>{t('shell.old_copies.keep')}</button>
    <button class="btn danger" disabled={busy || !copies.length} onclick={remove}><Icon name="trash" /> {t('shell.old_copies.delete')}</button>
  {/snippet}
</Modal>

<style>
  p { margin: 0 0 12px; }
  ul { list-style: none; margin: 0 0 12px; padding: 6px 10px; max-height: 160px; overflow: auto; border: 1px solid var(--border); border-radius: var(--radius-control); font-size: 12px; }
  li { overflow-wrap: anywhere; padding: 2px 0; }
  .unchecked { margin-bottom: 12px; }
  .note { font-size: 12px; }
</style>
