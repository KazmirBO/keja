<script lang="ts">
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { language, t } from './i18n/index.svelte';
  import { ui } from './store.svelte';

  let { onclose }: { onclose: () => void } = $props();
</script>

<Modal title={t('shell.notifications')} {onclose} width={480}>
  {#if ui.history.length === 0}
    <div class="empty muted"><Icon name="bell" size={28} /><p>{t('shell.notices.empty')}</p></div>
  {:else}
    <ul>
      {#each ui.history as n (n.time + n.text)}
        <li>
          <span class="mono muted">{new Date(n.time).toLocaleTimeString(language() === 'pl' ? 'pl-PL' : 'en-GB')}</span>
          <span>{n.text}</span>
        </li>
      {/each}
    </ul>
  {/if}
  {#snippet footer()}
    <button class="btn" onclick={() => (ui.history = [])} disabled={!ui.history.length}><Icon name="trash" /> {t('shell.clear')}</button>
    <button class="btn primary" onclick={onclose}>{t('common.close')}</button>
  {/snippet}
</Modal>

<style>
  ul { list-style: none; margin: 0; padding: 0; border: 1px solid var(--border); border-radius: var(--radius-control); max-height: 50vh; overflow: auto; }
  li { display: flex; gap: 12px; padding: 10px 12px; align-items: baseline; }
  li + li { border-top: 1px solid var(--border); }
  .empty { display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 24px; text-align: center; }
  .empty p { margin: 0; }
</style>
