<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type BackupInfo } from './api';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { dateLocale, t } from './i18n/index.svelte';
  import { notify, refresh } from './store.svelte';

  let { onclose, onrestored }: { onclose: () => void; onrestored?: () => void } = $props();
  let backups = $state<BackupInfo[] | null>(null);
  let restoring = $state<number | null>(null);
  let password = $state('');
  let error = $state('');
  let busy = $state(false);

  onMount(() => {
    api.listBackups().then((b) => (backups = b)).catch((e) => (error = String(e)));
  });

  const fmt = (secs: number) => new Date(secs * 1000).toLocaleString(dateLocale());
  const describe = (b: BackupInfo) => {
    const size = kb(b.size);
    if (b.kind === 'download') return t('shell.backups.item_download', { size });
    return b.kind === 'day' ? t('shell.backups.item_day', { size }) : t('shell.backups.item', { n: b.n, size });
  };
  const chosen = $derived(backups?.find((b) => b.n === restoring));
  const kb = (n: number) => `${Math.max(1, Math.round(n / 1024))} KiB`;

  async function restore(e: Event) {
    e.preventDefault();
    if (restoring === null) return;
    busy = true;
    error = '';
    try {
      await api.restoreBackup(restoring, password);
      await refresh();
      notify(t('shell.backups.restored'));
      onclose();
      onrestored?.();
    } catch (err) {
      error = String(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={t('shell.backups.title')} {onclose} width={520}>
  <p class="muted note">
    {t('shell.backups.note')}
  </p>
  {#if backups === null}
    <p class="muted">{t('shell.backups.loading')}</p>
  {:else if backups.length === 0}
    <div class="empty muted"><Icon name="clock" size={28} /><p>{t('shell.backups.empty')}</p></div>
  {:else}
    <ul>
      {#each backups as b (b.n)}
        <li>
          <div><div>{fmt(b.modified)}</div><div class="muted mono">{describe(b)}</div></div>
          <button class="btn compact" onclick={() => { restoring = b.n; password = ''; error = ''; }}>{t('shell.backups.restore')}</button>
        </li>
      {/each}
    </ul>
  {/if}
  {#if restoring !== null}
    <form id="restore-form" onsubmit={restore} class="restore">
      <div class="field">
        <label for="bk-pw">{t('shell.backups.password')}</label>
        <input id="bk-pw" type="password" bind:value={password} autocomplete="off" />
      </div>
      <button class="btn primary" disabled={busy || !password}>{chosen?.kind === 'save' ? t('shell.backups.restore_n', { n: chosen.n }) : chosen?.kind === 'day' ? t('shell.backups.restore_day', { date: fmt(chosen.modified) }) : t('shell.backups.restore_download')}</button>
    </form>
  {/if}
  {#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
  {#snippet footer()}<button class="btn" onclick={onclose}>{t('common.close')}</button>{/snippet}
</Modal>

<style>
  @keyframes fade-in { from { opacity: 0; } }
  li, .restore, .error { animation: fade-in var(--dur) var(--ease-out); }
  .note { font-size: 12px; margin: 0 0 14px; }
  ul { list-style: none; margin: 0 0 12px; padding: 0; border: 1px solid var(--border); border-radius: var(--radius-control); }
  li { display: flex; justify-content: space-between; align-items: center; padding: 8px 12px; min-height: 48px; }
  li + li { border-top: 1px solid var(--border); }
  .empty { display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 24px; text-align: center; }
  .empty p { margin: 0; }
  .restore { margin-top: 12px; }
  .error { font-size: 13px; display: flex; gap: 6px; align-items: center; margin-top: 8px; }
</style>
