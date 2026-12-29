<script lang="ts">
  import { tick } from 'svelte';
  import { api, type BackupInfo } from './api';
  import { describeBackup, restoreLabel } from './backups';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { t } from './i18n/index.svelte';
  import { notify, offerOldCopies, refresh, ui } from './store.svelte';

  let { onclose, onrestored }: { onclose: () => void; onrestored?: () => void } = $props();
  let backups = $state<BackupInfo[] | null>(null);
  let restoring = $state<number | null>(null);
  let password = $state('');
  let error = $state('');
  let busy = $state(false);

  // Read again after the window with the older copies, which can delete some of them.
  const copiesOpen = $derived(!!ui.oldCopies);
  $effect(() => {
    if (copiesOpen) return;
    api.listBackups().then((b) => (backups = b)).catch((e) => (error = String(e)));
  });

  let passwordInput = $state<HTMLInputElement>();

  /** The password field appears under the chosen version, possibly below the visible part. */
  async function choose(n: number) {
    restoring = n;
    password = '';
    error = '';
    await tick();
    passwordInput?.form?.scrollIntoView({ block: 'nearest' });
    passwordInput?.focus();
  }

  async function checkCopies() {
    busy = true;
    await offerOldCopies(true);
    busy = false;
  }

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
      await tick();
      passwordInput?.form?.scrollIntoView({ block: 'nearest' });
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
        {@const text = describeBackup(b)}
        <li>
          <div class="item">
            <div><div>{text.title}</div><div class="muted mono">{text.detail}</div></div>
            <button class="btn compact" aria-expanded={restoring === b.n} disabled={busy} onclick={() => choose(b.n)}>{t('shell.backups.restore')}</button>
          </div>
          {#if restoring === b.n}
            <form onsubmit={restore} class="restore">
              <div class="field">
                <label for="bk-pw">{t('shell.backups.password')}</label>
                <input id="bk-pw" type="password" bind:this={passwordInput} bind:value={password} autocomplete="off" />
              </div>
              <button class="btn primary" disabled={busy || !password}>{restoreLabel(b)}</button>
              {#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
            </form>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
  {#if error && restoring === null}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
  {#snippet footer()}
    <button class="btn left" disabled={busy} title={t('shell.backups.check_old_title')} onclick={checkCopies}><Icon name="shield" /> {t('shell.backups.check_old')}</button>
    <button class="btn" onclick={onclose}>{t('common.close')}</button>
  {/snippet}
</Modal>

<style>
  @keyframes fade-in { from { opacity: 0; } }
  li, .restore, .error { animation: fade-in var(--dur) var(--ease-out); }
  .note { font-size: 12px; margin: 0 0 14px; }
  ul { list-style: none; margin: 0 0 12px; padding: 0; border: 1px solid var(--border); border-radius: var(--radius-control); }
  li { padding: 8px 12px; }
  .item { display: flex; justify-content: space-between; align-items: center; gap: 12px; min-height: 32px; }
  li + li { border-top: 1px solid var(--border); }
  .empty { display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 24px; text-align: center; }
  .empty p { margin: 0; }
  .restore { margin: 12px 0 4px; }
  .left { margin-right: auto; }
  .error { font-size: 13px; display: flex; gap: 6px; align-items: center; margin-top: 8px; }
</style>
