<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from './api';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { ui } from './store.svelte';
  import { t } from './i18n/index.svelte';
  import { RELEASES_URL } from './updateCheck';

  let { onclose, onupdate }: { onclose: () => void; onupdate: (version: string) => void } = $props();
  let version = $state('0.1.0');
  let openError = $state('');

  async function openReleases() {
    openError = '';
    try {
      await api.openReleasesPage();
    } catch (e) {
      openError = String(e);
    }
  }

  onMount(async () => {
    try {
      const { getVersion } = await import('@tauri-apps/api/app');
      version = await getVersion();
    } catch {
      /* outside Tauri the default value stays */
    }
  });
</script>

<Modal title={t('shell.about.title')} {onclose} width={440}>
  <div class="about">
    <div class="logo"><Icon name="terminal" size={28} /></div>
    <h3>Keja</h3>
    <p class="muted">{t('shell.about.version', { version })}</p>
    {#if ui.update}
      <p class="update" role="status"><Icon name="info" size={14} /> {t('shell.about.update', { version: ui.update })}</p>
      <button type="button" class="btn compact" onclick={() => ui.update && onupdate(ui.update)}><Icon name="download" size={14} /> {t('shell.update.button', { version: ui.update })}</button>
    {/if}
    <button type="button" class="btn compact" onclick={openReleases}><Icon name="link" size={14} /> {t('shell.about.releases')}</button>
    <p class="muted small mono">{RELEASES_URL}</p>
    {#if openError}<p class="small" role="alert">{openError}</p>{/if}
    <p>{t('shell.about.summary')}</p>
    <p class="muted small">{t('shell.about.license')}</p>
  </div>
  {#snippet footer()}<button class="btn primary" onclick={onclose}>{t('common.close')}</button>{/snippet}
</Modal>

<style>
  @keyframes fade-in { from { opacity: 0; } }
  .about { animation: fade-in var(--dur-slow) var(--ease-out); }
  .update, [role='alert'] { animation: fade-in var(--dur) var(--ease-out); }
  .about { display: flex; flex-direction: column; align-items: center; text-align: center; gap: 4px; }
  .logo { width: 56px; height: 56px; display: grid; place-items: center; border: 1px solid var(--border-strong); border-radius: var(--radius-menu); margin-bottom: 8px; }
  h3 { margin: 0; font-size: 18px; font-weight: 600; }
  p { margin: 4px 0; }
  .small { font-size: 12px; }
  .update { display: flex; gap: 6px; align-items: center; font-weight: 600; }
  .mono { overflow-wrap: anywhere; user-select: text; }
</style>
