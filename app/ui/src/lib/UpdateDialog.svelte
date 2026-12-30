<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { api, updateDownload, type UpdateMethod } from './api';
  import { dateLocale, t } from './i18n/index.svelte';
  import { notify, ui } from './store.svelte';
  import { formatSize } from './upload';

  // Updating the program after a click: it asks first when the restart would disconnect sessions or
  // lose changes, then downloads, installs and restarts. The backend does the work (`updates.rs`) and
  // checks the version and the package; a copy it cannot replace gets a command or the releases page.
  let { version, unsaved, onclose }: { version: string; unsaved: boolean; onclose: () => void } = $props();

  type Step = 'prepare' | 'ask' | 'download' | 'install' | 'opened' | 'command' | 'restart' | 'page' | 'error';
  let step = $state<Step>('prepare');
  let method = $state<UpdateMethod | null>(null);
  let error = $state('');
  let bytes = $state(0);
  let total = $state(0);
  /** The package is on the disk, so an agreement given now goes straight to the installation. */
  let ready = false;
  /** Sessions the user agreed to disconnect; a connection made during the download asks again. */
  let agreed = 0;
  let asked = $state(false);
  let gone = false;

  const live = $derived(ui.tabs.filter((tab) => tab.live).length);
  /** Opening a disk image restarts nothing. */
  const restarts = $derived(method?.kind !== 'dmg');
  const percent = $derived(total > 0 ? Math.min(100, (bytes / total) * 100) : 0);

  function mustAsk(): boolean {
    return restarts && (live > agreed || (unsaved && !asked));
  }

  function fail(e: unknown) {
    if (gone) {
      // The file was locked during the installation: the window is gone, its result still matters.
      if (step === 'install') notify(String(e), true);
      return;
    }
    error = String(e);
    step = 'error';
  }

  async function start() {
    error = '';
    step = 'prepare';
    try {
      // Portage may have replaced the program since the last look.
      method = await api.updateMethod();
      if (gone) return;
      if (method.kind === 'portage') step = 'command';
      else if (method.kind === 'restart') step = 'restart';
      else if (method.kind === 'page') step = 'page';
      else await go();
    } catch (e) {
      fail(e);
    }
  }

  /** The rest of the way from where it stopped. */
  async function go() {
    if (mustAsk()) {
      step = 'ask';
      return;
    }
    try {
      if (!ready) {
        bytes = 0;
        total = 0;
        step = 'download';
        await updateDownload(version, (p) => {
          bytes = p.bytes;
          total = p.total;
        });
        if (gone) return;
        ready = true;
        if (mustAsk()) {
          step = 'ask';
          return;
        }
      }
      step = 'install';
      // For another try the backend is asked again: it still has the package, unless it is damaged.
      ready = false;
      const result = await api.updateInstall();
      if (!gone && result === 'opened') step = 'opened';
    } catch (e) {
      fail(e);
    }
  }

  function agree() {
    agreed = live;
    asked = true;
    void go();
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(method?.command ?? '');
      notify(t('shell.update.copied'));
    } catch {
      notify(t('shell.update.copy_failed'), true);
    }
  }

  async function openReleases() {
    try {
      await api.openReleasesPage();
    } catch (e) {
      notify(String(e), true);
    }
  }

  onMount(() => void start());
  onDestroy(() => {
    gone = true;
    void api.updateCancel().catch(() => {});
  });
</script>

<!-- Once the installation has started, closing the window would not stop it. -->
<Modal title={t('shell.update.title', { version })} {onclose} width={480} dismissible={step !== 'install'}>
  {#if step === 'prepare'}
    <p role="status">{t('shell.update.preparing')}</p>
  {:else if step === 'ask'}
    {#if live}<p>{t('shell.update.ask_sessions', { n: live })}</p>{/if}
    {#if unsaved && !asked}<p>{t('shell.update.ask_unsaved')}</p>{/if}
  {:else if step === 'download'}
    <p role="status">{t('shell.update.downloading', { version })}</p>
    <div class="bar" role="progressbar" aria-label={t('shell.update.title', { version })} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}>
      <div class="fill" style="width:{percent}%"></div>
    </div>
    <p class="muted small">{total ? t('shell.update.bytes', { done: formatSize(bytes, dateLocale()), total: formatSize(total, dateLocale()) }) : ' '}</p>
  {:else if step === 'install'}
    <p role="status">{method?.kind === 'deb' ? t('shell.update.installing_deb') : method?.kind === 'dmg' ? t('shell.update.opening') : t('shell.update.installing')}</p>
  {:else if step === 'opened'}
    <p role="status">{t('shell.update.opened')}</p>
  {:else if step === 'command'}
    <p>{t('shell.update.portage')}</p>
    <p class="command mono">{method?.command}</p>
    <p class="muted small">{t('shell.update.portage_note')}</p>
  {:else if step === 'restart'}
    <p>{t('shell.update.restart')}</p>
  {:else if step === 'page'}
    <p>{t('shell.update.page')}</p>
  {:else}
    <p class="failed" role="alert"><Icon name="alert" size={14} /> <span>{error}</span></p>
  {/if}
  {#snippet footer()}
    {#if step === 'page' || step === 'error'}
      <button class="btn" type="button" onclick={openReleases}><Icon name="link" /> {t('shell.about.releases')}</button>
    {/if}
    {#if step !== 'install'}
      <button class="btn" type="button" onclick={onclose}>{step === 'prepare' || step === 'ask' || step === 'download' ? t('common.cancel') : t('common.close')}</button>
    {/if}
    {#if step === 'ask'}
      <button class="btn primary" type="button" onclick={agree}><Icon name="download" /> {t('shell.update.go')}</button>
    {:else if step === 'command'}
      <button class="btn primary" type="button" onclick={copy}><Icon name="copy" /> {t('shell.update.copy')}</button>
    {:else if step === 'error'}
      <button class="btn primary" type="button" onclick={start}><Icon name="refresh" /> {t('shell.update.retry')}</button>
    {/if}
  {/snippet}
</Modal>

<style>
  p { margin: 0 0 10px; overflow-wrap: anywhere; }
  p:last-child { margin-bottom: 0; }
  .small { font-size: 12px; }
  .bar { height: 6px; margin-bottom: 10px; border: 1px solid var(--border-strong); border-radius: 3px; overflow: hidden; }
  .fill { height: 100%; background: var(--text); transition: width var(--dur) var(--ease-out); }
  .command { padding: 8px 10px; border: 1px solid var(--border); border-radius: var(--radius-control); font-size: 13px; user-select: text; }
  .failed { display: flex; gap: 8px; align-items: flex-start; }
  .failed :global(svg) { flex-shrink: 0; margin-top: 3px; }
</style>
