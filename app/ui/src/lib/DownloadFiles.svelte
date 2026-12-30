<script lang="ts">
  import { onDestroy } from 'svelte';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import PathPickButton from './PathPickButton.svelte';
  import { inFolder } from './pathPick';
  import { api, downloadStart, type DownloadEvent, type DownloadPlan } from './api';
  import { notify, ui } from './store.svelte';
  import { dateLocale, t, tn } from './i18n/index.svelte';
  import { formatSize } from './upload';
  import { downloadNotice } from './transferNotice';
  import { displayName } from './remoteTree';

  // Downloading a file or directory from the server: the scan, a window with the save path and a
  // progress bar above the terminal. The backend copies (`download.rs`); here there is only control
  // and progress.
  let { sessionId, hostName }: { sessionId: string | null; hostName: string } = $props();

  let plan = $state<{
    scan: string; name: string; loading: boolean; error: string; info: DownloadPlan | null; target: string; formError: string; starting: boolean;
  } | null>(null);
  let progress = $state<{
    token: string; name: string; bytes: number; total: number; unsized: boolean; files: number; totalFiles: number; started: number; now: number;
  } | null>(null);
  let seq = 0;

  // Name for display only (window, progress, notifications), with visible control characters.
  const lastPart = (path: string) => displayName(path.replace(/\/+$/, '').split('/').pop() || '/');

  /** Starts downloading a path from the server: first the scan, then the window with the save
   *  path. */
  export function start(path: string) {
    if (!sessionId) {
      notify(t('shell.upload.not_connected'), true);
      return;
    }
    if (progress) {
      notify(t('shell.download.busy'), true);
      return;
    }
    const mine = ++seq;
    const scan = crypto.randomUUID();
    plan = { scan, name: lastPart(path), loading: true, error: '', info: null, target: '', formError: '', starting: false };
    api
      .downloadPrepare(sessionId, path, scan)
      .then((info) => {
        // Window closed or opened for another path during the scan.
        if (mine !== seq || !plan) {
          void api.downloadCancel(info.token).catch(() => {});
          return;
        }
        plan = { ...plan, loading: false, info, target: info.default_path };
      })
      .catch((e) => {
        if (mine === seq && plan) plan = { ...plan, loading: false, error: String(e) };
      });
  }

  function close() {
    seq++;
    giveUp();
    plan = null;
  }

  /** The window that waits for the scan or for the answer is gone. */
  function giveUp() {
    if (plan?.info) void api.downloadCancel(plan.info.token).catch(() => {});
    else if (plan?.loading) void api.scanCancel(plan.scan).catch(() => {});
  }

  /** The window opens before the path is known, so its field takes the focus from the window when it
   *  comes: Enter then starts the download. Focus the user has already moved stays. */
  function takeFocus(field: HTMLInputElement) {
    const at = document.activeElement;
    if (at === field.closest('[role="dialog"]')) field.focus();
  }

  async function go() {
    if (!plan?.info || plan.starting) return;
    const { info, name } = plan;
    plan = { ...plan, starting: true, formError: '' };
    const started = performance.now();
    const onEvent = (e: DownloadEvent) => {
      if (e.t === 'progress') {
        if (progress) progress = { ...progress, bytes: e.bytes, files: e.files, now: performance.now() };
        return;
      }
      progress = null;
      // A lock stops the download, and its end comes after it: names and paths stay off the unlock screen.
      if (ui.phase !== 'unlocked') return;
      const { text, error } = downloadNotice(e, name, info.kind);
      notify(text, error);
    };
    try {
      progress = { token: info.token, name, bytes: 0, total: info.size, unsized: info.unsized_files > 0, files: 0, totalFiles: info.files, started, now: started };
      await downloadStart(info.token, plan.target, onEvent);
      seq++;
      plan = null;
    } catch (e) {
      progress = null;
      if (plan) plan = { ...plan, starting: false, formError: String(e) };
    }
  }

  onDestroy(() => {
    giveUp();
    if (progress) void api.downloadCancel(progress.token).catch(() => {});
  });

  const percent = $derived(progress && progress.total > 0 && !progress.unsized ? Math.min(100, (progress.bytes / progress.total) * 100) : 0);
  const speed = $derived.by(() => {
    if (!progress) return '';
    const secs = (progress.now - progress.started) / 1000;
    return formatSize(secs > 0.2 ? progress.bytes / secs : 0, dateLocale());
  });
</script>

{#if plan}
  {@const p = plan}
  <Modal title={t('shell.download.title', { host: hostName })} onclose={close} width={540}>
    {#if p.loading}
      <p class="summary muted">{t('shell.download.scanning', { name: p.name })}</p>
    {:else if p.info}
      {@const i = p.info}
      <p class="summary">
        {#if i.kind === 'file'}
          {t('shell.download.summary_file', { name: displayName(i.name), size: formatSize(i.size, dateLocale()) })}
        {:else}
          {tn('shell.download.summary_dir', i.files, { name: displayName(i.name), size: formatSize(i.size, dateLocale()) })}
        {/if}
      </p>
      {#if i.dirs || i.unsized_files || i.skipped_links || i.skipped_other || i.unreadable}
        <ul class="notes muted">
          {#if i.dirs}<li>{tn('shell.download.subdirs', i.dirs)}</li>{/if}
          {#if i.unsized_files}<li>{tn('shell.download.unsized', i.unsized_files)}</li>{/if}
          {#if i.skipped_links}<li>{tn('shell.download.skipped_links', i.skipped_links)}</li>{/if}
          {#if i.skipped_other}<li>{tn('shell.download.skipped_other', i.skipped_other)}</li>{/if}
          {#if i.unreadable}<li>{t('shell.download.unreadable', { n: i.unreadable })}</li>{/if}
        </ul>
      {/if}
      <form id="download-form" onsubmit={(e) => { e.preventDefault(); void go(); }}>
        <div class="field">
          <label for="download-target">{t('shell.download.target')}</label>
          <div class="path-row">
            <input
              id="download-target" type="text" class="mono" spellcheck="false" autocomplete="off" value={p.target}
              oninput={(e) => (plan = { ...p, target: e.currentTarget.value, formError: '' })}
              {@attach takeFocus}
            />
            <!-- The window picks the folder and the name stays from the field: the program
                 overwrites nothing. -->
            <PathPickButton kind="folder" title={t('shell.download.target')} current={p.target} disabled={p.starting}
              onpick={(dir) => { if (plan) plan = { ...plan, target: inFolder(dir, plan.target), formError: '' }; }} />
          </div>
          <span class="hint">{t('shell.download.target_hint')}</span>
        </div>
      </form>
    {/if}
    {#snippet footer()}
      {#if p.error || p.formError}
        <div class="form-error" role="alert"><Icon name="alert" size={14} /> {p.error || p.formError}</div>
      {/if}
      <button class="btn" type="button" onclick={close}>{t('common.cancel')}</button>
      <button class="btn primary" type="submit" form="download-form" disabled={!p.info || p.starting || !p.target.trim()}>
        <Icon name="download" /> {t('shell.download.start')}
      </button>
    {/snippet}
  </Modal>
{/if}

{#if progress}
  {@const p = progress}
  <div class="progress">
    <div class="line">
      <Icon name="download" size={14} />
      <span class="name">{t('shell.download.progress', { name: p.name })}</span>
      <button class="icon-btn" type="button" aria-label={t('shell.download.stop')} title={t('shell.download.stop')} onclick={() => void api.downloadCancel(p.token).catch(() => {})}>
        <Icon name="close" size={14} />
      </button>
    </div>
    <div class="bar" role="progressbar" aria-label={t('shell.download.progress', { name: p.name })} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}>
      <div class="fill" style="width:{percent}%"></div>
    </div>
    <div class="bytes muted">
      {t('shell.upload.progress_bytes', { sent: formatSize(p.bytes, dateLocale()), total: p.unsized ? '?' : formatSize(p.total, dateLocale()), speed })}
      {#if p.totalFiles > 1} · {tn('shell.download.progress_files', p.files, { total: p.totalFiles })}{/if}
    </div>
  </div>
{/if}

<style>
  .path-row { display: flex; gap: 8px; align-items: center; }
  .summary { margin: 0 0 8px; font-weight: 500; overflow-wrap: anywhere; }
  .notes { margin: 0 0 14px; padding-left: 18px; font-size: 13px; display: flex; flex-direction: column; gap: 2px; }
  .progress {
    width: min(360px, 100%); padding: 10px 12px; display: flex; flex-direction: column; gap: 6px;
    background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-window);
  }
  /* Enters from below; no fill mode, so no transform stays on it (it would trap fixed descendants). */
  .progress { animation: progress-in var(--dur) var(--ease-out); }
  @keyframes progress-in { from { opacity: 0; transform: translateY(6px); } }
  .line { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 13px; }
  .bar { height: 6px; border: 1px solid var(--border-strong); border-radius: 3px; overflow: hidden; }
  .fill { height: 100%; background: var(--text); transition: width var(--dur) var(--ease-out); }
  .bytes { font-size: 12px; }
</style>
