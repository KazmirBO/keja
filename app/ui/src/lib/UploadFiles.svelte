<script lang="ts">
  import { onDestroy } from 'svelte';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import { api, uploadChunk, type Id } from './api';
  import { mayBeTyping, notify } from './store.svelte';
  import { dateLocale, t, tn } from './i18n/index.svelte';
  import { fileSource, formatSize, lastDir, listedDir, rememberDir, runUploads, targetDir, type Conflict, type Progress } from './upload';
  import { uploadNotice } from './transferNotice';

  // Uploading files to an SSH session: the target directory window, the question about an existing
  // file and the progress bar above the terminal (without a modal window, so that typing can go on
  // meanwhile).
  let { sessionId, hostId, hostName, transport = 'sftp', ondone }: {
    sessionId: string | null; hostId: Id; hostName: string;
    /** What carries the files, for the note under the target directory. */
    transport?: 'sftp' | 'ftps' | 'ftp';
    /** After an upload in which at least one file reached the server (the full path of the
     *  directory). */
    ondone?: (dir: string) => void;
  } = $props();

  const HINTS = { sftp: 'shell.upload.dir_hint', ftps: 'shell.upload.dir_hint_ftps', ftp: 'shell.upload.dir_hint_ftp' } as const;

  /** How many file names the window shows before the note "and n more". */
  const SHOWN = 5;

  let picker: HTMLInputElement;
  let plan = $state<{ files: File[]; dir: string; loading: boolean; error: string; invalid: boolean } | null>(null);
  let conflict = $state<{ name: string; dir: string; focus: 'field' | 'window'; answer: (c: Conflict) => void } | null>(null);
  let progress = $state<(Progress & { started: number; now: number }) | null>(null);
  /** The user stopped the upload: the bar says so until the server has let go of the file. */
  let stopping = $state(false);
  let current: string | null = null;
  let destroyed = false;

  /** Directory given when choosing files from the files panel (instead of the last one for the
   *  host). */
  let pickedDir: string | null = null;
  /** The directory the upload window opened with (`targetDir`). */
  let given = '';

  /** Opens the system file picker (must be called in a click handler). `dir` sets the target
   * directory in the upload window. */
  export function pick(dir: string | null = null) {
    if (!ready()) return;
    pickedDir = dir;
    picker.value = '';
    picker.click();
  }

  /** Starts uploading the chosen or dropped files: first asks for the target directory
   * (suggestion: `dir`, otherwise the last directory for the host, otherwise the home
   * directory). */
  export function start(files: File[], dir: string | null = null) {
    if (!files.length || !ready()) return;
    const remembered = dir ?? lastDir(hostId);
    given = remembered ?? '';
    plan = { files, dir: remembered ?? '', loading: remembered === null, error: '', invalid: false };
    if (remembered !== null) return;
    const id = sessionId!;
    api
      .sftpHome(id)
      .then((home) => {
        if (plan && plan.loading) {
          given = home;
          plan = { ...plan, dir: home, loading: false };
        }
      })
      .catch((e) => {
        if (plan) plan = { ...plan, loading: false, error: String(e) };
      });
  }

  function ready(): boolean {
    if (!sessionId) {
      notify(t('shell.upload.not_connected'), true);
      return false;
    }
    if (progress) {
      notify(t('shell.upload.busy'), true);
      return false;
    }
    return true;
  }

  function picked() {
    start([...(picker.files ?? [])], pickedDir);
    pickedDir = null;
  }

  /** For a host without a remembered directory the field waits for the home directory, so the window
   *  opens with the focus on itself. The field takes it over when it is ready: Enter then sends the
   *  files, but not an Enter still held from the choice of the files. Focus the user has already
   *  moved stays. */
  function takeFocus(field: HTMLInputElement) {
    if (document.activeElement === field.closest('[role="dialog"]')) field.focus();
  }

  async function send() {
    if (!plan || plan.loading || plan.error) return;
    const dir = targetDir(plan.dir, given);
    if (!dir) {
      plan = { ...plan, invalid: true };
      return;
    }
    // The session may have ended while the window was open.
    const id = sessionId;
    if (!id) {
      plan = { ...plan, error: t('shell.upload.not_connected') };
      return;
    }
    const files = plan.files;
    plan = null;
    rememberDir(hostId, dir);
    stopping = false;
    const started = performance.now();
    progress = { index: 1, count: files.length, name: files[0].name, sent: 0, size: files[0].size, totalSent: 0, total: 0, started, now: started };
    const result = await runUploads(files.map(fileSource), {
      start: async (name, size, overwrite) => (current = await api.uploadStart(id, dir, name, size, overwrite)),
      chunk: (upload, data) => uploadChunk(upload, data),
      finish: async (upload) => {
        await api.uploadFinish(upload);
        current = null;
      },
      cancel: async (upload) => {
        current = null;
        await api.uploadCancel(upload);
      },
      // The question comes in the middle of the upload, when the user may be typing in the session: Enter
      // meant for the shell must not replace the file.
      askConflict: (name) => new Promise<Conflict>((answer) => (conflict = { name, dir, focus: mayBeTyping() ? 'window' : 'field', answer })),
      progress: (p) => (progress = { ...p, started, now: performance.now() }),
      cancelled: () => stopping || destroyed,
    });
    progress = null;
    current = null;
    if (destroyed) return;
    const { text, error } = uploadNotice(result, dir);
    notify(text, error);
    if (!result.sent || !ondone) return;
    const home = dir.startsWith('/') ? null : await api.sftpHome(id).catch(() => null);
    const listed = listedDir(dir, home);
    if (listed) ondone(listed);
  }

  /** Stops the upload at once: the chunk being sent does not have to reach the server. */
  function stop() {
    stopping = true;
    if (current) void api.uploadCancel(current).catch(() => {});
  }

  function answer(c: Conflict) {
    conflict?.answer(c);
    conflict = null;
  }

  /** Moves a window out of the session view, which is not drawn while another tab is open. Focus is lost
   *  on the way, and in a view that is not drawn the window could not take it at all. */
  function atBody(node: HTMLElement) {
    const at = document.activeElement;
    document.body.append(node);
    (node.contains(at) ? (at as HTMLElement) : node.querySelector<HTMLElement>('[role="dialog"]'))?.focus();
    return { destroy: () => node.remove() };
  }

  onDestroy(() => {
    // Closed tab: the upload loop ends at the next chunk, and the current upload is aborted right
    // away (the backend also drops it by itself together with the session).
    destroyed = true;
    conflict?.answer('cancel');
    if (current) void api.uploadCancel(current).catch(() => {});
  });

  const total = $derived(plan ? plan.files.reduce((n, f) => n + f.size, 0) : 0);
  const percent = $derived(progress && progress.total > 0 ? Math.min(100, (progress.totalSent / progress.total) * 100) : 0);
  const speed = $derived.by(() => {
    if (!progress) return '';
    const secs = (progress.now - progress.started) / 1000;
    return formatSize(secs > 0.2 ? progress.totalSent / secs : 0, dateLocale());
  });
</script>

<input bind:this={picker} type="file" multiple hidden onchange={picked} />

{#if plan}
  {@const p = plan}
  <Modal title={t('shell.upload.title', { host: hostName })} onclose={() => (plan = null)} width={520}>
    <p class="summary">{tn('shell.upload.files', p.files.length, { size: formatSize(total, dateLocale()) })}</p>
    <ul class="names">
      {#each p.files.slice(0, SHOWN) as f, i (i)}
        <li><Icon name="file-text" size={14} /> <span>{f.name}</span></li>
      {/each}
      {#if p.files.length > SHOWN}
        <li class="muted">{tn('shell.upload.more', p.files.length - SHOWN)}</li>
      {/if}
    </ul>
    <form id="upload-form" onsubmit={(e) => { e.preventDefault(); void send(); }}>
      <div class="field">
        <label for="upload-dir">{t('shell.upload.dir')}</label>
        <input
          id="upload-dir" type="text" class="mono" class:invalid={p.invalid} spellcheck="false" autocomplete="off"
          placeholder={p.loading ? t('shell.upload.loading_home') : ''} disabled={p.loading || !!p.error}
          value={p.dir} oninput={(e) => (plan = { ...p, dir: e.currentTarget.value, invalid: false })}
          onkeydown={(e) => { if (e.key === 'Enter' && e.repeat) e.preventDefault(); }}
          {@attach !p.loading && takeFocus}
        />
        {#if p.invalid}
          <span class="error"><Icon name="alert" size={14} /> {t('shell.upload.no_dir')}</span>
        {:else}
          <span class="hint">{#if transport === 'ftp'}<Icon name="alert" size={12} /> {/if}{t(HINTS[transport])}</span>
        {/if}
      </div>
    </form>
    {#snippet footer()}
      {#if p.error}
        <div class="form-error" role="alert"><Icon name="alert" size={14} /> {p.error}</div>
      {/if}
      <button class="btn" type="button" onclick={() => (plan = null)}>{t('common.cancel')}</button>
      <button class="btn primary" type="submit" form="upload-form" disabled={p.loading || !!p.error}><Icon name="upload" /> {t('shell.upload.send')}</button>
    {/snippet}
  </Modal>
{/if}

{#if conflict}
  {@const c = conflict}
  <!-- The tab may be in the background by now, so the title names the host. -->
  <div use:atBody>
    <Modal title="{t('shell.upload.exists_title')} - {hostName}" onclose={() => answer('cancel')} width={560} focus={c.focus}>
      <p class="question">{t('shell.upload.exists_text', { name: c.name, dir: c.dir })}</p>
      {#snippet footer()}
        <button class="btn" type="button" onclick={() => answer('cancel')}>{t('shell.upload.stop')}</button>
        <button class="btn" type="button" onclick={() => answer('skip')}>{t('shell.upload.skip')}</button>
        <button class="btn" type="button" onclick={() => answer('replace_all')}>{t('shell.upload.replace_all')}</button>
        <button class="btn primary" type="button" onclick={() => answer('replace')}>{t('shell.upload.replace')}</button>
      {/snippet}
    </Modal>
  </div>
{/if}

{#if progress}
  {@const p = progress}
  <div class="progress">
    <div class="line">
      <Icon name="upload" size={14} />
      <span class="name">{stopping ? t('shell.upload.stopping') : t('shell.upload.progress', { index: p.index, count: p.count, name: p.name })}</span>
      <button class="icon-btn" type="button" aria-label={t('shell.upload.stop')} title={t('shell.upload.stop')} disabled={stopping} onclick={stop}>
        <Icon name="close" size={14} />
      </button>
    </div>
    <div class="bar" role="progressbar" aria-label={t('shell.upload.progress', { index: p.index, count: p.count, name: p.name })} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}>
      <div class="fill" style="width:{percent}%"></div>
    </div>
    <div class="bytes muted">
      {t('shell.upload.progress_bytes', { sent: formatSize(p.totalSent, dateLocale()), total: formatSize(p.total, dateLocale()), speed })}
    </div>
  </div>
{/if}

<style>
  .summary { margin: 0 0 8px; font-weight: 500; }
  .names { list-style: none; margin: 0 0 14px; padding: 8px 10px; border: 1px solid var(--border); border-radius: var(--radius-control); display: flex; flex-direction: column; gap: 4px; }
  .names li { display: flex; gap: 6px; align-items: center; min-width: 0; font-size: 13px; }
  .names li span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .question { margin: 0; overflow-wrap: anywhere; }
  /* The place is set by the progress container in `Terminal.svelte` (upload and download one above
     the other). */
  .progress {
    width: min(360px, 100%);
    padding: 10px 12px; display: flex; flex-direction: column; gap: 6px;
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
