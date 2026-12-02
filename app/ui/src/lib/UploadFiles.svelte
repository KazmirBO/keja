<script lang="ts">
  import { onDestroy } from 'svelte';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import { api, uploadChunk, type Id } from './api';
  import { notify } from './store.svelte';
  import { dateLocale, t, tn } from './i18n/index.svelte';
  import { fileSource, formatSize, lastDir, rememberDir, runUploads, type Conflict, type Progress } from './upload';

  // Wysyłanie plików do sesji SSH: okno katalogu docelowego, pytanie o istniejący plik i pasek
  // postępu nad terminalem (bez okna modalnego, żeby w trakcie dało się dalej pisać).
  let { sessionId, hostId, hostName, ondone }: {
    sessionId: string | null; hostId: Id; hostName: string;
    /** Po wysyłce, w której trafił na serwer co najmniej jeden plik (katalog jak go wpisano). */
    ondone?: (dir: string) => void;
  } = $props();

  /** Ile nazw plików pokazuje okno przed dopiskiem "i n innych". */
  const SHOWN = 5;

  let picker: HTMLInputElement;
  let plan = $state<{ files: File[]; dir: string; loading: boolean; error: string; invalid: boolean } | null>(null);
  let conflict = $state<{ name: string; dir: string; answer: (c: Conflict) => void } | null>(null);
  let progress = $state<(Progress & { started: number; now: number }) | null>(null);
  let stopRequested = false;
  let current: string | null = null;
  let destroyed = false;

  /** Katalog podany przy wyborze plików z panelu plików (zamiast ostatniego dla hosta). */
  let pickedDir: string | null = null;

  /** Otwiera systemowe okno wyboru plików (musi być wywołane w obsłudze kliknięcia). `dir` ustawia
   * katalog docelowy w oknie wysyłania. */
  export function pick(dir: string | null = null) {
    if (!ready()) return;
    pickedDir = dir;
    picker.value = '';
    picker.click();
  }

  /** Zaczyna wysyłanie wybranych albo upuszczonych plików: najpierw pyta o katalog docelowy
   * (podpowiedź: `dir`, inaczej ostatni katalog dla hosta, inaczej katalog domowy). */
  export function start(files: File[], dir: string | null = null) {
    if (!files.length || !ready()) return;
    const remembered = dir ?? lastDir(hostId);
    plan = { files, dir: remembered ?? '', loading: remembered === null, error: '', invalid: false };
    if (remembered !== null) return;
    const id = sessionId!;
    api
      .sftpHome(id)
      .then((home) => {
        if (plan && plan.loading) plan = { ...plan, dir: home, loading: false };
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

  async function send() {
    if (!plan || plan.loading || plan.error) return;
    const dir = plan.dir.trim();
    if (!dir) {
      plan = { ...plan, invalid: true };
      return;
    }
    const files = plan.files;
    const id = sessionId!;
    plan = null;
    rememberDir(hostId, dir);
    stopRequested = false;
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
      askConflict: (name) => new Promise<Conflict>((answer) => (conflict = { name, dir, answer })),
      progress: (p) => (progress = { ...p, started, now: performance.now() }),
      cancelled: () => stopRequested || destroyed,
    });
    progress = null;
    current = null;
    if (destroyed) return;
    if (result.error) {
      notify(t('shell.upload.failed', { name: result.error.name, error: result.error.message }), true);
    } else if (result.cancelled) {
      notify(t('shell.upload.cancelled', { n: result.sent }));
    } else {
      const parts = [];
      if (result.sent) parts.push(tn('shell.upload.done', result.sent, { dir }));
      if (result.skipped) parts.push(tn('shell.upload.skipped', result.skipped));
      notify(parts.join(' '));
    }
    if (result.sent) ondone?.(dir);
  }

  function answer(c: Conflict) {
    conflict?.answer(c);
    conflict = null;
  }

  onDestroy(() => {
    // Zamknięta karta: pętla wysyłki kończy się przy następnej porcji, a bieżąca wysyłka jest
    // przerywana od razu (backend porzuca ją też sam razem z sesją).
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
        />
        {#if p.invalid}
          <span class="error"><Icon name="alert" size={14} /> {t('shell.upload.no_dir')}</span>
        {:else}
          <span class="hint">{t('shell.upload.dir_hint')}</span>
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
  <Modal title={t('shell.upload.exists_title')} onclose={() => answer('cancel')} width={480}>
    <p class="question">{t('shell.upload.exists_text', { name: c.name, dir: c.dir })}</p>
    {#snippet footer()}
      <button class="btn" type="button" onclick={() => answer('cancel')}>{t('shell.upload.stop')}</button>
      <button class="btn" type="button" onclick={() => answer('skip')}>{t('shell.upload.skip')}</button>
      <button class="btn" type="button" onclick={() => answer('replace_all')}>{t('shell.upload.replace_all')}</button>
      <button class="btn primary" type="button" onclick={() => answer('replace')}>{t('shell.upload.replace')}</button>
    {/snippet}
  </Modal>
{/if}

{#if progress}
  {@const p = progress}
  <div class="progress" role="status">
    <div class="line">
      <Icon name="upload" size={14} />
      <span class="name">{t('shell.upload.progress', { index: p.index, count: p.count, name: p.name })}</span>
      <button class="icon-btn" type="button" aria-label={t('shell.upload.stop')} title={t('shell.upload.stop')} onclick={() => (stopRequested = true)}>
        <Icon name="close" size={14} />
      </button>
    </div>
    <div class="bar" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percent)}>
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
  /* Miejsce wyznacza kontener postępu w `Terminal.svelte` (wysyłka i pobieranie jeden nad drugim). */
  .progress {
    width: min(360px, 100%);
    padding: 10px 12px; display: flex; flex-direction: column; gap: 6px;
    background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-window);
  }
  .line { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 13px; }
  .bar { height: 6px; border: 1px solid var(--border-strong); border-radius: 3px; overflow: hidden; }
  .fill { height: 100%; background: var(--text); transition: width 0.2s; }
  .bytes { font-size: 12px; }
</style>
