<script lang="ts">
  import { tick } from 'svelte';
  import { api, type SyncStatus, type SyncView } from '../api';
  import Icon from '../Icon.svelte';
  import PathPickButton from '../PathPickButton.svelte';
  import { t } from '../i18n/index.svelte';
  import { isWindows } from '../platform';
  import { notify, refresh, refreshSync, ui } from '../store.svelte';
  import { changeText, diffCount, diffGroups, diffIntro, diffIsEmpty, extraLines, type SyncDiff } from '../syncDiff';
  import type { MergeKey, MergePick, MergePlan } from '../syncMerge';
  import SyncMerge from './SyncMerge.svelte';

  let { onmerged }: { onmerged?: () => void } = $props();
  // svelte-ignore state_referenced_locally
  let folder = $state(ui.sync?.folder ?? '');
  let error = $state('');
  let busy = $state(false);

  // The state may come only after the panel opened (a slow folder).
  let folderEdited = $state(false);
  $effect(() => {
    if (!folderEdited && ui.sync?.folder) folder = ui.sync.folder;
  });
  /** Not the folder already in use, and an empty field only turns the sync off. */
  const canSetFolder = $derived(!busy && (ui.sync ? folder.trim() !== (ui.sync.folder ?? '') : !!folder.trim()));

  /** The version in the folder may lack local changes: the user sees them and chooses. */
  const review = $derived(ui.sync?.status === 'remote_changes' && ui.sync.review);

  // Getters, so that the text depends on the current language at the time of use.
  const texts: Record<SyncStatus, string> = {
    get in_sync() { return t('data.sync.status_current'); },
    get no_file() { return t('data.sync.status_missing'); },
    get local_changes() { return t('data.sync.status_local'); },
    get remote_changes() { return t(review ? 'data.sync.status_review' : 'data.sync.status_remote'); },
    get conflict() { return t('data.sync.status_conflict'); },
  };

  // Differences between the local version and the file from the folder; the list disappears after
  // every operation, because the state changes.
  let diff = $state<SyncDiff | null>(null);
  const canDiff = $derived(
    !!ui.sync?.folder && !ui.sync.error
      && (ui.sync.status === 'local_changes' || ui.sync.status === 'remote_changes' || ui.sync.status === 'conflict'),
  );
  const groups = $derived(diff?.diff ? diffGroups(diff.diff) : []);
  const extras = $derived(diff?.diff ? extraLines(diff.diff) : []);

  async function toggleDiff() {
    if (diff) { diff = null; return; }
    busy = true;
    error = '';
    try {
      diff = await api.syncDiff();
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  /** Taking the version from the folder in place of the local one: first what would be lost. */
  function takeRemote() {
    if (review && !diff) return toggleDiff();
    return sync('remote');
  }

  // The merge plan of a conflict; it disappears after every operation, like the differences.
  let merge = $state<MergePlan | null>(null);
  /** Chosen versions by element; they outlive a failed merge and a folder that did not answer for a
   *  moment, so that nothing has to be chosen again. */
  let picks = $state<Record<string, MergePick>>({});
  $effect(() => {
    const status = ui.sync?.status;
    if (status && status !== 'conflict') {
      merge = null;
      picks = {};
    }
  });

  async function run(action: () => Promise<unknown>) {
    busy = true;
    error = '';
    diff = null;
    merge = null;
    try {
      await action();
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
      await refreshSync();
    }
  }

  const setFolder = () => run(async () => { await api.syncSetFolder(folder.trim() || null); });
  const sync = (keep?: 'local' | 'remote') =>
    run(async () => {
      const r = await api.syncRun(keep);
      if (r.locked) {
        // The lock itself came with `vault-locked`, before the sessions were closed: the user may
        // have unlocked the file since, so nothing is locked or closed here again.
        notify(t('data.sync.downloaded'));
      } else {
        notify(t('data.sync.done'));
      }
    });
  const planMerge = () => run(async () => { merge = await api.syncMergePlan(); });
  let mergeButton = $state<HTMLButtonElement>();
  async function cancelMerge() {
    merge = null;
    await tick();
    mergeButton?.focus();
  }
  async function applyMerge(plan: MergePlan, choices: { key: MergeKey; pick: MergePick }[]) {
    let done = false;
    await run(async () => {
      await api.syncMerge(choices, plan.local, plan.remote);
      done = true;
      picks = {};
      // The merged document replaced the one in memory.
      await refresh();
      onmerged?.();
      notify(t('data.sync.merged'));
    });
    if (done || ui.sync?.status !== 'conflict') return;
    // A refused merge: the list comes back with the choices. One of the versions may have changed
    // meanwhile, so the plan is read again when possible.
    busy = true;
    merge = await api.syncMergePlan().catch(() => plan);
    busy = false;
  }
</script>

  <p class="form-note">{t('data.panel.immediate_note')}</p>
  <p class="muted note">
    {t('data.sync.intro')}
  </p>
  <div class="field">
    <label for="sy-folder">{t('data.sync.folder')}</label>
    <div class="row">
      <input id="sy-folder" type="text" bind:value={folder} oninput={() => (folderEdited = true)} onkeydown={(e) => { if (e.key === 'Enter') { e.preventDefault(); if (canSetFolder && folder.trim()) void setFolder(); } }} placeholder={t(isWindows() ? 'data.sync.folder_placeholder_win' : 'data.sync.folder_placeholder')} class="mono" />
      <PathPickButton kind="folder" title={t('data.sync.folder')} current={folder} onpick={(p) => { folder = p; folderEdited = true; }} disabled={busy} />
      <button type="button" class="btn" onclick={setFolder} disabled={!canSetFolder}>{folder.trim() || !ui.sync?.folder ? t('data.sync.set') : t('data.sync.disable')}</button>
    </div>
  </div>

  {#if ui.sync?.folder}
    <div class="state" class:busy role="status">
      <Icon name={ui.sync.status === 'conflict' || review ? 'alert' : ui.sync.status === 'in_sync' ? 'check-circle' : 'sync'} size={20} />
      <span>{ui.sync.error ?? (ui.sync.status ? texts[ui.sync.status] : '')}</span>
    </div>
    {#if canDiff}
      <div class="actions diff-toggle">
        <button type="button" class="btn" disabled={busy} aria-expanded={!!diff} onclick={toggleDiff}>
          <Icon name={diff ? 'eye-off' : 'eye'} /> {diff ? t('data.sync.hide_diff') : t('data.sync.show_diff')}
        </button>
      </div>
    {/if}
    {#if diff && canDiff}
      <section class="diff" aria-label={t('data.sync.diff_label')}>
        {#if !diff.readable || !diff.diff}
          <p class="diff-note">
            {t('data.sync.diff_unreadable')}
          </p>
        {:else if diffIsEmpty(diff.diff)}
          <p class="diff-note">{t('data.sync.diff_same')}</p>
        {:else}
          <p class="diff-note">{diffIntro(ui.sync.status)}</p>
          {#if groups.length}<p class="diff-note">{t('data.sync.diff_count', { count: diffCount(diff.diff) })}</p>{/if}
          <div class="diff-list">
            {#each groups as g (g.side)}
              <h4>{g.title} ({g.rows.length})</h4>
              <ul>
                {#each g.rows as r (r.type + r.id)}
                  <li>
                    <div class="row-head">
                      {#if r.type === 'host'}
                        <span class="badge {r.protocol}">{r.protocol?.toUpperCase()}</span>
                      {:else}
                        <Icon name="folder" size={14} />
                      {/if}
                      <span class="name">{r.name}</span>
                      {#if r.address}<span class="muted mono">{r.address}</span>{/if}
                      <span class="muted where">{r.path || t('data.diff.top_level')}</span>
                    </div>
                    {#if r.changes.length}
                      <ul class="changes">
                        {#each r.changes as c, i (i)}<li>{changeText(c)}</li>{/each}
                      </ul>
                    {/if}
                  </li>
                {/each}
              </ul>
            {/each}
          </div>
          {#each extras as line (line)}<p class="diff-note">{line}</p>{/each}
        {/if}
      </section>
    {/if}
    {#if merge}
      {@const plan = merge}
      <SyncMerge {plan} {busy} bind:picks onapply={(choices) => applyMerge(plan, choices)} oncancel={cancelMerge} />
    {:else if ui.sync.status === 'conflict'}
      {#if ui.sync.merge_refused}<p class="diff-note">{ui.sync.merge_refused}</p>{/if}
      {@render keepNotes(ui.sync.keep_notes)}
      <div class="actions">
        <button type="button" class="btn primary" bind:this={mergeButton} disabled={busy || !ui.sync.mergeable} onclick={planMerge}><Icon name="sync" /> {t('data.sync.merge')}</button>
        <button type="button" class="btn" disabled={busy} onclick={() => sync('local')}><Icon name="upload" /> {t('data.sync.keep_local')}</button>
        <button type="button" class="btn" disabled={busy} onclick={() => sync('remote')}><Icon name="download" /> {t('data.sync.keep_remote')}</button>
      </div>
    {:else if review}
      {@render keepNotes(ui.sync.keep_notes)}
      <div class="actions">
        <button type="button" class="btn" class:primary={!diff} disabled={busy} onclick={takeRemote}><Icon name="download" /> {t(diff ? 'data.sync.keep_remote' : 'data.sync.review_remote')}</button>
        <button type="button" class="btn" disabled={busy} onclick={() => sync('local')}><Icon name="upload" /> {t('data.sync.keep_local')}</button>
      </div>
    {:else if ui.sync.error}
      <div class="actions">
        <button type="button" class="btn" disabled={busy} onclick={() => run(async () => {})}><Icon name="sync" /> {t('data.sync.check_again')}</button>
      </div>
    {:else}
      <div class="actions">
        <button type="button" class="btn primary" disabled={busy} onclick={() => sync()}><Icon name="sync" /> {t('data.sync.sync_now')}</button>
      </div>
    {/if}
  {/if}
  {#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}

<!-- What the choice of one whole version does to the keys and the recovery code. -->
{#snippet keepNotes(notes: SyncView['keep_notes'])}
  {#each [notes.local, notes.remote].filter((n) => n !== null) as note (note)}
    <p class="keep-note"><Icon name="alert" size={14} /> <span>{note}</span></p>
  {/each}
{/snippet}

<style>
  .note { font-size: 12px; margin: 0 0 16px; }
  .row { display: flex; gap: 8px; }
  .state { display: flex; gap: 10px; align-items: flex-start; border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 12px; margin-bottom: 12px; }
  .state :global(svg) { flex: none; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; }
  .diff-toggle { margin-bottom: 12px; }
  .diff { border: 1px solid var(--border); border-radius: var(--radius-control); padding: 12px; margin-bottom: 12px; min-width: 0; }
  .diff-note { font-size: 12px; color: var(--text-muted); margin: 0 0 8px; }
  .diff-note:last-child { margin-bottom: 0; }
  .keep-note { display: flex; gap: 6px; font-size: 13px; margin: 0 0 8px; }
  .keep-note :global(svg) { flex: none; margin-top: 2px; }
  .diff-list { max-height: 260px; overflow-y: auto; margin-bottom: 8px; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); padding: 4px 0; }
  .diff h4 { font-size: 12px; font-weight: 600; margin: 8px 0 4px; }
  .diff ul { list-style: none; margin: 0; padding: 0; }
  .diff-list > ul > li { padding: 4px 0; font-size: 13px; min-width: 0; }
  .row-head { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; min-width: 0; }
  .row-head .name { font-weight: 600; overflow-wrap: anywhere; }
  .row-head .mono { font-size: 12px; overflow-wrap: anywhere; }
  .row-head .where { font-size: 12px; margin-left: auto; overflow-wrap: anywhere; }
  .changes { margin: 2px 0 0 22px !important; }
  .changes li { font-size: 12px; color: var(--text-muted); padding: 1px 0; overflow-wrap: anywhere; }
  .changes li::before { content: '- '; }
  .error { margin-top: 12px; font-size: 13px; display: flex; gap: 6px; align-items: center; }
  /* Fade-in of the status, diff and errors. */
  .state, .diff, .actions, .error { animation: fade-in var(--dur) var(--ease-out); }
  .diff-note { animation: fade-in var(--dur) var(--ease-out); }
  /* Calm pulse of the icon only while a check or sync is running. */
  .state.busy :global(svg) { animation: calm 1.2s ease-in-out infinite; }
  @keyframes calm { 50% { opacity: 0.4; } }
  @keyframes fade-in { from { opacity: 0; } }
</style>
