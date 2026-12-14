<script lang="ts">
  import { api } from '../api';
  import Icon from '../Icon.svelte';
  import Modal from '../Modal.svelte';
  import { t } from '../i18n/index.svelte';
  import { notify, refresh } from '../store.svelte';
  import { PARTS, defaultParts, reportText, summaryText, type ImportFormat, type ImportSummary, type Parts } from '../transfer';

  // Import of hosts from a file in a separate window, step by step: file password (.mrmx only),
  // preview with a choice of data, result. The window lies above the settings window, which has its
  // own form, which is why there is no <form> element here and the fields handle Enter.
  let { name, data, format, onclose }: { name: string; data: Uint8Array; format: ImportFormat; onclose: () => void } = $props();

  // svelte-ignore state_referenced_locally
  let step = $state<'password' | 'preview' | 'done'>(format === 'csv' ? 'preview' : 'password');
  let password = $state('');
  let summary = $state<ImportSummary | null>(null);
  let parts = $state<Parts>(defaultParts());
  let existing = $state<'skip' | 'update'>('skip');
  let error = $state('');
  let busy = $state(false);
  let done = $state('');

  const existingCount = $derived(summary ? summary.hosts_existing + summary.folders_existing : 0);
  const available = $derived(summary ? PARTS.filter((p) => summary!.parts[p.id]) : []);
  const needsTrust = $derived(available.some((p) => p.trust));

  async function preview() {
    if (busy || (format === 'mrmx' && !password)) return;
    error = '';
    busy = true;
    try {
      const s = await api.importPreview(data, password, format);
      parts = defaultParts(s.parts);
      existing = 'skip';
      summary = s;
      step = 'preview';
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  // A CSV list has no password: the preview right after the window opens.
  // svelte-ignore state_referenced_locally
  if (format === 'csv') void preview();

  async function run() {
    if (busy || !summary) return;
    error = '';
    busy = true;
    try {
      const report = await api.importHosts(data, password, format, $state.snapshot(parts), existing);
      done = reportText(report);
      step = 'done';
      password = '';
      await refresh();
      notify(t('data.transfer_panel.import_notify'));
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  function enter(action: () => void) {
    return (e: KeyboardEvent) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        e.stopPropagation();
        action();
      }
    };
  }
</script>

<Modal title={t('data.import_dialog.title')} {onclose} width={560} dismissible={!busy}>
  <p class="file"><Icon name="file-text" size={14} /> <span class="mono">{name}</span></p>
  {#if step === 'password'}
    <p class="note muted">{t('data.import_dialog.password_note')}</p>
    <div class="field">
      <label for="imp-pw">{t('data.transfer_panel.file_password')}</label>
      <input id="imp-pw" type="password" bind:value={password} autocomplete="off" disabled={busy} onkeydown={enter(preview)} />
    </div>
  {:else if step === 'preview'}
    {#if !summary}
      <p class="note muted">{t('data.import_dialog.reading')}</p>
    {:else}
      <div class="state" role="status">
        <Icon name="info" size={20} />
        <span>{summaryText(summary)}</span>
      </div>
      {#if available.length}
        <fieldset class="parts">
          <legend>{t('data.transfer_panel.import_parts')}</legend>
          {#each available as p (p.id)}
            <label class="check"><input type="checkbox" bind:checked={parts[p.id]} /><span>{p.label}</span></label>
          {/each}
          {#if needsTrust}
            <p class="form-note">{t('data.transfer_panel.trust_warning')}</p>
          {/if}
        </fieldset>
      {:else}
        <p class="form-note">{t('data.transfer_panel.only_structure')}</p>
      {/if}
      {#if existingCount}
        <fieldset class="parts">
          <legend>{t('data.transfer_panel.existing', { n: existingCount })}</legend>
          <label class="check"><input type="radio" name="imp-existing" value="skip" bind:group={existing} /><span>{t('data.transfer_panel.existing_skip')}</span></label>
          <label class="check"><input type="radio" name="imp-existing" value="update" bind:group={existing} /><span>{t('data.transfer_panel.existing_update')}</span></label>
        </fieldset>
      {/if}
    {/if}
  {:else}
    <div class="result" role="status"><Icon name="check-circle" size={16} /> <span>{done}</span></div>
  {/if}
  {#snippet footer()}
    {#if error}
      <div class="form-error" role="alert"><Icon name="alert" size={14} /> {error}</div>
    {/if}
    {#if step === 'done'}
      <button class="btn primary" type="button" onclick={onclose}>{t('common.close')}</button>
    {:else}
      <button class="btn" type="button" disabled={busy} onclick={onclose}>{t('common.cancel')}</button>
      {#if step === 'password'}
        <button class="btn primary" type="button" disabled={busy || !password} onclick={preview}>{t('data.import_dialog.next')}</button>
      {:else}
        <button class="btn primary" type="button" disabled={busy || !summary} onclick={run}><Icon name="download" /> {t('data.transfer_panel.import_button')}</button>
      {/if}
    {/if}
  {/snippet}
</Modal>

<style>
  .file { display: flex; gap: 8px; align-items: center; margin: 0 0 14px; font-size: 13px; overflow-wrap: anywhere; }
  .note { font-size: 13px; margin: 0 0 14px; }
  .parts { border: 1px solid var(--border); border-radius: var(--radius-control); margin: 0 0 14px; padding: 10px 12px 0; min-width: 0; }
  .parts legend { font-size: 12px; color: var(--text-muted); padding: 0 4px; }
  .parts .check { margin-bottom: 10px; }
  .state { display: flex; gap: 10px; align-items: flex-start; border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 12px; margin-bottom: 14px; font-size: 13px; }
  .result { display: flex; gap: 8px; align-items: flex-start; font-size: 13px; }
  /* Short enter fade for notes and rows that appear after an action. */
  .state, .result, .note { animation: fade-in var(--dur) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
</style>
