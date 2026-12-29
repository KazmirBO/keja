<script lang="ts">
  import { tick } from 'svelte';
  import { api } from '../api';
  import Icon from '../Icon.svelte';
  import Modal from '../Modal.svelte';
  import { t } from '../i18n/index.svelte';
  import { notify, refresh } from '../store.svelte';
  import { MRNG_PASSWORD, PARTS, defaultParts, partsForExisting, reportText, summaryText, trustNotes, type ImportFormat, type ImportSummary, type InheritingHost, type Parts } from '../transfer';

  // Import of hosts from a file in a separate window, step by step: file password (.mrmx, and the
  // master password of an mRemoteNG file when the backend asks for it), preview with a choice of
  // data, result. The window lies above the settings window, which has its
  // own form, which is why there is no <form> element here and the fields handle Enter.
  let { name, data, format, onclose }: { name: string; data: Uint8Array; format: ImportFormat; onclose: () => void } = $props();

  // svelte-ignore state_referenced_locally
  let step = $state<'password' | 'preview' | 'done'>(format === 'mrmx' ? 'password' : 'preview');
  let password = $state('');
  let summary = $state<ImportSummary | null>(null);
  let parts = $state<Parts>(defaultParts());
  let existing = $state<'skip' | 'update'>('skip');
  let error = $state('');
  let busy = $state(false);
  let done = $state('');
  /** Hosts to check after the import: they use a saved local password. */
  let inheriting = $state<{ hosts: InheritingHost[]; total: number }>({ hosts: [], total: 0 });
  /** The import itself runs. It writes the hosts file, so the window waits for it; reading the file
   *  changes nothing, so the window can be closed meanwhile. */
  let importing = $state(false);
  let passwordField = $state<HTMLInputElement>();

  /** What the file was recognized as. */
  const kind = $derived(({
    mrmx: t('data.import_dialog.kind_mrmx'),
    csv: t('data.import_dialog.kind_csv'),
    ssh_config: t('data.import_dialog.kind_ssh_config'),
    mremoteng: t('data.import_dialog.kind_mremoteng'),
    rdp: t('data.import_dialog.kind_rdp'),
  } satisfies Record<ImportFormat, string>)[format]);
  const existingCount = $derived(summary ? summary.hosts_existing + summary.folders_existing : 0);
  const available = $derived(summary ? PARTS.filter((p) => summary!.parts[p.id]) : []);
  const warnings = $derived(summary ? trustNotes(summary.parts, existing) : []);

  async function preview() {
    if (busy || (format === 'mrmx' && !password)) return;
    error = '';
    busy = true;
    try {
      const s = await api.importPreview(data, password, format, name);
      parts = defaultParts(s.parts);
      existing = 'skip';
      inheriting = { hosts: s.inherit_password, total: s.inherit_password_total };
      summary = s;
      step = 'preview';
    } catch (e) {
      const text = String(e);
      // An mRemoteNG file with its own master password: the window asks for it.
      if (text.startsWith(MRNG_PASSWORD)) {
        error = step === 'password' ? text.slice(MRNG_PASSWORD.length) : '';
        step = 'password';
      } else error = text;
    } finally {
      busy = false;
    }
    // The field was disabled while the file was read and so lost the focus, or it has just appeared.
    await tick();
    passwordField?.focus();
  }

  // Files other than an export file have no password (an mRemoteNG file asks for its master
  // password only when it has its own): the preview right after the window opens.
  // svelte-ignore state_referenced_locally
  if (format !== 'mrmx') void preview();

  async function run() {
    if (busy || !summary) return;
    error = '';
    busy = importing = true;
    try {
      const report = await api.importHosts(data, password, format, name, $state.snapshot(parts), existing);
      done = reportText(report);
      inheriting = { hosts: report.inherit_password, total: report.inherit_password_total };
      step = 'done';
      password = '';
      await refresh();
      notify(t('data.transfer_panel.import_notify'));
    } catch (e) {
      error = String(e);
    } finally {
      busy = importing = false;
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
  function chooseExisting(value: 'skip' | 'update') {
    existing = value;
    if (summary) parts = partsForExisting(parts, summary.parts, value);
  }
</script>

{#snippet inheritList()}
  {#if inheriting.total}
    <div class="inherit">
      <p class="form-note">{t('data.transfer_panel.inherit_note', { n: inheriting.total })}</p>
      <ul>
        {#each inheriting.hosts as h, i (i)}
          <li>{h.name} <span class="mono muted">{h.address}</span></li>
        {/each}
        {#if inheriting.total > inheriting.hosts.length}
          <li class="muted">{t('data.transfer_panel.inherit_more', { n: inheriting.total - inheriting.hosts.length })}</li>
        {/if}
      </ul>
    </div>
  {/if}
{/snippet}

<Modal title={t('data.import_dialog.title')} {onclose} width={560} dismissible={!importing}>
  <p class="file"><Icon name="file-text" size={14} /> <span class="mono">{name}</span> {#if summary || !error || step === 'password'}<span class="muted kind">{kind}</span>{/if}</p>
  {#if step === 'password'}
    <p class="note muted">{t(format === 'mremoteng' ? 'data.import_dialog.mrng_password_note' : 'data.import_dialog.password_note')}</p>
    <div class="field">
      <label for="imp-pw">{t(format === 'mremoteng' ? 'data.import_dialog.mrng_password' : 'data.transfer_panel.file_password')}</label>
      <input id="imp-pw" type="password" bind:this={passwordField} bind:value={password} autocomplete="off" disabled={busy} onkeydown={enter(preview)} />
    </div>
  {:else if step === 'preview'}
    {#if !summary}
      {#if !error}<p class="note muted">{t('data.import_dialog.reading')}</p>{/if}
    {:else}
      <div class="state" role="status">
        <Icon name="info" size={20} />
        <span>{summaryText(summary)}</span>
      </div>
      {#if summary.skipped}
        <p class="form-note">{t('data.import_dialog.skipped', { n: summary.skipped })}</p>
      {/if}
      {#if summary.jumps_lost}
        <p class="form-note">{t('data.import_dialog.jumps_lost', { n: summary.jumps_lost })}</p>
      {/if}
      {#if available.length}
        <fieldset class="parts">
          <legend>{t('data.transfer_panel.import_parts')}</legend>
          {#each available as p (p.id)}
            <label class="check"><input type="checkbox" bind:checked={parts[p.id]} /><span>{existing === 'update' ? (p.updateLabel ?? p.label) : p.label}</span></label>
          {/each}
          {#if summary.password_from_folder && parts.passwords}
            <p class="form-note">{t('data.import_dialog.password_from_folder', { n: summary.password_from_folder })}</p>
          {/if}
          {#if warnings.length}
            <div class="form-note warn">
              {t('data.transfer_panel.trust_warning')}
              <ul>{#each warnings as w (w)}<li>{w}</li>{/each}</ul>
            </div>
          {/if}
        </fieldset>
      {:else}
        <p class="form-note">{t('data.transfer_panel.only_structure')}</p>
      {/if}
      {#if existingCount}
        <fieldset class="parts">
          <legend>{t('data.transfer_panel.existing', { n: existingCount })}</legend>
          <label class="check"><input type="radio" name="imp-existing" value="skip" checked={existing === 'skip'} onchange={() => chooseExisting('skip')} /><span>{t('data.transfer_panel.existing_skip')}</span></label>
          <label class="check"><input type="radio" name="imp-existing" value="update" checked={existing === 'update'} onchange={() => chooseExisting('update')} /><span>{t('data.transfer_panel.existing_update')}</span></label>
        </fieldset>
      {/if}
      {@render inheritList()}
    {/if}
  {:else}
    <div class="result" role="status"><Icon name="check-circle" size={16} /> <span>{done}</span></div>
    {@render inheritList()}
  {/if}
  {#snippet footer()}
    {#if error}
      <div class="form-error" role="alert"><Icon name="alert" size={14} /> {error}</div>
    {/if}
    {#if step === 'done'}
      <button class="btn primary" type="button" onclick={onclose}>{t('common.close')}</button>
    {:else}
      <button class="btn" type="button" disabled={importing} onclick={onclose}>{t('common.cancel')}</button>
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
  .file .kind { font-size: 12px; }
  .parts { border: 1px solid var(--border); border-radius: var(--radius-control); margin: 0 0 14px; padding: 10px 12px 0; min-width: 0; }
  .parts legend { font-size: 12px; color: var(--text-muted); padding: 0 4px; }
  .parts .check { margin-bottom: 10px; }
  .state { display: flex; gap: 10px; align-items: flex-start; border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 12px; margin-bottom: 14px; font-size: 13px; }
  .warn ul, .inherit ul { margin: 4px 0 0; padding-left: 18px; }
  .inherit { font-size: 13px; margin-top: 14px; }
  .inherit ul { max-height: 140px; overflow-y: auto; overflow-wrap: anywhere; }
  .result { display: flex; gap: 8px; align-items: flex-start; font-size: 13px; }
  /* Short enter fade for notes and rows that appear after an action. */
  .state, .result, .note { animation: fade-in var(--dur) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
</style>
