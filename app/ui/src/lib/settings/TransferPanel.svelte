<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type Id } from '../api';
  import Icon from '../Icon.svelte';
  import PathPickButton from '../PathPickButton.svelte';
  import { inFolder } from '../pathPick';
  import ImportDialog from './ImportDialog.svelte';
  import { t } from '../i18n/index.svelte';
  import { isWindows } from '../platform';
  import { notify, refresh, ui } from '../store.svelte';
  import {
    MAX_IMPORT_FILE, PARTS, defaultParts, exportPasswordError, exportText, folderChoices, importFormat, inheritedAbove,
    type ImportFormat, type Parts,
  } from '../transfer';

  /** Folder chosen from the hosts tree menu; without it the export covers the whole list. */
  let { folder = null }: { folder?: Id | null } = $props();

  // ---------- export ----------
  // svelte-ignore state_referenced_locally
  let scope = $state<string>(folder ?? '');
  let exportParts = $state<Parts>(defaultParts());
  let exportPw = $state('');
  let exportPw2 = $state('');
  let path = $state('');
  let exportError = $state('');
  let exportDone = $state('');
  let exporting = $state(false);

  const choices = $derived(folderChoices(ui.doc?.folders ?? []));
  /** Labels of the data the hosts of the chosen folder take from the folders above it. */
  const missing = $derived.by(() => {
    const above = inheritedAbove(ui.doc?.folders ?? [], scope || null, exportParts);
    return PARTS.filter((p) => above.includes(p.id)).map((p) => p.label);
  });
  const leaksSecrets = $derived(exportParts.passwords || exportParts.ssh_keys);

  onMount(() => {
    api.exportDefaultPath().then((p) => { if (!path) path = p; }).catch(() => {});
  });

  async function doExport() {
    exportError = '';
    exportDone = '';
    const bad = exportPasswordError(exportPw, exportPw2);
    if (bad) { exportError = bad; return; }
    if (!path.trim()) { exportError = t('data.transfer_panel.path_required'); return; }
    exporting = true;
    try {
      const done = await api.exportHosts(path, exportPw, $state.snapshot(exportParts), scope || null);
      exportDone = t('data.transfer_panel.export_done', { text: exportText(done), path: done.path });
      exportPw = exportPw2 = '';
      notify(t('data.transfer_panel.export_notify'));
    } catch (e) {
      exportError = String(e);
    } finally {
      exporting = false;
    }
  }

  // ---------- import ----------
  // After a file is chosen a separate window (`ImportDialog`) leads the import: password, preview,
  // result.
  let picker = $state<HTMLInputElement>();
  let importFile = $state<{ name: string; data: Uint8Array; format: ImportFormat } | null>(null);
  let importError = $state('');

  async function pick(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    importError = '';
    if (file.size > MAX_IMPORT_FILE) {
      importError = t('data.transfer_panel.file_too_large');
      return;
    }
    try {
      // Encrypted bytes of the file; only the backend decrypts the contents.
      const data = new Uint8Array(await file.arrayBuffer());
      importFile = { name: file.name, data, format: importFormat(file.name, data) };
    } catch (err) {
      importError = t('data.transfer_panel.file_unreadable', { error: String(err) });
    }
  }

  /** Enter in the field must not submit the form of the whole settings. */
  const onEnter = (action: () => void) => (e: KeyboardEvent) => {
    if (e.key === 'Enter') { e.preventDefault(); action(); }
  };
</script>

<p class="form-note">{t('data.panel.immediate_note')}</p>
<p class="muted note">
  {t('data.transfer_panel.intro')}
</p>

<h3 class="section-title first">{t('data.transfer_panel.export')}</h3>
<div class="field">
  <label for="tr-scope">{t('data.transfer_panel.scope')}</label>
  <select id="tr-scope" bind:value={scope}>
    <option value="">{t('data.transfer_panel.scope_all')}</option>
    {#each choices as c (c.id)}<option value={c.id}>{t('data.transfer_panel.scope_folder', { label: c.label })}</option>{/each}
  </select>
</div>
<fieldset class="parts">
  <legend>{t('data.transfer_panel.export_parts')}</legend>
  {#each PARTS as p (p.id)}
    <label class="check"><input type="checkbox" bind:checked={exportParts[p.id]} /><span>{p.label}</span></label>
  {/each}
</fieldset>
{#if missing.length}
  <div class="form-note missing" role="status">
    {t('data.transfer_panel.inherited_missing')}
    <ul>{#each missing as m (m)}<li>{m}</li>{/each}</ul>
  </div>
{/if}
{#if leaksSecrets}
  <div class="state" role="status">
    <Icon name="alert" size={20} />
    <span>{t('data.transfer_panel.leak_warning')}</span>
  </div>
{/if}
<div class="two">
  <div class="field">
    <label for="tr-pw">{t('data.transfer_panel.file_password')}</label>
    <input id="tr-pw" type="password" bind:value={exportPw} autocomplete="new-password" onkeydown={onEnter(doExport)} />
  </div>
  <div class="field">
    <label for="tr-pw2">{t('data.transfer_panel.file_password_repeat')}</label>
    <input id="tr-pw2" type="password" bind:value={exportPw2} autocomplete="new-password" onkeydown={onEnter(doExport)} />
  </div>
</div>
<div class="field">
  <label for="tr-path">{t('data.transfer_panel.export_file')}</label>
  <div class="row">
    <input id="tr-path" type="text" class="mono" bind:value={path} placeholder={t(isWindows() ? 'data.transfer_panel.export_path_placeholder_win' : 'data.transfer_panel.export_path_placeholder')} onkeydown={onEnter(doExport)} />
    <!-- The window picks the folder and the file name stays from the field: export does not overwrite
         existing files. -->
    <PathPickButton kind="folder" title={t('data.transfer_panel.export_file')} current={path} onpick={(p) => (path = inFolder(p, path, 'hosts.mrmx'))} disabled={exporting} />
  </div>
  <span class="hint muted">{t('data.transfer_panel.export_path_hint')}</span>
</div>
<div class="actions">
  <button type="button" class="btn primary" disabled={exporting} onclick={doExport}><Icon name="upload" /> {t('data.transfer_panel.export_button')}</button>
</div>
{#if exportDone}<div class="result" role="status"><Icon name="check-circle" size={14} /> <span>{exportDone}</span></div>{/if}
{#if exportError}<div class="error" role="alert"><Icon name="alert" size={14} /> <span>{exportError}</span></div>{/if}

<h3 class="section-title">{t('data.transfer_panel.import')}</h3>
<div class="field">
  <span class="label">{t('data.transfer_panel.import_file')}</span>
  <div class="row">
    <button id="tr-file" type="button" class="btn" onclick={() => picker?.click()}><Icon name="download" /> {t('data.import_dialog.open')}</button>
  </div>
  <!-- No filter: an OpenSSH configuration has no extension (`~/.ssh/config`); the kind of file is
     recognized from its content. -->
  <input bind:this={picker} type="file" hidden onchange={pick} />
  <span class="hint muted">{t('data.transfer_panel.import_hint')}</span>
</div>
{#if importError}<div class="error" role="alert"><Icon name="alert" size={14} /> <span>{importError}</span></div>{/if}
{#if importFile}
  <ImportDialog name={importFile.name} data={importFile.data} format={importFile.format} onclose={() => (importFile = null)} />
{/if}

<style>
  .note { font-size: 12px; margin: 0 0 16px; }
  .section-title.first { margin-top: 0; }
  .two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .row { display: flex; gap: 8px; align-items: center; }
  .parts { border: 1px solid var(--border); border-radius: var(--radius-control); margin: 0 0 14px; padding: 10px 12px 0; min-width: 0; }
  .parts legend { font-size: 12px; color: var(--text-muted); padding: 0 4px; }
  .parts .check { margin-bottom: 10px; }
  .state { display: flex; gap: 10px; align-items: flex-start; border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 12px; margin-bottom: 14px; font-size: 13px; }
  .missing ul { margin: 4px 0 0; padding-left: 18px; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; }
  .result, .error { margin-top: 12px; font-size: 13px; display: flex; gap: 6px; align-items: flex-start; overflow-wrap: anywhere; }
  .result :global(svg), .error :global(svg) { flex: none; margin-top: 2px; }
  @media (max-width: 700px) { .two { grid-template-columns: 1fr; } }
  /* Short enter fade for notes and rows that appear after an action. */
  .state, .result, .error { animation: fade-in var(--dur) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
</style>
