<script lang="ts">
  import { tick } from 'svelte';
  import { api, emptyFields, type FieldsIo, type Forward, type HostView, type Id, type Protocol } from './api';
  import FieldsForm from './FieldsForm.svelte';
  import ForwardsForm from './ForwardsForm.svelte';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import Tabs from './Tabs.svelte';
  import { t } from './i18n/index.svelte';
  import { keyImportError, refresh, ui } from './store.svelte';
  import { errorTab, formContents, numberFieldError, TAB_LABELS, visibleTabs, type HostTab } from './hostTabs';
  import { folderChoices } from './transfer';

  export interface Prefill { protocol: Protocol; address: string; port: number | null; username: string | null; domain: string | null }
  let { host, copy = null, defaultFolder = null, prefill = null, onclose }: {
    host: HostView | null;
    /** A new host as a copy of an existing one: the form starts from its data, and the stored
     *  password and key are copied by the backend (`copy_from`), because the interface does not
     *  know their contents. */
    copy?: HostView | null;
    defaultFolder?: Id | null; prefill?: Prefill | null; onclose: () => void;
  } = $props();
  // svelte-ignore state_referenced_locally
  const source = host ?? copy;

  // The dialog is created anew at every opening, so the initial values are intended.
  // svelte-ignore state_referenced_locally
  let name = $state(host?.name ?? (copy ? t('hosts.host.copy_name', { name: copy.name }) : prefill?.address ?? ''));
  // svelte-ignore state_referenced_locally
  let address = $state(source?.address ?? prefill?.address ?? '');
  // svelte-ignore state_referenced_locally
  let protocol = $state<Protocol>(source?.protocol ?? prefill?.protocol ?? 'ssh');
  // svelte-ignore state_referenced_locally
  let folder = $state<Id | null>(source ? source.folder : defaultFolder);
  // svelte-ignore state_referenced_locally
  let notes = $state(source?.notes ?? '');
  // svelte-ignore state_referenced_locally
  let fields = $state<FieldsIo>(
    source
      ? { ...source.fields, password: '', clear_password: false, ssh_key: '', ssh_key_passphrase: '', clear_ssh_key: false }
      : { ...emptyFields(), port: prefill?.port ?? null, username: prefill?.username ?? null, domain: prefill?.domain ?? null, password: '', ssh_key: '', ssh_key_passphrase: '', clear_ssh_key: false },
  );
  // svelte-ignore state_referenced_locally
  let forwards = $state<Forward[]>((source?.forwards ?? []).map((f) => ({ ...f })));
  // svelte-ignore state_referenced_locally
  let error = $state('');
  // svelte-ignore state_referenced_locally
  let busy = $state(false);
  let keyPassphraseNeeded = $state(false);
  // svelte-ignore state_referenced_locally
  let touched = $state(false);

  let tab = $state<string>('general');
  /** Tab in which the error of the last save attempt is. */
  let badTab = $state<HostTab | null>(null);
  const tabItems = $derived(
    visibleTabs(protocol).map((id) => ({ id, label: TAB_LABELS[id], invalid: id === badTab })),
  );
  function flag(target: HostTab | null) {
    badTab = target;
    if (target) tab = target;
  }

  /** Everything the form holds; closing the window with changes asks first. */
  const contents = () => formContents([name, address, protocol, folder, notes, fields, forwards]);
  const opened = contents();
  const guard = () => (contents() === opened ? null : t('hosts.host.discard'));

  const folders = $derived(ui.doc?.folders ?? []);
  const hosts = $derived(ui.doc?.hosts ?? []);
  const nameInvalid = $derived(touched && !name.trim());
  const addressInvalid = $derived(touched && !address.trim());

  async function save(e: Event) {
    e.preventDefault();
    touched = true;
    badTab = null;
    error = '';
    if (!name.trim() || !address.trim()) {
      error = t('hosts.host.required_error');
      flag('general');
      return;
    }
    const bad = numberFieldError((e.currentTarget as HTMLFormElement).querySelectorAll<HTMLInputElement>('input[type=number]'));
    if (bad) {
      error = bad.message;
      flag(bad.tab);
      void tick().then(() => bad.field.focus());
      return;
    }
    busy = true;
    try {
      const saved = await api.saveHost({ id: host?.id ?? null, name, address, protocol, folder, notes, fields, copy_from: host ? null : copy?.id ?? null, forwards: $state.snapshot(forwards) });
      await refresh();
      // A new host in a collapsed folder would stay out of sight, as if it had not been saved.
      if (!host) ui.reveal = saved;
      onclose();
    } catch (err) {
      const k = keyImportError(err);
      if (k) {
        error = k.message;
        if (k.needsPassphrase) keyPassphraseNeeded = true;
        flag('login');
      } else {
        error = String(err);
        flag(errorTab(error));
      }
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={host ? t('hosts.host.title_edit') : copy ? t('hosts.host.title_copy') : prefill ? t('hosts.host.title_link') : t('hosts.host.title_new')} {onclose} {guard} width={600} height={620} flush>
  <form id="host-form" class="form-fill" novalidate onsubmit={save}>
    <Tabs label={t('hosts.host.tabs_label')} idPrefix="host" items={tabItems} bind:selected={tab}>
      {#snippet panel(id)}
        {#if id === 'general'}
          {#if prefill}
            <p class="muted link-note"><Icon name="link" size={14} /> {t('hosts.host.link_note')}</p>
          {:else if copy && !host}
            <p class="muted link-note"><Icon name="host" size={14} /> {t('hosts.host.copy_note', { name: copy.name })}</p>
          {/if}
          <div class="field">
            <label for="h-name">{t('common.name')}</label>
            <input id="h-name" type="text" bind:value={name} class:invalid={nameInvalid} />
            {#if nameInvalid}<span class="error"><Icon name="alert" size={12} /> {t('hosts.host.name_required')}</span>{/if}
          </div>
          <div class="field">
            <label for="h-addr">{t('hosts.host.address')}</label>
            <input id="h-addr" type="text" bind:value={address} class:invalid={addressInvalid} placeholder={t('hosts.host.address_placeholder')} />
            {#if addressInvalid}<span class="error"><Icon name="alert" size={12} /> {t('hosts.host.address_required')}</span>{/if}
          </div>
          <div class="two">
            <div class="field">
              <label for="h-proto">{t('hosts.host.protocol')}</label>
              <select id="h-proto" bind:value={protocol}>
                <option value="ssh">SSH</option>
                <option value="rdp">RDP</option>
                <option value="ftp">FTP</option>
                <option value="vnc">VNC</option>
              </select>
            </div>
            <div class="field">
              <label for="h-folder">{t('hosts.host.folder')}</label>
              <select id="h-folder" bind:value={folder}>
                <option value={null}>{t('hosts.host.root')}</option>
                {#each folderChoices(folders) as f (f.id)}<option value={f.id}>{f.label}</option>{/each}
              </select>
            </div>
          </div>
          <div class="field">
            <label for="h-notes">{t('hosts.host.notes')}</label>
            <textarea id="h-notes" bind:value={notes}></textarea>
          </div>
        {:else if id === 'login'}
          <FieldsForm section="login" bind:fields bind:keyPassphraseNeeded {folders} {hosts} startFolder={folder} {protocol} selfId={host?.id ?? null} />
        {:else if id === 'forwards'}
          <ForwardsForm bind:forwards />
        {:else if id === 'connection' || id === 'terminal' || id === 'redirects'}
          <FieldsForm section={id} bind:fields {folders} {hosts} startFolder={folder} {protocol} selfId={host?.id ?? null} />
        {/if}
      {/snippet}
    </Tabs>
  </form>
  {#snippet footer()}
    {#if error}<div class="form-error error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
    <button class="btn" type="button" onclick={onclose}>{t('common.cancel')}</button>
    <button class="btn primary" type="submit" form="host-form" disabled={busy}>{t('common.save')}</button>
  {/snippet}
</Modal>

<style>
  @keyframes fade-in { from { opacity: 0; } }
  .error { animation: fade-in var(--dur) var(--ease-out); }
  .link-note { font-size: 12px; margin: 0 0 14px; display: flex; gap: 6px; align-items: flex-start; }
  .two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
</style>
