<script lang="ts">
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import { api, type RemovalPlan } from './api';
  import { notify, ui } from './store.svelte';
  import { t } from './i18n/index.svelte';
  import { displayName, parentPath } from './remoteTree';

  // Changes of files on the server started from the files panel: a new folder, a new name and
  // removal. The windows stand outside the panel (it has its own stacking context, see
  // `RemoteFiles.svelte`), so the view of the session renders this component and the panel only
  // asks for a change through `onmanage`. `ondone` gets the directory whose list changed
  // and the path that is no longer there (removed or renamed).
  let { sessionId, ondone }: { sessionId: string | null; ondone: (dir: string, gone?: string) => void } = $props();

  type Ask =
    | { t: 'mkdir'; dir: string; name: string; busy: boolean; error: string }
    | { t: 'rename'; path: string; old: string; name: string; busy: boolean; error: string }
    | { t: 'remove'; path: string; scan: string; plan: RemovalPlan | null; busy: boolean; error: string };

  let ask = $state<Ask | null>(null);
  let input = $state<HTMLInputElement>();

  const lastName = (path: string) => path.slice(path.lastIndexOf('/') + 1);

  /** New folder in the directory `dir`. */
  export function newFolder(dir: string) {
    ask = { t: 'mkdir', dir, name: '', busy: false, error: '' };
  }

  /** New name for the entry `path` in the same directory. */
  export function rename(path: string) {
    const old = lastName(path);
    ask = { t: 'rename', path, old, name: old, busy: false, error: '' };
    // The name without its extension is selected, as in file managers.
    queueMicrotask(() => {
      const dot = old.lastIndexOf('.');
      input?.setSelectionRange(0, dot > 0 ? dot : old.length);
    });
  }

  /** Removal of `path`: first the server counts what would go, then the user confirms. */
  export function remove(path: string) {
    const id = sessionId;
    if (!id) return;
    const scan = crypto.randomUUID();
    ask = { t: 'remove', path, scan, plan: null, busy: true, error: '' };
    // By the scan and not by the path: a window closed and opened again must not get the result of the
    // cancelled count.
    api.remoteRemoveScan(id, path, scan).then(
      (plan) => { if (ask?.t === 'remove' && ask.scan === scan) ask = { ...ask, plan, busy: false }; },
      (e) => { if (ask?.t === 'remove' && ask.scan === scan) ask = { ...ask, busy: false, error: String(e) }; },
    );
  }

  function close() {
    // Counting before a removal can be left; a confirmed change runs to its end, so that its
    // result (also a partial removal) is shown.
    const counting = ask?.t === 'remove' && ask.busy && ask.plan === null;
    if (ask?.busy && !counting) return;
    if (ask?.t === 'remove' && counting) void api.scanCancel(ask.scan).catch(() => {});
    ask = null;
  }

  async function submit() {
    const a = ask;
    const id = sessionId;
    if (!a || a.busy) return;
    if (!id) {
      ask = { ...a, error: t('shell.upload.not_connected') };
      return;
    }
    ask = { ...a, busy: true, error: '' };
    try {
      if (a.t === 'mkdir') {
        await api.remoteMkdir(id, a.dir, a.name);
        ondone(a.dir);
      } else if (a.t === 'rename') {
        await api.remoteRename(id, a.path, a.name);
        ondone(parentPath(a.path), a.path);
      } else if (a.plan) {
        await api.remoteRemove(id, a.path, a.plan.files, a.plan.dirs);
        // The file may have been locked meanwhile: the name stays off the unlock screen.
        if (ui.phase === 'unlocked') notify(t('shell.manage.deleted', { name: displayName(a.plan.name) }));
        ondone(parentPath(a.path), a.path);
      }
      ask = null;
    } catch (e) {
      if (a.t === 'remove') {
        // Something may have gone already: the panel shows what is left, and another attempt
        // needs a new count.
        ondone(parentPath(a.path), a.path);
        ask = { ...a, plan: null, busy: false, error: String(e) };
      } else if (ask) {
        ask = { ...ask, busy: false, error: String(e) };
      }
    }
  }

  function removalText(p: RemovalPlan): string {
    switch (p.kind) {
      case 'dir': return t('shell.manage.delete_dir', { files: p.files, dirs: p.dirs });
      case 'link': return t('shell.manage.delete_link');
      case 'other': return t('shell.manage.delete_other');
      default: return t('shell.manage.delete_file');
    }
  }
</script>

{#if ask && (ask.t === 'mkdir' || ask.t === 'rename')}
  {@const a = ask}
  <Modal
    title={a.t === 'mkdir' ? t('shell.manage.new_folder_title', { dir: displayName(a.dir) }) : t('shell.manage.rename_title', { name: displayName(a.old) })}
    onclose={close} width={480}
  >
    <form id="remote-change-form" onsubmit={(e) => { e.preventDefault(); void submit(); }}>
      <div class="field">
        <label for="remote-change-name">{t('shell.manage.name')}</label>
        <input
          id="remote-change-name" type="text" class="mono" spellcheck="false" autocomplete="off" bind:this={input}
          value={a.name} disabled={a.busy} oninput={(e) => (ask = { ...a, name: e.currentTarget.value, error: '' })}
        />
      </div>
    </form>
    {#snippet footer()}
      {#if a.error}
        <div class="form-error" role="alert"><Icon name="alert" size={14} /> {a.error}</div>
      {/if}
      <button class="btn" type="button" onclick={close}>{t('common.cancel')}</button>
      <button class="btn primary" type="submit" form="remote-change-form" disabled={a.busy || !a.name || (a.t === 'rename' && a.name === a.old)}>
        {a.t === 'mkdir' ? t('shell.manage.create') : t('shell.manage.rename_do')}
      </button>
    {/snippet}
  </Modal>
{:else if ask && ask.t === 'remove'}
  {@const a = ask}
  {@const deleting = a.busy && a.plan !== null}
  <Modal title={t('shell.manage.delete_title', { name: displayName(lastName(a.path)) })} onclose={close} width={480} dismissible={!deleting}>
    {#if deleting}
      <p class="question" role="status">{t('shell.manage.deleting')}</p>
    {:else if a.plan}
      <p class="question">{removalText(a.plan)}</p>
    {:else if a.busy}
      <p class="question muted">{t('shell.manage.counting')}</p>
    {/if}
    {#snippet footer()}
      {#if a.error}
        <div class="form-error" role="alert"><Icon name="alert" size={14} /> {a.error}</div>
      {/if}
      <button class="btn" type="button" disabled={deleting} onclick={close}>{t('common.cancel')}</button>
      {#if a.error}
        <button class="btn primary" type="button" disabled={a.busy || !sessionId} onclick={() => remove(a.path)}>
          <Icon name="refresh" /> {t('shell.manage.recount')}
        </button>
      {:else}
        <button class="btn primary" type="button" disabled={a.busy || !a.plan} onclick={() => void submit()}>
          <Icon name="trash" /> {t('shell.manage.delete_do')}
        </button>
      {/if}
    {/snippet}
  </Modal>
{/if}

<style>
  .question { margin: 0; overflow-wrap: anywhere; }
</style>
