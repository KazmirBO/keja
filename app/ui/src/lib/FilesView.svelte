<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { api, connectFtp, connectSsh, type Id } from './api';
  import { cancelPasswordPrompts, focusPane, host as hostById, modalOpen, needsKeyPassphrase, needsPassword, onSessionsEnded, reconnect, registerTerminalActions, requestCloseTabs, requestPassword, setTabLive, ui } from './store.svelte';
  import Icon from './Icon.svelte';
  import UploadFiles from './UploadFiles.svelte';
  import RemoteFiles from './RemoteFiles.svelte';
  import DownloadFiles from './DownloadFiles.svelte';
  import RemoteChange from './RemoteChange.svelte';
  import { releaseFocusInside } from './focus';
  import { t } from './i18n/index.svelte';
  import { inherited } from './tree';

  // Files tab of an SSH host: the same connection as a terminal tab, but without a shell, only the
  // files panel over SFTP (browsing, uploading, downloading, new folder, rename, delete). It also
  // works with accounts limited to SFTP (`ForceCommand internal-sftp`), which refuse a shell. The
  // backend sends no data, only `closed` when the connection ends. An FTP host (`ftp`) opens only
  // this tab, over FTPS or plain FTP. `visible`, `active` and `place` as in `Terminal.svelte`.
  let { tabId, hostId, ftp = false, visible, active, place = '' }: { tabId: string; hostId: Id; ftp?: boolean; visible: boolean; active: boolean; place?: string } = $props();

  let wrap: HTMLDivElement;
  let status = $state<'connecting' | 'connected' | 'closed' | 'error'>('connecting');
  let message = $state('');
  onSessionsEnded(() => {
    if (status !== 'connected') return;
    status = 'closed';
    message = t('shell.session.closed');
  });
  let sessionId = $state<string | null>(null);
  let uploader = $state<ReturnType<typeof UploadFiles>>();
  let downloader = $state<ReturnType<typeof DownloadFiles>>();
  let changer = $state<ReturnType<typeof RemoteChange>>();
  let files = $state<ReturnType<typeof RemoteFiles>>();
  const hostName = $derived(hostById(hostId)?.name ?? '');
  /** Plain FTP, also inherited: the panel says that nothing is encrypted. */
  const plain = $derived.by(() => {
    const h = hostById(hostId);
    return ftp && !!h && !!(h.fields.ftp_plain ?? inherited(ui.doc?.folders ?? [], h.folder, 'ftp_plain')?.value);
  });
  const live = $derived(status === 'connected' ? sessionId : null);

  // Pane focus lost: the view gives up DOM focus (see `Terminal.svelte`).
  $effect(() => {
    if (!active) untrack(() => !modalOpen() && releaseFocusInside(wrap, document.activeElement as HTMLElement | null));
  });

  // A click on the active tab and the `leave_session` action bring focus here.
  let focusSeen = untrack(() => ui.sessionFocus);
  $effect(() => {
    if (ui.sessionFocus === focusSeen) return;
    focusSeen = ui.sessionFocus;
    if (active) untrack(() => !modalOpen() && files?.focusTree());
  });

  function manage(action: 'mkdir' | 'rename' | 'remove', path: string) {
    if (action === 'mkdir') changer?.newFolder(path);
    else if (action === 'rename') changer?.rename(path);
    else changer?.remove(path);
  }

  onMount(() => {
    let disposed = false;
    // Closing the tab while it connects ends the attempt in the backend as well.
    const connecting = crypto.randomUUID();
    const unregisterActions = registerTerminalActions(tabId, {
      pickUpload: () => uploader?.pick(),
      toggleFiles: () => {},
      find: () => {},
    });
    const h = hostById(hostId);

    const onClosed = () => {
      if (disposed || status === 'closed') return;
      status = 'closed';
      setTabLive(tabId, false);
      message = t('shell.session.closed');
    };
    const attemptFtp = (password: string | null): Promise<string> =>
      connectFtp(hostId, password, connecting, onClosed).catch(async (e) => {
        const reason = needsPassword(e);
        // A view closed in the meantime must not ask about anything.
        if (disposed || reason === null || password !== null) throw e;
        const pw = await requestPassword(t('shell.session.subject_host', { name: h?.name ?? '' }).trim(), reason, tabId);
        if (pw === null || disposed) throw t('shell.session.cancelled');
        return attemptFtp(pw);
      });
    const attempt = (password: string | null, keyPassphrase: string | null): Promise<string> =>
      ftp ? attemptFtp(password) : connectSsh(
        hostId, 80, 24, password, keyPassphrase, connecting,
        // A files session sends no data; the call only keeps the flow counter happy.
        (_bytes, done) => done(),
        onClosed,
        false, true,
      ).catch(async (e) => {
        if (disposed) throw e;
        const keyReason = needsKeyPassphrase(e);
        if (keyReason !== null) {
          const kp = await requestPassword(t('shell.session.subject_key', { name: h?.name ?? t('shell.session.host_word') }), keyReason, tabId);
          if (kp === null || disposed) throw t('shell.session.cancelled');
          return attempt(password, kp);
        }
        const reason = needsPassword(e);
        if (reason === null || password !== null) throw e;
        const pw = await requestPassword(t('shell.session.subject_host', { name: h?.name ?? '' }).trim(), reason, tabId);
        if (pw === null || disposed) throw t('shell.session.cancelled');
        return attempt(pw, keyPassphrase);
      });

    attempt(null, null)
      .then((id) => {
        if (disposed) {
          void api.sshClose(id);
          return;
        }
        sessionId = id;
        if (status === 'connecting') status = 'connected';
        setTabLive(tabId, status === 'connected');
      })
      .catch((e) => {
        // A late error of an abandoned attempt must not mark the new connection as closed.
        if (disposed) return;
        status = 'error';
        setTabLive(tabId, false);
        message = String(e);
      });

    return () => {
      disposed = true;
      unregisterActions();
      cancelPasswordPrompts(tabId);
      if (sessionId) void api.sshClose(sessionId);
      else void api.cancelConnect(connecting).catch(() => {});
    };
  });
</script>

<!-- A click or focus in a split pane moves focus to it (`focusPane` does nothing without a split). -->
<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="wrap" class:hidden={!visible} style={place} bind:this={wrap}
  onpointerdowncapture={() => focusPane(tabId)} onfocusin={() => visible && focusPane(tabId)}>
  {#if status === 'connected'}
    <RemoteFiles
      bind:this={files} sessionId={live} cwdHint={null} terminal={false} {plain}
      onupload={(f, dir) => uploader?.start(f, dir)} onpick={(dir) => uploader?.pick(dir)}
      ondownload={(path) => downloader?.start(path)} onmanage={manage}
    />
  {/if}
  <RemoteChange bind:this={changer} sessionId={live} ondone={(dir, gone) => { if (gone) files?.forget(gone); files?.refresh(dir); }} />
  <div class="transfers">
    <DownloadFiles bind:this={downloader} sessionId={live} {hostName} />
    <UploadFiles bind:this={uploader} sessionId={live} {hostId} {hostName} transport={ftp ? (plain ? 'ftp' : 'ftps') : 'sftp'} ondone={(dir) => files?.refresh(dir)} />
  </div>
  {#if status !== 'connected'}
    <div class="overlay" role="status">
      <div class="card">
        {#if status === 'connecting'}
          <Icon name="plug" size={28} />
          <p>{t('shell.session.connecting')}</p>
        {:else}
          <Icon name={status === 'error' ? 'alert' : 'link-off'} size={28} />
          <p>{message}</p>
          <div class="actions">
            <button class="btn primary" onclick={() => reconnect(tabId)}><Icon name="refresh" /> {t('shell.reconnect')}</button>
            <button class="btn" onclick={() => requestCloseTabs([tabId])}>{t('shell.close_tab')}</button>
          </div>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  /* As in `Terminal.svelte`: no stacking context, so that modal windows are not trapped. */
  .wrap { position: absolute; inset: 0; background: var(--panel); overflow: hidden; }
  .wrap.hidden { visibility: hidden; pointer-events: none; }
  /* The transfers container must not have a `z-index` (see `Terminal.svelte`); above the panel it
     stands by order in the document. */
  .transfers { position: absolute; right: 16px; bottom: 64px; display: flex; flex-direction: column; align-items: flex-end; gap: 8px; max-width: calc(100% - 32px); pointer-events: none; }
  .transfers > :global(*) { pointer-events: auto; }
  .overlay { position: absolute; inset: 0; display: grid; place-items: center; background: var(--panel); animation: fade-in var(--dur-slow) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
  .card { display: flex; flex-direction: column; align-items: center; gap: 12px; max-width: min(460px, calc(100% - 66px)); text-align: center; padding: 24px; border: 1px solid var(--border-strong); border-radius: var(--radius-window); animation: card-in var(--dur-slow) var(--ease-out); }
  @keyframes card-in { from { opacity: 0; transform: translateY(6px); } }
  .card p { margin: 0; overflow-wrap: anywhere; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: center; }
</style>
