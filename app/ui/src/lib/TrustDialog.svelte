<script lang="ts">
  import { api, type TrustRequest } from './api';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import { notify } from './store.svelte';
  import { pieces, t } from './i18n/index.svelte';

  let { request, focus, ondone }: {
    request: TrustRequest;
    /** Where focus goes: to the window when the user may be typing something else (`App.svelte`). */
    focus: 'field' | 'window';
    ondone: () => void;
  } = $props();
  const changed = $derived(request.previous !== null);
  // RDP and FTPS show a TLS certificate, SSH a host key.
  const rdp = $derived(request.protocol === 'rdp' || request.protocol === 'ftp');
  // VNC servers have nothing to recognize them by: the question is about the address alone.
  const vnc = $derived(request.protocol === 'vnc');
  const text = $derived(vnc ? t('shell.trust.text_vnc') : t(`shell.trust.text_${rdp ? 'rdp' : 'ssh'}_${changed ? 'changed' : 'new'}` as const));

  // The question comes at any moment and the next one appears in the same place, so for a moment
  // after showing the window takes no answer and does not close: a double click in the previous
  // window will not approve a key without reading the fingerprint, and Escape pressed for another
  // window or session will not drop the connection.
  let ready = $state(false);
  $effect(() => {
    const t = setTimeout(() => (ready = true), 500);
    return () => clearTimeout(t);
  });

  // The answer goes once: a second click or Escape during the call must not take off the next
  // question.
  let answering = false;
  async function answer(accept: boolean, remember: boolean) {
    if (answering || !ready) return;
    answering = true;
    try {
      await api.answerTrust(request.id, accept, remember);
    } catch (e) {
      if (accept) notify(String(e), true);
    }
    ondone();
  }
</script>

<Modal title={vnc ? t('shell.trust.title_vnc') : rdp ? (changed ? t('shell.trust.title_rdp_changed') : t('shell.trust.title_rdp_new')) : changed ? t('shell.trust.title_ssh_changed') : t('shell.trust.title_ssh_new')} onclose={() => answer(false, false)} width={560} {focus}>
  <div class="head">
    <Icon name={changed ? 'alert' : 'shield'} size={28} />
    <p>
      {#each pieces(text) as part}{#if part === '{addr}'}<b>{request.host}:{request.port}</b>{:else}{part}{/if}{/each}
    </p>
  </div>
  <dl>
    <!-- Private addresses repeat between networks, so the address alone does not name the server. -->
    <dt>{t('shell.trust.host')}</dt><dd>{request.name}</dd>
    {#if request.via}<dt>{t('shell.trust.via')}</dt><dd>{request.via}</dd>{/if}
    {#if !vnc}
      <dt>{t('shell.trust.algorithm')}</dt><dd class="mono">{request.algorithm}</dd>
      <dt>{t('shell.trust.fingerprint')}</dt><dd class="mono">{request.fingerprint}</dd>
      {#if changed}<dt>{t('shell.trust.previous')}</dt><dd class="mono">{request.previous}</dd>{/if}
    {/if}
  </dl>
  {#snippet footer()}
    <!-- A changed key may be an attack, so then the safe answer stands out. -->
    <button class="btn" class:primary={changed} disabled={!ready} onclick={() => answer(false, false)}>{t('shell.trust.reject')}</button>
    <button class="btn" disabled={!ready} onclick={() => answer(true, false)}>{t('shell.trust.once')}</button>
    <button class="btn" class:primary={!changed} disabled={!ready} onclick={() => answer(true, true)}>{changed ? (rdp ? t('shell.trust.accept_new_cert') : t('shell.trust.accept_new_key')) : t('shell.trust.remember')}</button>
  {/snippet}
</Modal>

<style>
  .head, dl { animation: tr-fade var(--dur-slow) var(--ease-out); }
  .head + dl { animation-delay: 40ms; animation-fill-mode: backwards; }
  @keyframes tr-fade { from { opacity: 0; } }
  /* The buttons enable softly after the 500 ms guard period. */
  button.btn { transition: opacity var(--dur-slow) var(--ease-out), background-color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out), color var(--dur-fast) var(--ease-out); }
  .head { display: flex; gap: 16px; align-items: flex-start; }
  .head > :global(svg) { flex: none; }
  .head p { margin: 0 0 16px; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 8px 16px; margin: 0; }
  dt { color: var(--text-muted); font-size: 13px; }
  dd { margin: 0; word-break: break-all; }
</style>
