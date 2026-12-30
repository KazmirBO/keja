<script lang="ts">
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import type { PasswordPrompt } from './store.svelte';
  import { t } from './i18n/index.svelte';

  // The window is created anew for every prompt (`{#key}` in `App.svelte`), so the field starts empty
  // and the password does not go to the wrong address.
  let { prompt, focus }: { prompt: PasswordPrompt; focus: 'field' | 'window' } = $props();
  let password = $state('');
  let show = $state(false);

  function submit(e: Event) {
    e.preventDefault();
    prompt.resolve(password);
    password = '';
  }
  // A window that opened by itself while the user was typing does not close for a moment: Escape
  // pressed for another window or session must not drop the connection.
  let ready = $state(false);
  $effect(() => {
    const timer = setTimeout(() => (ready = true), focus === 'window' ? 500 : 0);
    return () => clearTimeout(timer);
  });

  function cancel() {
    if (!ready) return;
    prompt.resolve(null);
    password = '';
  }
</script>

<Modal title={t('shell.password.title', { subject: prompt.title })} onclose={cancel} width={460} {focus}>
  <form id="pw-prompt" onsubmit={submit}>
    <p class="muted reason">{prompt.reason}</p>
    <div class="field">
      <label for="pp-pw">{t('shell.password.label')}</label>
      <div class="row">
        <input id="pp-pw" type={show ? 'text' : 'password'} bind:value={password} autocomplete="off" />
        <button type="button" class="icon-btn" aria-label={show ? t('common.hide_password') : t('common.show_password')} onclick={() => (show = !show)}>
          <Icon name={show ? 'eye-off' : 'eye'} />
        </button>
      </div>
    </div>
  </form>
  {#snippet footer()}
    <button class="btn" type="button" onclick={cancel}>{t('common.cancel')}</button>
    <button class="btn primary" type="submit" form="pw-prompt" disabled={!password}>{t('shell.connect')}</button>
  {/snippet}
</Modal>

<style>
  form { animation: pp-fade var(--dur) var(--ease-out); }
  @keyframes pp-fade { from { opacity: 0; } }
  .reason { margin: 0 0 16px; font-size: 13px; }
  .row { display: flex; gap: 8px; align-items: center; }
</style>
