<script lang="ts">
  import { api } from '../api';
  import Icon from '../Icon.svelte';
  import { groupSecret, looksLikeCode } from '../mfa';
  import { t } from '../i18n/index.svelte';
  import { notify, refresh, ui } from '../store.svelte';

  const enabled = $derived(ui.doc?.mfa.totp ?? false);
  const recoveryLeft = $derived(ui.doc?.mfa.recovery_left ?? 0);

  // Data of a started enabling: the secret to copy by hand and the address to paste into the app.
  let setup = $state<{ secret: string; uri: string } | null>(null);
  // Backup codes shown once, right after enabling.
  let recovery = $state<string[] | null>(null);
  let code = $state('');

  /** Backup codes are on the screen: they cannot be shown again. */
  export function codesShown(): boolean {
    return recovery !== null;
  }
  /** Turning the codes on is started and not confirmed: the secret in the app gives nothing yet. */
  export function setupPending(): boolean {
    return setup !== null;
  }
  let error = $state('');
  let busy = $state(false);

  async function run(action: () => Promise<void>) {
    busy = true;
    error = '';
    try {
      await action();
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  const begin = () => run(async () => {
    recovery = null;
    code = '';
    setup = await api.totpBegin();
  });

  const enable = () => run(async () => {
    recovery = await api.totpEnable(code);
    setup = null;
    code = '';
    await refresh();
    notify(t('settings.mfa.enabled_notice'));
  });

  const disable = () => run(async () => {
    await api.totpDisable(code);
    code = '';
    recovery = null;
    await refresh();
    notify(t('settings.mfa.disabled_notice'));
  });

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
      notify(t('settings.mfa.copied', { what }));
    } catch {
      notify(t('settings.mfa.copy_failed', { what }), true);
    }
  }

  /** Enter in the code field must not submit the form of the whole settings. */
  const onEnter = (action: () => void) => (e: KeyboardEvent) => {
    if (e.key === 'Enter') { e.preventDefault(); if (!busy && looksLikeCode(code)) action(); }
  };
</script>

<h3 class="section-title">{t('settings.mfa.title')}</h3>
<p class="form-note">{t('settings.mfa.intro')}</p>

{#if recovery}
  <div class="state" role="status">
    <Icon name="alert" size={20} />
    <div>
      <p>{t('settings.mfa.recovery_warning')}</p>
      <ul class="codes mono">{#each recovery as c (c)}<li>{c}</li>{/each}</ul>
      <div class="actions">
        <button type="button" class="btn compact" onclick={() => copy(recovery!.join('\n'), t('settings.mfa.what_recovery'))}><Icon name="copy" size={14} /> {t('settings.mfa.copy_codes')}</button>
        <button type="button" class="btn compact" onclick={() => (recovery = null)}>{t('settings.mfa.saved_hide')}</button>
      </div>
    </div>
  </div>
{/if}

{#if enabled}
  <p class="status"><Icon name="shield-check" size={14} /> {t('settings.mfa.status_on', { n: recoveryLeft })}</p>
  <div class="field">
    <label for="mfa-off">{t('settings.mfa.disable_label')}</label>
    <div class="row">
      <input id="mfa-off" type="text" class="mono" inputmode="numeric" autocomplete="off" bind:value={code} onkeydown={onEnter(disable)} />
      <button type="button" class="btn" disabled={busy || !looksLikeCode(code)} onclick={disable}>{t('settings.mfa.disable')}</button>
    </div>
  </div>
{:else if setup}
  <div class="field">
    <span class="label">{t('settings.mfa.step1')}</span>
    <div class="row">
      <span class="secret mono">{groupSecret(setup.secret)}</span>
      <button type="button" class="btn compact" onclick={() => copy(setup!.secret, t('settings.mfa.what_secret'))}><Icon name="copy" size={14} /> {t('settings.mfa.copy')}</button>
    </div>
    <span class="hint muted">{t('settings.mfa.uri_hint')}</span>
    <div class="actions">
      <button type="button" class="btn compact" onclick={() => copy(setup!.uri, t('settings.mfa.what_uri'))}><Icon name="link" size={14} /> {t('settings.mfa.copy_uri')}</button>
    </div>
  </div>
  <div class="field">
    <label for="mfa-on">{t('settings.mfa.step2')}</label>
    <div class="row">
      <input id="mfa-on" type="text" class="mono" inputmode="numeric" autocomplete="off" bind:value={code} onkeydown={onEnter(enable)} />
      <button type="button" class="btn primary" disabled={busy || !looksLikeCode(code)} onclick={enable}>{t('settings.mfa.confirm')}</button>
      <button type="button" class="btn" disabled={busy} onclick={() => { setup = null; code = ''; error = ''; }}>{t('common.cancel')}</button>
    </div>
  </div>
{:else}
  <div class="actions">
    <button type="button" class="btn" disabled={busy} onclick={begin}><Icon name="shield" size={14} /> {t('settings.mfa.enable')}</button>
  </div>
{/if}
{#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> <span>{error}</span></div>{/if}

<style>
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .row input { flex: 1; min-width: 120px; }
  .label { font-size: 13px; }
  .secret { font-size: 14px; letter-spacing: 0.04em; user-select: text; overflow-wrap: anywhere; border: 1px solid var(--border); border-radius: var(--radius-control); padding: 6px 10px; }
  .status { display: flex; gap: 6px; align-items: center; font-size: 13px; margin: 0 0 12px; }
  .state { display: flex; gap: 10px; align-items: flex-start; border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 12px; margin-bottom: 14px; font-size: 13px; }
  .state p { margin: 0 0 8px; }
  .codes { list-style: none; margin: 0 0 10px; padding: 0; display: grid; grid-template-columns: repeat(2, max-content); gap: 4px 24px; user-select: text; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 8px; }
  .error { margin-top: 12px; font-size: 13px; display: flex; gap: 6px; align-items: flex-start; overflow-wrap: anywhere; }
  /* Short enter fade for notes and rows that appear after an action. */
  .status, .state, .error, .secret { animation: fade-in var(--dur) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
</style>
