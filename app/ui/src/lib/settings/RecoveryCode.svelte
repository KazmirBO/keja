<script lang="ts">
  // Recovery code of a file with security keys: creating it (shown once, saved after the last group
  // is typed), removing it and removing lost keys with it.
  import { api, type KeyStatus } from '../api';
  import Icon from '../Icon.svelte';
  import { onDestroy } from 'svelte';
  import { expiredCode, looksLikeCodeGroup } from '../mfa';
  import { t } from '../i18n/index.svelte';
  import { notify, offerOldCopies } from '../store.svelte';

  let { status, blocked, dropped, removable, onchange, onremove }: {
    status: KeyStatus;
    /** An operation on the keys is in progress. */
    blocked: boolean;
    /** The code has just ended together with a removed key. */
    dropped: boolean;
    /** Whether a key can be used now (the removal needs all of them). */
    removable: boolean;
    onchange: (status: KeyStatus) => void;
    onremove: () => void;
  } = $props();

  // The code on the screen, not yet saved in the file.
  let shown = $state<string | null>(null);
  let group = $state('');
  let lostCode = $state('');
  let error = $state('');
  let busy = $state(false);

  /** A code is on the screen and does not work yet. */
  export function codeShown(): boolean {
    return shown !== null;
  }

  /** Hides a code that will not be confirmed; the backend forgets it too. */
  function drop() {
    if (shown === null) return;
    shown = null;
    group = '';
    void api.recoveryCancel().catch(() => {});
  }
  onDestroy(drop);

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

  const create = () => run(async () => {
    group = '';
    shown = await api.recoveryBegin();
  });

  const confirm = () => run(async () => {
    let next: KeyStatus;
    try {
      next = await api.recoveryConfirm(group);
    } catch (e) {
      const expired = expiredCode(e);
      if (expired === null) throw e;
      // The code on the screen is dead: the section goes back to the button that creates a new one.
      drop();
      throw expired;
    }
    shown = null;
    group = '';
    onchange(next);
    notify(t('settings.recovery.added'));
  });

  const reset = () => run(async () => {
    const next = await api.recoveryResetKeys(lostCode);
    lostCode = '';
    onchange(next);
    notify(t('settings.recovery.reset_done'));
    void offerOldCopies();
  });

  async function copy() {
    const what = t('settings.recovery.what');
    try {
      await navigator.clipboard.writeText(shown!);
      notify(t('settings.mfa.copied', { what }));
    } catch {
      notify(t('settings.mfa.copy_failed', { what }), true);
    }
  }

  /** Enter in the fields of this section must not submit the form of the whole settings. */
  const onEnter = (action: () => void, allowed: () => boolean) => (e: KeyboardEvent) => {
    if (e.key === 'Enter') { e.preventDefault(); if (!busy && !blocked && allowed()) action(); }
  };
</script>

<h4 class="section-title">{t('settings.recovery.title')}</h4>
<p class="form-note">{t('settings.recovery.intro')}</p>

{#if status.recovery}
  <p class="status"><Icon name="shield-check" size={14} /> {t('settings.recovery.status_on')}</p>
  {#if status.available}
    <div class="actions">
      <button type="button" class="btn compact" disabled={busy || blocked || !removable} onclick={onremove}>
        <Icon name="trash" size={14} /> {t('settings.recovery.remove')}
      </button>
      <span class="note muted">{t('settings.recovery.remove_hint')}</span>
    </div>
  {/if}
  <div class="field">
    <label for="recovery-lost">{t('settings.recovery.reset_label')}</label>
    <div class="row">
      <input id="recovery-lost" type="text" class="mono" autocomplete="off" spellcheck="false" bind:value={lostCode}
        onkeydown={onEnter(reset, () => !!lostCode.trim())} />
      <button type="button" class="btn" disabled={busy || blocked || !lostCode.trim()} onclick={reset}>{t('settings.recovery.reset')}</button>
    </div>
    <span class="hint muted">{status.available ? t('settings.recovery.reset_hint') : t('settings.recovery.reset_hint_no_keys')}</span>
  </div>
{:else if shown}
  <div class="state" role="status">
    <Icon name="alert" size={20} />
    <div>
      <p>{t('settings.recovery.write_down')}</p>
      <p class="code mono">{shown}</p>
      <button type="button" class="btn compact" onclick={copy}><Icon name="copy" size={14} /> {t('common.copy')}</button>
    </div>
  </div>
  <div class="field">
    <label for="recovery-group">{t('settings.recovery.confirm_label')}</label>
    <div class="row">
      <input id="recovery-group" type="text" class="mono" maxlength="8" autocomplete="off" spellcheck="false" bind:value={group}
        onkeydown={onEnter(confirm, () => looksLikeCodeGroup(group))} />
      <button type="button" class="btn primary" disabled={busy || blocked || !looksLikeCodeGroup(group)} onclick={confirm}>{t('settings.recovery.confirm')}</button>
      <button type="button" class="btn" disabled={busy} onclick={() => { drop(); error = ''; }}>{t('common.cancel')}</button>
    </div>
    <span class="hint muted">{t('settings.recovery.confirm_hint')}</span>
  </div>
{:else}
  <p class="status" role={dropped ? 'alert' : undefined}>
    <Icon name={dropped ? 'alert' : 'info'} size={14} /> {dropped ? t('settings.recovery.dropped') : t('settings.recovery.status_off')}
  </p>
  <div class="actions">
    <button type="button" class="btn" disabled={busy || blocked} onclick={create}><Icon name="plus" size={14} /> {t('settings.recovery.create')}</button>
  </div>
{/if}
{#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> <span>{error}</span></div>{/if}

<style>
  h4 { margin: 20px 0 8px; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .row input { flex: 1; min-width: 120px; }
  .status { display: flex; gap: 6px; align-items: center; font-size: 13px; margin: 0 0 12px; }
  .state { display: flex; gap: 10px; align-items: flex-start; border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 12px; margin-bottom: 14px; font-size: 13px; }
  .state p { margin: 0 0 8px; }
  .code { font-size: 15px; letter-spacing: 0.04em; user-select: text; overflow-wrap: anywhere; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 8px 0 14px; }
  .note { font-size: 12px; flex: 1; min-width: 200px; }
  .error { margin-top: 12px; font-size: 13px; display: flex; gap: 6px; align-items: flex-start; overflow-wrap: anywhere; }
  /* Short enter fade for notes and rows that appear after an action. */
  .status, .state, .error { animation: fade-in var(--dur) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
</style>
