<script lang="ts">
  import { listen } from '@tauri-apps/api/event';
  import { api, CODE_ID, type KeyStatus } from '../api';
  import Icon from '../Icon.svelte';
  import RecoveryCode from './RecoveryCode.svelte';
  import { pinMode, pinReady, touchLabel } from '../mfa';
  import { t } from '../i18n/index.svelte';
  import { notify, offerOldCopies } from '../store.svelte';

  let status = $state<KeyStatus | null>(null);
  let pin = $state('');
  let name = $state('');
  let error = $state('');
  let busy = $state(false);
  // Which touch of the key is in progress right now (the `key-touch` event from the backend).
  let touch = $state<{ step: number; of: number } | null>(null);

  const mode = $derived(pinMode(status?.pin));
  const keys = $derived(status?.keys ?? []);
  const full = $derived(!!status && keys.length >= status.max);
  const ready = $derived(pinReady(mode, pin));
  // The recovery code ended together with a removed key: a new one is offered.
  let codeDropped = $state(false);
  let recoveryCode = $state<ReturnType<typeof RecoveryCode>>();

  /** A recovery code is on the screen and does not work yet. */
  export function codeShown(): boolean {
    return recoveryCode?.codeShown() ?? false;
  }
  const removingCode = $derived(status?.removal?.id === CODE_ID);
  // Without a key to touch only the save of the file is left.
  const removalLeft = $derived(!!status?.removal?.waiting.length);
  const removalName = $derived(keys.find((k) => k.id === status?.removal?.id)?.name ?? '');

  $effect(() => {
    void load();
    const unlisten = listen<{ step: number; of: number }>('key-touch', (e) => { touch = e.payload; });
    return () => { void unlisten.then((f) => f()).catch(() => {}); };
  });

  async function load() {
    try {
      status = await api.keyStatus();
    } catch (e) {
      error = String(e);
    }
  }

  async function run(action: () => Promise<void>) {
    busy = true;
    error = '';
    touch = null;
    try {
      await action();
    } catch (e) {
      error = String(e);
      // A removal may have started or gone away together with the error.
      status = await api.keyStatus().catch(() => status);
    } finally {
      busy = false;
      touch = null;
    }
  }

  const usedPin = () => (mode === 'app' ? pin : null);

  const add = () => run(async () => {
    status = await api.keyAdd(usedPin(), name);
    name = '';
    notify(t('settings.keys.added'));
    void offerOldCopies();
  });

  const remove = (id: string) => run(async () => {
    const hadCode = status?.recovery ?? false;
    status = await api.keyRemove(id, usedPin());
    if (!status.removal) {
      codeDropped = id !== CODE_ID && hadCode && status.keys.length > 0;
      notify(id === CODE_ID ? t('settings.recovery.removed') : t('settings.keys.removed'));
      void offerOldCopies();
    }
  });

  /** A change made by the recovery code section. */
  function codeChanged(next: KeyStatus) {
    status = next;
    codeDropped = false;
  }

  const cancelRemoval = () => run(async () => {
    await api.keyRemoveCancel();
    await load();
  });

  const check = () => run(async () => {
    const found = await api.keyCheck(usedPin());
    notify(t('settings.keys.check_ok', { name: found }));
  });

  /** Enter in the fields of this section must not submit the form of the whole settings. */
  const onEnter = (action: () => void, allowed: () => boolean) => (e: KeyboardEvent) => {
    if (e.key === 'Enter') { e.preventDefault(); if (!busy && allowed()) action(); }
  };
</script>

<h3 class="section-title">{t('settings.keys.title')}</h3>
<p class="form-note">{t('settings.keys.intro')}</p>

{#if status && !status.available}
  <p class="status"><Icon name="info" size={14} /> {t('settings.keys.unavailable')}</p>
{:else if status}
  {#if keys.length === 0}
    <p class="status"><Icon name="shield" size={14} /> {t('settings.keys.status_off')}</p>
  {:else}
    <p class="status">
      <Icon name={keys.length === 1 && !status.recovery ? 'alert' : 'shield-check'} size={14} />
      {keys.length > 1
        ? t('settings.keys.status_many', { n: keys.length })
        : status.recovery ? t('settings.keys.status_one_code') : t('settings.keys.status_one')}
    </p>
    <ul class="keys">
      {#each keys as k (k.id)}
        <li>
          <Icon name="key" size={14} />
          <span class="name">{k.name}</span>
          <button type="button" class="btn compact" disabled={busy || !ready || !!status.removal} onclick={() => remove(k.id)}>
            <Icon name="trash" size={14} /> {t('common.delete')}
          </button>
        </li>
      {/each}
    </ul>
    {#if keys.length > 1 && !status.removal}<p class="form-note">{t('settings.keys.remove_hint')}</p>{/if}
  {/if}

  {#if status.removal}
    <div class="state" role="status">
      <Icon name="alert" size={20} />
      <div>
        <p>
          {!removalLeft
            ? t('settings.keys.removal_unsaved')
            : removingCode
              ? t('settings.recovery.removal_pending', { waiting: status.removal.waiting.join(', ') })
              : t('settings.keys.removal_pending', { name: removalName, waiting: status.removal.waiting.join(', ') })}
        </p>
        <div class="actions">
          <button type="button" class="btn compact" disabled={busy || (removalLeft && !ready)} onclick={() => remove(status!.removal!.id)}>
            <Icon name={removalLeft ? 'key' : 'refresh'} size={14} /> {!removalLeft ? t('settings.keys.save_removal') : busy ? touchLabel(touch) : t('settings.keys.use_next')}
          </button>
          <button type="button" class="btn compact" disabled={busy} onclick={cancelRemoval}>{t('settings.keys.cancel_removal')}</button>
        </div>
      </div>
    </div>
  {/if}

  {#if mode === 'app'}
    <div class="field">
      <label for="key-pin-set">{t('settings.keys.pin')}</label>
      <input id="key-pin-set" type="password" autocomplete="off" bind:value={pin} onkeydown={onEnter(() => {}, () => false)} />
      <span class="hint muted">{t('settings.keys.pin_hint')}</span>
    </div>
  {:else}
    <p class="form-note">{t('settings.keys.pin_system')}</p>
  {/if}

  {#if !full}
    <div class="field">
      <label for="key-name">{t('settings.keys.new_name')}</label>
      <div class="row">
        <input id="key-name" type="text" maxlength="40" placeholder={t('settings.keys.name_placeholder')} autocomplete="off" bind:value={name}
          onkeydown={onEnter(add, () => ready && !!name.trim() && !status?.removal)} />
        <button type="button" class="btn" disabled={busy || !ready || !name.trim() || !!status.removal} onclick={add}>
          <Icon name="plus" size={14} /> {t('settings.keys.add')}
        </button>
      </div>
      <span class="hint muted">{t(mode === 'system' ? 'settings.keys.add_hint_system' : 'settings.keys.add_hint')}</span>
    </div>
  {/if}
  {#if keys.length > 0}
    <div class="actions">
      <button type="button" class="btn compact" disabled={busy || !ready} onclick={check}>
        <Icon name="check-circle" size={14} /> {t('settings.keys.check')}
      </button>
      <span class="note muted">{t('settings.keys.check_hint')}</span>
    </div>
  {/if}
  {#if busy}<p class="status waiting" role="status"><Icon name="key" size={14} /> {touchLabel(touch)}</p>{/if}
{/if}
{#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> <span>{error}</span></div>{/if}

{#if status && keys.length > 0}
  <RecoveryCode bind:this={recoveryCode} {status} blocked={busy || !!status.removal} dropped={codeDropped} removable={status.available && ready}
    onchange={codeChanged} onremove={() => remove(CODE_ID)} />
{/if}

<style>
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .row input { flex: 1; min-width: 120px; }
  .status { display: flex; gap: 6px; align-items: center; font-size: 13px; margin: 0 0 12px; }
  .waiting { margin-top: 12px; font-weight: 600; }
  .keys { list-style: none; margin: 0 0 14px; padding: 0; border: 1px solid var(--border); border-radius: var(--radius-control); }
  .keys li { display: flex; gap: 8px; align-items: center; padding: 6px 10px; font-size: 13px; }
  .keys li + li { border-top: 1px solid var(--border); }
  .name { flex: 1; overflow-wrap: anywhere; }
  .state { display: flex; gap: 10px; align-items: flex-start; border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 12px; margin-bottom: 14px; font-size: 13px; }
  .state p { margin: 0 0 8px; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
  .note { font-size: 12px; }
  .error { margin-top: 12px; font-size: 13px; display: flex; gap: 6px; align-items: flex-start; overflow-wrap: anywhere; }
  /* Short enter fade for notes and rows that appear after an action. */
  .status, .keys li, .state, .error { animation: fade-in var(--dur) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
</style>
