<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { listen } from '@tauri-apps/api/event';
  import { api, type BackupRescue } from './api';
  import { afterUnlock, askForUpdate, startUpdate, ui } from './store.svelte';
  import Icon from './Icon.svelte';
  import LanguageSelect from './LanguageSelect.svelte';
  import { dateLocale, t } from './i18n/index.svelte';
  import { afterRefusal, keyStep, looksLikeCode, pinReady, unlockStep, type PinMode, type Step } from './mfa';

  const creating = $derived(ui.phase === 'missing');
  let password = $state('');
  let repeat = $state('');
  let error = $state('');
  let busy = $state(false);
  let show = $state(false);
  // Further steps after the password: the hardware key (the file is still encrypted, the password
  // is only checked together with the key) or the recovery code in its place, then the code from the
  // authenticator app.
  let step = $state<Step>('password');
  let keyPin = $state<PinMode>('app');
  let pin = $state('');
  // Whether this system supports keys and whether the file has a recovery code.
  let keySupported = $state(true);
  let hasRecovery = $state(false);
  // A typed code outlives only a wrong password (`afterRefusal`), and not for long.
  let recovery = $state('');
  let recoveryInput = $state<HTMLInputElement>();
  let code = $state('');
  let pinInput = $state<HTMLInputElement>();
  let keyButton = $state<HTMLButtonElement>();
  let passwordInput = $state<HTMLInputElement>();
  let codeInput = $state<HTMLInputElement>();
  // Backup offered when the file is absent or damaged, and the result of restoring it.
  let rescue = $state<BackupRescue | null>(null);
  let rescued = $state<string[]>([]);

  // First run with a file from another computer: choosing the file and withdrawing that choice as
  // long as the adopted file has not been unlocked.
  const MAX_VAULT_FILE = 64 * 1024 * 1024;
  let picker = $state<HTMLInputElement>();
  let adopted = $state(false);

  function loadRescue() {
    api.backupRescue().then((r) => (rescue = r)).catch(() => (rescue = null));
  }

  // The staggered entrance of the first children runs only for the first paint; blocks added later
  // (error, rescue notes, the next step) get just the plain fade.
  let entering = $state(true);

  onMount(() => {
    loadRescue();
    const timer = setTimeout(() => (entering = false), 600);
    // A lock (e.g. from the tray) drops what waits in the backend, so also what was typed here for it.
    const unlisten = listen('vault-locked', () => { leaveKey(); backToPassword(); });
    return () => {
      clearTimeout(timer);
      void unlisten.then((f) => f()).catch(() => {});
    };
  });

  /** This long a typed recovery code waits for the right password. */
  const KEPT_CODE_MS = 5 * 60 * 1000;
  $effect(() => {
    if (step !== 'password' || !recovery) return;
    const timer = setTimeout(() => (recovery = ''), KEPT_CODE_MS);
    return () => clearTimeout(timer);
  });

  async function pickExisting(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    error = '';
    if (file.size > MAX_VAULT_FILE) {
      error = t('unlock.existing.too_large');
      return;
    }
    busy = true;
    try {
      let data: Uint8Array;
      try {
        // Encrypted bytes of the file; the backend checks the structure, the contents are only
        // decrypted by the unlock.
        data = new Uint8Array(await file.arrayBuffer());
      } catch (err) {
        error = t('unlock.existing.unreadable', { error: String(err) });
        return;
      }
      await api.adoptVault(data);
      adopted = true;
      rescued = [];
      password = repeat = recovery = '';
      ui.phase = await api.vaultState();
      loadRescue();
      // The button that opened the file is gone: the password can be typed at once.
      void tick().then(focusStep);
    } catch (err) {
      error = String(err);
    } finally {
      busy = false;
    }
  }

  async function discardAdopted() {
    busy = true;
    error = '';
    try {
      const path = await api.discardAdopted();
      rescued = [t('unlock.existing.discarded', { path })];
    } catch (err) {
      error = String(err);
    } finally {
      // Also after a refusal by the backend: the file is no longer freshly adopted, so the button
      // disappears.
      adopted = false;
      password = recovery = '';
      ui.phase = await api.vaultState().catch(() => ui.phase);
      loadRescue();
      busy = false;
      void tick().then(focusStep);
    }
  }

  async function useBackup() {
    if (!rescue) return;
    busy = true;
    error = '';
    try {
      const kept = await api.rescueBackup(rescue.n);
      rescue = null;
      rescued = [t('unlock.rescue.done'), ...(kept ? [t('unlock.rescue.kept', { path: kept })] : [])];
      password = repeat = recovery = '';
      ui.phase = await api.vaultState();
      void tick().then(focusStep);
    } catch (err) {
      error = String(err);
    } finally {
      busy = false;
    }
  }

  /** Focus on what the step waits for. The PIN in a system window has no field, only the button. */
  function focusStep() {
    if (step === 'password') passwordInput?.focus();
    if (step === 'code') codeInput?.focus();
    if (step === 'key') (keyPin === 'app' ? pinInput : keyButton)?.focus();
    if (step === 'recovery') recoveryInput?.focus();
  }

  $effect(focusStep);

  /** Shows the step the backend demands after a refusal and the error, if it is one. */
  function refused(err: unknown) {
    const next = unlockStep(err);
    if (next.kind === 'needs_key') {
      const details = keyStep(next.message);
      keyPin = details.pin;
      keySupported = details.supported;
      hasRecovery = details.recovery;
    } else if (next.kind !== 'needs_code') {
      error = next.message;
    }
    const to = afterRefusal(step, next, recovery !== '');
    step = to.step;
    if (!to.keepCode) recovery = '';
    pin = code = '';
    // The button that had focus was turned off for the time of the work.
    void tick().then(focusStep);
    return next.kind;
  }

  async function submit(e: Event) {
    e.preventDefault();
    error = '';
    if (step === 'code') return submitCode();
    if (step === 'key') return submitKey();
    if (step === 'recovery') return submitRecovery();
    if (creating && password !== repeat) {
      error = t('unlock.passwords_differ');
      return;
    }
    busy = true;
    try {
      await (creating ? api.createVault(password) : api.unlock(password));
      password = repeat = recovery = '';
      await afterUnlock();
    } catch (err) {
      const kind = refused(err);
      // The password was accepted by the backend: we do not keep it in the field any longer.
      if (kind === 'needs_key' || kind === 'needs_code') password = '';
    } finally {
      busy = false;
    }
  }

  // The key step waits for a touch, and a key that went silent may hold it for minutes: the
  // recovery code can be chosen meanwhile. The number tells the answer to a step already left.
  let keyTry = 0;
  let waitingKey = $state(false);

  function leaveKey() {
    if (!waitingKey) return;
    keyTry += 1;
    waitingKey = busy = false;
  }

  async function submitKey() {
    const mine = ++keyTry;
    busy = waitingKey = true;
    try {
      await api.unlockKey(keyPin === 'app' ? pin : null);
      pin = '';
      step = 'password';
      await afterUnlock();
    } catch (err) {
      // The key touched after all opens the file, or takes it to the code step.
      if (mine === keyTry || unlockStep(err).kind === 'needs_code') refused(err);
    } finally {
      if (mine === keyTry) busy = waitingKey = false;
    }
  }

  async function submitRecovery() {
    busy = true;
    try {
      await api.unlockRecovery(recovery);
      recovery = '';
      step = 'password';
      await afterUnlock();
    } catch (err) {
      refused(err);
    } finally {
      busy = false;
    }
  }

  /** Switches between the key and the recovery code; the password is already with the backend. */
  function switchStep(to: 'key' | 'recovery') {
    leaveKey();
    step = to;
    pin = recovery = '';
    error = '';
  }

  async function submitCode() {
    busy = true;
    try {
      await api.unlockTotp(code);
      code = '';
      step = 'password';
      await afterUnlock();
    } catch (err) {
      refused(err);
    } finally {
      busy = false;
    }
  }

  function backToPassword() {
    step = 'password';
    code = '';
    pin = recovery = '';
    error = '';
  }

  // Updating needs nothing from the hosts file, so it works also before the unlock: the check after
  // startup shows its result here, and without one the button asks GitHub.
  let checking = $state(false);
  let checked = $state('');

  async function update() {
    if (checking) return;
    if (ui.update) {
      startUpdate(ui.update);
      return;
    }
    checking = true;
    checked = t('settings.tools.checking');
    const config = await api.getLocalConfig().catch(() => null);
    checked = (await askForUpdate(config?.prerelease_updates ?? false)).text;
    checking = false;
  }

  const icon = $derived(creating ? 'shield-check' : step === 'key' ? 'key' : step === 'recovery' ? 'file-text' : step === 'code' ? 'shield' : 'lock');
  const title = $derived(
    creating ? t('unlock.title.create')
      : step === 'key' ? t('unlock.title.key')
      : step === 'recovery' ? t('unlock.title.recovery')
      : step === 'code' ? t('unlock.title.code')
      : t('unlock.title.password'),
  );
  const intro = $derived(
    creating
      ? t('unlock.intro.create')
      : step === 'key'
        ? t(keyPin === 'app' ? 'unlock.intro.key_app' : 'unlock.intro.key_system')
        : step === 'recovery'
          ? t('unlock.intro.recovery')
          : step === 'code'
            ? t('unlock.intro.code')
            : t('unlock.intro.password'),
  );
</script>

<main>
  <form onsubmit={submit} class:entering>
    <div class="logo"><Icon name={icon} size={28} /></div>
    <h1>{title}</h1>
    <p class="muted">{intro}</p>
    {#if step === 'password' && rescue}
      <div class="rescue" role="note">
        <span>{rescue.missing ? t('unlock.rescue.missing') : t('unlock.rescue.damaged')}</span>
        <button type="button" class="btn" disabled={busy} onclick={useBackup}>
          <Icon name="refresh" />
          {t('unlock.rescue.use', { date: new Date(rescue.modified * 1000).toLocaleString(dateLocale()) })}
        </button>
      </div>
    {/if}
    {#if step === 'password' && rescued.length}
      <div class="rescue" role="status">
        {#each rescued as line (line)}<span>{line}</span>{/each}
      </div>
    {/if}
    {#if step === 'password' && adopted && !creating}
      <div class="rescue" role="status">
        <span>{t('unlock.existing.done')}</span>
        <button type="button" class="btn" disabled={busy} onclick={discardAdopted}>{t('unlock.existing.discard')}</button>
      </div>
    {/if}
    {#if step === 'key'}
      {#if keyPin === 'app'}
        <div class="field">
          <label for="key-pin">{t('unlock.key_pin')}</label>
          <input id="key-pin" type="password" autocomplete="off" bind:this={pinInput} bind:value={pin} class:invalid={!!error} />
        </div>
      {/if}
      {#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
      <button class="btn primary" bind:this={keyButton} disabled={busy || !pinReady(keyPin, pin)}>
        <Icon name="key" />
        {busy ? t('unlock.touch_key') : t('unlock.use_key')}
      </button>
      {#if hasRecovery}
        <button type="button" class="btn back" disabled={busy && !waitingKey} onclick={() => switchStep('recovery')}>{t('unlock.use_recovery')}</button>
      {/if}
      <button type="button" class="btn back" disabled={busy} onclick={backToPassword}>{t('unlock.back_to_password')}</button>
    {:else if step === 'recovery'}
      <div class="field">
        <label for="recovery">{t('unlock.recovery_label')}</label>
        <input id="recovery" type="text" class="mono" autocomplete="off" autocapitalize="characters" spellcheck="false" bind:this={recoveryInput} bind:value={recovery} class:invalid={!!error} />
      </div>
      {#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
      <button class="btn primary" disabled={busy || !recovery.trim()}>
        <Icon name="unlock" />
        {busy ? t('common.working') : t('unlock.unlock')}
      </button>
      {#if keySupported}
        <button type="button" class="btn back" disabled={busy} onclick={() => switchStep('key')}>{t('unlock.back_to_key')}</button>
      {/if}
      <button type="button" class="btn back" disabled={busy} onclick={backToPassword}>{t('unlock.back_to_password')}</button>
    {:else if step === 'code'}
      <div class="field">
        <label for="otp">{t('unlock.code_label')}</label>
        <input id="otp" type="text" class="mono" inputmode="numeric" autocomplete="one-time-code" bind:this={codeInput} bind:value={code} class:invalid={!!error} />
      </div>
      {#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
      <button class="btn primary" disabled={busy || !looksLikeCode(code)}>
        <Icon name="unlock" />
        {busy ? t('common.working') : t('unlock.unlock')}
      </button>
      <button type="button" class="btn back" disabled={busy} onclick={backToPassword}>{t('unlock.back_to_password')}</button>
    {:else}
    <div class="field">
      <label for="pw">{t('unlock.master_password')}</label>
      <div class="row">
        <input id="pw" type={show ? 'text' : 'password'} bind:this={passwordInput} bind:value={password} class:invalid={!!error} autocomplete="off" />
        <button type="button" class="icon-btn" aria-label={show ? t('common.hide_password') : t('common.show_password')} onclick={() => (show = !show)}>
          <Icon name={show ? 'eye-off' : 'eye'} />
        </button>
      </div>
    </div>
    {#if creating}
      <div class="field">
        <label for="pw2">{t('unlock.repeat_password')}</label>
        <input id="pw2" type={show ? 'text' : 'password'} bind:value={repeat} autocomplete="off" />
        <span class="hint">{t('unlock.min_length')}</span>
      </div>
    {/if}
    {#if error}<div class="error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
    {#if recovery}<p class="kept muted" role="status">{t('unlock.recovery_kept')}</p>{/if}
    <button class="btn primary" disabled={busy || !password}>
      <Icon name={creating ? 'plus' : 'unlock'} />
      {busy ? t('common.working') : creating ? t('unlock.create_file') : t('unlock.unlock')}
    </button>
    {#if creating}
      <div class="existing-file">
        <button type="button" class="btn" disabled={busy} onclick={() => picker?.click()}>
          <Icon name="folder-open" />
          {t('unlock.existing.pick')}
        </button>
        <input bind:this={picker} type="file" hidden onchange={pickExisting} />
        <span class="muted">{t('unlock.existing.hint')}</span>
      </div>
    {/if}
    {/if}
    <div class="foot">
      <!-- One button for both steps: it keeps the focus when the check finds a new version. -->
      <button type="button" class="btn compact" disabled={busy} aria-disabled={checking} onclick={update}>
        <Icon name={ui.update ? 'download' : 'refresh'} size={14} />
        {ui.update ? t('shell.update.button', { version: ui.update }) : t('settings.tools.check_now')}
      </button>
      <div class="lang">
        <label for="unlock-lang" class="muted">{t('common.language')}</label>
        <LanguageSelect id="unlock-lang" labelled />
      </div>
      <span class="checked muted" role="status">{checked}</span>
    </div>
    {#if busy}<div class="progress" aria-hidden="true"><span></span></div>{/if}
  </form>
</main>

<style>
  main { height: 100%; display: grid; place-items: center; padding: 16px; overflow-y: auto; }
  form { width: min(420px, 100%); background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius-window); padding: 32px; display: flex; flex-direction: column; position: relative; animation: card-in var(--dur-slow) var(--ease-out) backwards; }
  /* No fill-mode forwards: a transform left on the card would become the containing block of fixed descendants. */
  form > :global(*) { animation: child-in var(--dur) var(--ease-out) backwards; }
  .entering > :global(:nth-child(1)) { animation-delay: 40ms; }
  .entering > :global(:nth-child(2)) { animation-delay: 80ms; }
  .entering > :global(:nth-child(3)) { animation-delay: 120ms; }
  .entering > :global(:nth-child(n+4)) { animation-delay: 160ms; }
  @keyframes card-in { from { opacity: 0; transform: translateY(8px); } }
  @keyframes child-in { from { opacity: 0; transform: translateY(4px); } }
  /* One short shake of the field and the message: movement adds to the border and the icon, not color. */
  input.invalid { animation: shake 300ms var(--ease-out); }
  form > .error { animation: child-in var(--dur) var(--ease-out) backwards, shake 300ms var(--ease-out); }
  @keyframes shake { 20% { transform: translateX(-4px); } 40% { transform: translateX(4px); } 60% { transform: translateX(-3px); } 80% { transform: translateX(2px); } }
  /* Calm indeterminate bar, present only while the backend works (Argon2id, key touch). */
  form > .progress { position: absolute; top: 0; left: 16px; right: 16px; height: 2px; overflow: hidden; animation: none; }
  .progress span { display: block; height: 100%; width: 40%; background: var(--text); opacity: 0.6; animation: slide 1.1s var(--ease-in-out) infinite; }
  @keyframes slide { from { transform: translateX(-100%); } to { transform: translateX(250%); } }
  .logo { width: 56px; height: 56px; display: grid; place-items: center; border: 1px solid var(--border-strong); border-radius: var(--radius-menu); margin-bottom: 16px; }
  h1 { font-size: 20px; margin: 0 0 8px; font-weight: 600; }
  p { margin: 0 0 20px; font-size: 13px; }
  .kept { margin-bottom: 14px; }
  .row { display: flex; gap: 8px; align-items: center; }
  .back { margin-top: 8px; }
  /* Second way of the first run: below the create button, separated by a line like the language choice. */
  .existing-file { margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px; font-size: 12px; }
  .foot { margin-top: 20px; padding-top: 14px; border-top: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 10px; align-items: center; font-size: 12px; }
  .lang { margin-left: auto; display: flex; gap: 10px; align-items: center; }
  .checked { flex-basis: 100%; overflow-wrap: anywhere; }
  .checked:empty { margin-top: -10px; }
  .lang :global(select) { width: auto; }
  /* overflow-wrap: the message may contain a long file path without spaces. */
  /* Frame without color: the meaning is carried by the border, as with an error. overflow-wrap
     as below. */
  .rescue { font-size: 13px; margin-bottom: 16px; display: flex; flex-direction: column; gap: 8px; align-items: flex-start; overflow-wrap: anywhere; border: 1px solid var(--border-strong); border-radius: var(--radius-control); padding: 10px; }
  .error { font-size: 13px; margin-bottom: 14px; display: flex; gap: 6px; align-items: center; overflow-wrap: anywhere; border: 1px solid var(--text); border-radius: var(--radius-control); padding: 8px 10px; }
</style>
