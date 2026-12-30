<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type Id, type LocalConfig, type Settings } from './api';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import Tabs, { type TabItem } from './Tabs.svelte';
  import BackupsDialog from './BackupsDialog.svelte';
  import DiagnosticsDialog from './DiagnosticsDialog.svelte';
  import AboutDialog from './AboutDialog.svelte';
  import TrustedKeysDialog from './TrustedKeysDialog.svelte';
  import LanguageSelect from './LanguageSelect.svelte';
  import { withoutHiddenFont } from './validation';
  import { t } from './i18n/index.svelte';
  import SyncPanel from './settings/SyncPanel.svelte';
  import ShortcutsPanel from './settings/ShortcutsPanel.svelte';
  import TransferPanel from './settings/TransferPanel.svelte';
  import KeysPanel from './settings/KeysPanel.svelte';
  import MfaPanel from './settings/MfaPanel.svelte';
  import SnippetsPanel from './settings/SnippetsPanel.svelte';
  import { CATEGORIES, type SettingsCategory } from './settings/categories';
  import { SCHEMES } from './terminalThemes';
  import { binding } from './shortcuts';
  import { applyTheme, notify, offerOldCopies, refresh, startUpdate, ui } from './store.svelte';
  import { backupCountError, passwordChangeError, settingsError } from './validation';
  import { fetchUpdate, parseVersion, stillOffered } from './updateCheck';
  import { rebaseSettings } from './settings/rebase';
  import { unfinished } from './settings/unfinished';

  let { onclose, initial = 'appearance', exportFolder = null }: {
    onclose: () => void;
    initial?: SettingsCategory;
    /** Folder suggested as the export scope (from the hosts tree menu). */
    exportFolder?: Id | null;
  } = $props();
  // svelte-ignore state_referenced_locally
  let settings = $state<Settings>(structuredClone($state.snapshot(ui.doc!.settings)));
  // svelte-ignore state_referenced_locally
  let opened: Settings = structuredClone($state.snapshot(ui.doc!.settings));

  // A merge of two synchronized versions may change the settings under the open window. The
  // fields the user has not touched take the new values; without this Save would write the old ones.
  function takeMergedSettings() {
    if (!ui.doc) return;
    const now = structuredClone($state.snapshot(ui.doc.settings));
    settings = rebaseSettings(opened, $state.snapshot(settings), now);
    opened = now;
  }
  // svelte-ignore state_referenced_locally
  let selected = $state<string>(initial);
  let local = $state<LocalConfig | null>(null);
  let oldPw = $state('');
  let newPw = $state('');
  let newPw2 = $state('');
  /** The snippets panel: it holds a snippet that may be typed and not saved yet. */
  let snippets = $state<ReturnType<typeof SnippetsPanel>>();
  let mfa = $state<ReturnType<typeof MfaPanel>>();
  let keys = $state<ReturnType<typeof KeysPanel>>();
  let modal = $state<ReturnType<typeof Modal>>();
  let error = $state('');
  let invalid = $state<SettingsCategory | null>(null);
  let busy = $state(false);
  let tool = $state<'backups' | 'diagnostics' | 'about' | 'trusted' | null>(null);
  // The number of trusted keys grows when connecting, without refreshing the document in the
  // interface.
  onMount(() => void refresh().catch(() => {}));
  // Values of the local configuration from the moment of loading, to save only changed switches.
  let localLoaded: LocalConfig | null = null;

  // Manual check for a new version (button in Tools). It also works with the check after startup
  // turned off and takes the current state of the pre-releases field, even before saving.
  let updateState = $state<{ busy: boolean; text: string; newer: boolean; error: boolean } | null>(null);
  let releasesError = $state('');

  async function checkNow() {
    updateState = { busy: true, text: t('settings.tools.checking'), newer: false, error: false };
    releasesError = '';
    let current = '0.0.0';
    try {
      const { getVersion } = await import('@tauri-apps/api/app');
      current = await getVersion();
    } catch {
      /* outside Tauri the placeholder number stays */
    }
    const r = await fetchUpdate(current, local?.prerelease_updates ?? false);
    if (r.status === 'newer') {
      ui.update = r.version;
      updateState = { busy: false, text: t('settings.tools.update_newer', { version: r.version, current }), newer: true, error: false };
    } else if (r.status === 'current') {
      ui.update = null;
      updateState = { busy: false, text: t('settings.tools.update_current', { current }), newer: false, error: false };
    } else {
      updateState = { busy: false, text: t('settings.tools.update_error'), newer: false, error: true };
    }
  }

  function update(version: string) {
    startUpdate(version, guard() !== null);
  }

  async function openReleases() {
    releasesError = '';
    try {
      await api.openReleasesPage();
    } catch (e) {
      releasesError = String(e);
    }
  }

  const items = $derived<TabItem[]>(CATEGORIES.map((c) => ({ ...c, invalid: c.id === invalid })));

  // Number of the version in use when it is a pre-release (rc): such a release informs about
  // further pre-releases regardless of the option, which the settings say outright. Outside Tauri
  // it stays null.
  let runningPre = $state<string | null>(null);

  onMount(() => {
    api.getLocalConfig().then((c) => {
      local = c;
      localLoaded = { ...c };
    }).catch((e) => notify(String(e), true));
    import('@tauri-apps/api/app')
      .then(({ getVersion }) => getVersion())
      .then((v) => { if ((parseVersion(v)?.pre.length ?? 0) > 0) runningPre = v; })
      .catch(() => { /* outside Tauri there is no version number */ });
  });

  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
  /** Codes on the screen and factors not confirmed yet: also Save does not keep them. */
  const pending = () => unfinished({
    codes: mfa?.codesShown() ?? false,
    recovery: keys?.codeShown() ?? false,
    totp: mfa?.setupPending() ?? false,
  });
  /** What closing the window without saving would lose: something unfinished, or changes. */
  function guard(): string | null {
    const question = pending();
    if (question) return question;
    const changed = !same(settings, opened) || (localLoaded && !same(local, localLoaded)) || oldPw || newPw || newPw2 || snippets?.hasDraft();
    return changed ? t('settings.dialog.discard') : null;
  }

  /** Cancel drops the changes knowingly, and Save has kept them; what is unfinished still asks. */
  function close() {
    if (pending()) modal?.requestClose();
    else onclose();
  }

  function fail(category: SettingsCategory, message: string) {
    error = message;
    invalid = category;
    selected = category;
  }

  async function save(e: Event) {
    e.preventDefault();
    error = '';
    invalid = null;
    settings = withoutHiddenFont(settings);
    const bad = settingsError(settings);
    if (bad) return fail(bad.category, bad.message);
    if (local) {
      const b = backupCountError(local.backup_count);
      if (b) return fail('security', b);
    }
    const pw = passwordChangeError(oldPw, newPw, newPw2);
    if (pw) return fail('security', pw);
    busy = true;
    if (snippets && !(await snippets.saveDraft())) {
      busy = false;
      return fail('snippets', t('settings.snippets.draft_not_saved'));
    }
    try {
      // The password change goes first: a wrong current password is only detected by the backend,
      // and then nothing else may have been saved yet. The fields are cleared so that saving again
      // does not change the password a second time.
      if (oldPw || newPw || newPw2) {
        await api.changePassword(oldPw, newPw);
        oldPw = newPw = newPw2 = '';
        notify(t('settings.dialog.password_changed'));
        void offerOldCopies();
      }
      await api.saveSettings($state.snapshot(settings));
      if (local && localLoaded) {
        if (local.log_sessions !== localLoaded.log_sessions) await api.setLogSessions(local.log_sessions);
        if (local.rdp_clipboard !== localLoaded.rdp_clipboard) await api.setRdpClipboard(local.rdp_clipboard);
        if (local.hardware_acceleration !== localLoaded.hardware_acceleration) await api.setHardwareAcceleration(local.hardware_acceleration);
        if (local.backup_count !== localLoaded.backup_count) await api.setBackupCount(local.backup_count);
        if (local.check_updates !== localLoaded.check_updates) await api.setCheckUpdates(local.check_updates);
        if (local.prerelease_updates !== localLoaded.prerelease_updates) {
          await api.setPrereleaseUpdates(local.prerelease_updates);
          ui.update = stillOffered(ui.update, local.prerelease_updates);
        }
      }
      await refresh();
      // The window may stay open for something unfinished: the saved values are the new start.
      opened = structuredClone($state.snapshot(settings));
      localLoaded = local && { ...local };
      applyTheme(settings);
      notify(t('settings.dialog.saved'));
      close();
    } catch (err) {
      error = String(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:this={modal} title={t('settings.dialog.title')} {onclose} {guard} width={760} height={600} flush>
  <form id="settings-form" class="form-fill" novalidate onsubmit={save}>
    <Tabs orientation="vertical" label={t('settings.dialog.categories')} idPrefix="settings" {items} bind:selected {panel} />
  </form>
  {#snippet footer()}
    {#if error}<div class="form-error" role="alert"><Icon name="alert" size={14} /> {error}</div>{/if}
    <button class="btn" type="button" onclick={close}>{t('common.cancel')}</button>
    <button class="btn primary" type="submit" form="settings-form" disabled={busy}>{t('common.save')}</button>
  {/snippet}
</Modal>

{#if tool === 'backups'}
  <BackupsDialog onclose={() => (tool = null)} onrestored={onclose} />
{:else if tool === 'diagnostics'}
  <DiagnosticsDialog onclose={() => (tool = null)} />
{:else if tool === 'about'}
  <AboutDialog onclose={() => (tool = null)} onupdate={update} />
{:else if tool === 'trusted'}
  <TrustedKeysDialog onclose={() => (tool = null)} />
{/if}

{#snippet panel(id: string)}
  {#if id === 'appearance'}
    <div class="field">
      <label for="s-theme">{t('settings.appearance.theme')}</label>
      <select id="s-theme" bind:value={settings.theme}>
        <option value="system">{t('settings.appearance.theme_system')}</option>
        <option value="dark">{t('settings.appearance.theme_dark')}</option>
        <option value="light">{t('settings.appearance.theme_light')}</option>
      </select>
    </div>
    <div class="field">
      <label for="s-lang">{t('common.language')}</label>
      <LanguageSelect id="s-lang" labelled />
      <span class="hint muted">{t('settings.language_hint')}</span>
    </div>
    {#if local}
      <label class="check">
        <input type="checkbox" bind:checked={local.hardware_acceleration} />
        <span>{t('settings.appearance.hardware_acceleration')} <span class="muted">{t('settings.appearance.hardware_acceleration_note')}</span></span>
      </label>
    {/if}
  {:else if id === 'terminal'}
    <div class="field">
      <label for="s-tfont">{t('settings.terminal.font_family')}</label>
      <select id="s-tfont" bind:value={settings.terminal_font}>
        <option value="bundled">{t('settings.terminal.font_bundled')}</option>
        <option value="system">{t('settings.terminal.font_system')}</option>
        <option value="iosevka">{t('settings.terminal.font_iosevka')}</option>
        <option value="custom">{t('settings.terminal.font_custom')}</option>
      </select>
    </div>
    {#if settings.terminal_font === 'custom'}
      <div class="field">
        <label for="s-tfont-name">{t('settings.terminal.font_custom_name')}</label>
        <input id="s-tfont-name" type="text" bind:value={settings.terminal_font_custom} onchange={() => (settings.terminal_font_custom = settings.terminal_font_custom.trim())} autocomplete="off" spellcheck="false" maxlength="64" placeholder="FiraCode Nerd Font" />
        <span class="hint muted">{t('settings.terminal.font_custom_hint')}</span>
      </div>
    {/if}
    <div class="two">
      <div class="field">
        <label for="s-font">{t('settings.terminal.font_size')}</label>
        <input id="s-font" type="number" min="9" max="32" bind:value={settings.terminal_font_size} />
      </div>
      <div class="field">
        <label for="s-scheme">{t('settings.terminal.scheme')}</label>
        <select id="s-scheme" bind:value={settings.terminal_scheme}>
          {#each Object.entries(SCHEMES) as [sid, name] (sid)}<option value={sid}>{name}</option>{/each}
        </select>
      </div>
    </div>
    <div class="field">
      <label for="s-cursor">{t('settings.terminal.cursor_shape')}</label>
      <select id="s-cursor" bind:value={settings.terminal_cursor}>
        <option value="block">{t('settings.terminal.cursor_block')}</option>
        <option value="bar">{t('settings.terminal.cursor_bar')}</option>
        <option value="underline">{t('settings.terminal.cursor_underline')}</option>
      </select>
    </div>
    <label class="check"><input type="checkbox" bind:checked={settings.terminal_cursor_blink} /><span>{t('settings.terminal.cursor_blink')}</span></label>
    <div class="field">
      <label for="s-scroll">{t('settings.terminal.scrollback')}</label>
      <input id="s-scroll" type="number" min="0" max="100000" bind:value={settings.terminal_scrollback} />
      <span class="hint muted">{t('settings.terminal.scrollback_hint')}</span>
    </div>
    <label class="check"><input type="checkbox" bind:checked={settings.terminal_copy_on_select} /><span>{t('settings.terminal.copy_on_select')}</span></label>
    <label class="check">
      <input type="checkbox" bind:checked={settings.terminal_paste_right_click} />
      <span>{t('settings.terminal.paste_right_click')} <span class="muted">{t('settings.terminal.paste_right_click_note')}</span></span>
    </label>
    <div class="field">
      <label for="s-term">{t('settings.terminal.term')}</label>
      <input id="s-term" type="text" class="mono" list="s-term-list" bind:value={settings.ssh_term} autocomplete="off" maxlength="64" placeholder="xterm-256color" />
      <datalist id="s-term-list">
        <option value="xterm-256color"></option>
        <option value="xterm"></option>
        <option value="vt220"></option>
        <option value="vt100"></option>
        <option value="aixterm"></option>
        <option value="ansi"></option>
      </datalist>
      <span class="hint muted">{t('settings.terminal.term_hint')}</span>
    </div>
    <p class="form-note">{t('settings.terminal.note')}</p>
  {:else if id === 'rdp'}
    <div class="field">
      <label for="s-profile">{t('settings.rdp.profile')}</label>
      <select id="s-profile" bind:value={settings.rdp_profile}>
        <option value="fast">{t('settings.rdp.profile_fast')}</option>
        <option value="slow">{t('settings.rdp.profile_slow')}</option>
      </select>
      <span class="hint muted">{t('settings.rdp.profile_hint')}</span>
    </div>
    <div class="field">
      <label for="s-keys">{t('settings.rdp.keys')}</label>
      <select id="s-keys" bind:value={settings.rdp_keys}>
        <option value="never">{t('settings.rdp.keys_never')}</option>
        <option value="fullscreen">{t('settings.rdp.keys_fullscreen')}</option>
        <option value="always">{t('settings.rdp.keys_always')}</option>
      </select>
      <span class="hint muted">{t('settings.rdp.keys_hint', { combo: binding(settings, 'release_keys') })}</span>
    </div>
    {#if local}
      <label class="check">
        <input type="checkbox" bind:checked={local.rdp_clipboard} />
        <span>{t('settings.rdp.clipboard')} <span class="muted">{t('settings.rdp.clipboard_note')}</span></span>
      </label>
    {/if}
  {:else if id === 'sessions'}
    <label class="check">
      <input type="checkbox" bind:checked={settings.confirm_close_tab} />
      <span>{t('settings.sessions.confirm_close_tab')} <span class="muted">{t('settings.sessions.confirm_close_tab_note')}</span></span>
    </label>
    <label class="check"><input type="checkbox" bind:checked={settings.confirm_quit} /><span>{t('settings.sessions.confirm_quit')}</span></label>
    <div class="field">
      <label for="s-ka">{t('settings.sessions.keepalive')}</label>
      <input id="s-ka" type="number" min="0" max="3600" bind:value={settings.ssh_keepalive_secs} />
      <span class="hint muted">{t('settings.sessions.keepalive_hint')}</span>
    </div>
    {#if local}
      <label class="check">
        <input type="checkbox" bind:checked={local.log_sessions} />
        <span>{t('settings.sessions.log')} <span class="muted">{t('settings.sessions.log_note')}</span></span>
      </label>
      <p class="form-note mono">{local.logs_dir}</p>
    {/if}
  {:else if id === 'security'}
    <div class="field">
      <label for="s-lock">{t('settings.security.auto_lock')}</label>
      <input id="s-lock" type="number" min="0" max="1440" bind:value={settings.auto_lock_minutes} />
      <span class="hint muted">{t('settings.security.auto_lock_hint')}</span>
    </div>
    {#if local}
      <div class="field">
        <label for="s-bak">{t('settings.security.backup_count')}</label>
        <input id="s-bak" type="number" min="1" max="20" bind:value={local.backup_count} />
        <span class="hint muted">{t('settings.security.backup_count_hint')}</span>
      </div>
    {/if}
    <h3 class="section-title">{t('settings.security.change_password')}</h3>
    <div class="field"><label for="s-old">{t('settings.security.old_password')}</label><input id="s-old" type="password" bind:value={oldPw} autocomplete="off" /></div>
    <div class="field"><label for="s-new">{t('settings.security.new_password')}</label><input id="s-new" type="password" bind:value={newPw} autocomplete="off" /></div>
    <div class="field"><label for="s-new2">{t('settings.security.repeat_password')}</label><input id="s-new2" type="password" bind:value={newPw2} autocomplete="off" /></div>
    <div class="trusted">
      <span class="form-note">{t('settings.security.trusted_count', { n: ui.doc?.trusted_count ?? 0 })}</span>
      <button type="button" class="btn compact" onclick={() => (tool = 'trusted')}><Icon name="shield" size={14} /> {t('settings.security.trusted_show')}</button>
    </div>
    <KeysPanel bind:this={keys} />
    <MfaPanel bind:this={mfa} />
  {:else if id === 'sync'}
    <SyncPanel onmerged={takeMergedSettings} />
  {:else if id === 'transfer'}
    <TransferPanel folder={exportFolder} />
  {:else if id === 'snippets'}
    <SnippetsPanel bind:this={snippets} />
  {:else if id === 'shortcuts'}
    <ShortcutsPanel bind:settings />
  {:else if id === 'tools'}
    <div class="tools">
      <button type="button" class="btn compact" onclick={() => (tool = 'backups')}><Icon name="clock" size={14} /> {t('settings.tools.backups')}</button>
      <button type="button" class="btn compact" onclick={() => (tool = 'diagnostics')}><Icon name="file-text" size={14} /> {t('settings.tools.diagnostics')}</button>
      <button type="button" class="btn compact" onclick={() => (tool = 'about')}><Icon name="info" size={14} /> {t('settings.tools.about')}</button>
    </div>
    {#if local}
      <label class="check updates">
        <input type="checkbox" bind:checked={local.check_updates} />
        <span>{t('settings.tools.check_updates')} <span class="muted">{t('settings.tools.check_updates_note')}</span></span>
      </label>
      <label class="check">
        <input type="checkbox" bind:checked={local.prerelease_updates} />
        <span>{t('settings.tools.prerelease_updates')} <span class="muted">{t('settings.tools.prerelease_updates_note')}</span></span>
      </label>
      {#if runningPre}<p class="form-note">{t('settings.tools.prerelease_running', { current: runningPre })}</p>{/if}
      <p class="form-note">{t('settings.tools.updates_note')}</p>
      <div class="check-now">
        <button type="button" class="btn compact" disabled={updateState?.busy} onclick={checkNow}><Icon name="refresh" size={14} /> {t('settings.tools.check_now')}</button>
        {#if updateState}
          <span class="update-result" role="status">
            <Icon name={updateState.error ? 'alert' : updateState.newer ? 'download' : 'check-circle'} size={14} /> {updateState.text}
          </span>
        {/if}
      </div>
      {#if ui.update}
        {@const version = ui.update}
        <div class="tools">
          <button type="button" class="btn compact" onclick={() => update(version)}><Icon name="download" size={14} /> {t('shell.update.button', { version })}</button>
          <button type="button" class="btn compact" onclick={openReleases}><Icon name="link" size={14} /> {t('shell.about.releases')}</button>
        </div>
        {#if releasesError}<p class="form-note" role="alert">{releasesError}</p>{/if}
      {/if}
    {/if}
  {/if}
{/snippet}

<style>
  .two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .tools { display: flex; flex-wrap: wrap; gap: 8px; }
  .updates { margin-top: 20px; }
  .check-now { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin: 4px 0 10px; }
  .update-result { display: inline-flex; gap: 6px; align-items: center; font-size: 13px; }
  .section-title { margin-top: 8px; }
  @media (max-width: 700px) { .two { grid-template-columns: 1fr; } }
  .trusted { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin: 0 0 14px; }
  .trusted .form-note { margin: 0; }
  .trusted .btn { display: inline-flex; align-items: center; gap: 6px; }
  /* No fill, so no transform stays behind. The category switch itself fades in Tabs.svelte. */
  @keyframes panel-in { from { opacity: 0; transform: translateY(4px); } }
  .update-result { animation: panel-in var(--dur) var(--ease-out); }
</style>
