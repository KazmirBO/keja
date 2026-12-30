<script lang="ts">
  import type { CliShell, FieldsIo, FolderView, HostView, Id, Protocol } from './api';
  import { ui } from './store.svelte';
  import { inherited, inheritsPassword, inheritsSshKey, type InheritableKey } from './tree';
  import Icon from './Icon.svelte';
  import PathPickButton from './PathPickButton.svelte';
  import { SCHEMES } from './terminalThemes';
  import { t } from './i18n/index.svelte';
  import { isWindows } from './platform';

  let {
    fields = $bindable(),
    folders,
    hosts,
    startFolder,
    protocol,
    selfId = null,
    section,
    keyPassphraseNeeded = $bindable(false),
  }: {
    fields: FieldsIo;
    folders: FolderView[];
    hosts: HostView[];
    /** Folder from which inheritance starts (for a folder: its parent). */
    startFolder: Id | null;
    /** `null` for a folder (shows all fields). */
    protocol: Protocol | null;
    selfId?: Id | null;
    /** Section (tab of the window) whose fields we show. */
    section: 'login' | 'connection' | 'terminal' | 'redirects';
    /** Sets up the dialog when the key import needs the key passphrase. */
    keyPassphraseNeeded?: boolean;
  } = $props();

  const hint = (key: InheritableKey, label?: (value: string) => string) => {
    const v = inherited(folders, startFolder, key);
    return v ? t('hosts.fields.inherited_from', { from: v.from, value: label ? label(String(v.value)) : String(v.value) }) : null;
  };
  const jumpCandidates = $derived(hosts.filter((h) => h.protocol === 'ssh' && h.id !== selfId));
  const inheritedPw = $derived(inheritsPassword(folders, startFolder));
  const inheritedKey = $derived(inheritsSshKey(folders, startFolder));
  let keyError = $state('');
  let keyFile = $state<HTMLInputElement>();
  async function loadKeyFile(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    keyError = '';
    if (!file) return;
    if (file.size > 65536) {
      keyError = t('hosts.fields.key_too_large');
      return;
    }
    try {
      fields.ssh_key = await file.text();
    } catch {
      keyError = t('hosts.fields.key_unreadable');
    }
  }
  const profileName = (v: unknown) => (v === 'slow' ? t('hosts.fields.profile_slow') : t('hosts.fields.profile_fast'));
  const profileHint = $derived(inherited(folders, startFolder, 'rdp_profile'));
  const kerberosHint = $derived(inherited(folders, startFolder, 'rdp_kerberos'));
  const webauthnHint = $derived(inherited(folders, startFolder, 'rdp_webauthn'));
  const cardName = (v: unknown) => (v === 'on' ? t('hosts.fields.card_on') : v === 'neutral' ? t('hosts.fields.card_neutral') : t('hosts.fields.card_off'));
  const cardHint = $derived(inherited(folders, startFolder, 'rdp_smartcard'));
  const CLI_SHELLS: CliShell[] = ['powershell', 'pwsh', 'cmd', 'server'];
  const cliShellName = (v: unknown) => t(`hosts.fields.cli_shell_${CLI_SHELLS.includes(v as CliShell) ? (v as CliShell) : 'powershell'}`);
  const cliShellHint = $derived(inherited(folders, startFolder, 'cli_shell'));
  const fontHint = $derived(inherited(folders, startFolder, 'terminal_font_size'));
  const settingsTerm = $derived(ui.doc?.settings.ssh_term ?? 'xterm-256color');
  const settingsFont = $derived(ui.doc?.settings.terminal_font_size ?? 13);
  const legacyHint = $derived(inherited(folders, startFolder, 'ssh_legacy'));
  // Sections by protocol; a folder (`null`) shows all of them.
  const forSsh = $derived(protocol === null || protocol === 'ssh');
  const forRdp = $derived(protocol === null || protocol === 'rdp');
  const forFtp = $derived(protocol === null || protocol === 'ftp');
  const ftpHint = $derived(inherited(folders, startFolder, 'ftp_plain'));
  const audioHint = $derived(inherited(folders, startFolder, 'rdp_audio'));
  const clipboardHint = $derived(inherited(folders, startFolder, 'rdp_clipboard'));
  const scaleHint = $derived(inherited(folders, startFolder, 'rdp_scale'));
  const audioName = (v: unknown) => (v ? t('hosts.fields.audio_play') : t('hosts.fields.audio_off'));
  const clipboardName = (v: unknown) => (v ? t('hosts.fields.clipboard_on') : t('hosts.fields.clipboard_off'));
  const scaleName = (v: unknown) => (v ? t('hosts.fields.scale_on') : t('hosts.fields.scale_off'));
  const ftpName = (v: unknown) => (v ? t('hosts.fields.ftp_plain_option') : t('hosts.fields.ftp_tls_option'));
  const yesNo = (v: unknown) => (v ? t('hosts.fields.yes_lower') : t('hosts.fields.no_lower'));
  /** The "Inherit" option with the inherited value (or "no" when no level sets it). */
  const inheritOption = (hintValue: { value: unknown } | null) => t('hosts.fields.inherit_value', { value: hintValue ? yesNo(hintValue.value) : t('hosts.fields.no_lower') });
</script>

{#if section === 'login'}
<div class="field">
  <label for="f-user">{t('hosts.fields.username')}</label>
  <input id="f-user" type="text" bind:value={fields.username} autocomplete="off" />
  {#if !fields.username && protocol !== 'vnc' && hint('username')}<span class="hint"><Icon name="route" size={12} /> {hint('username')}</span>{/if}
  {#if protocol === 'vnc'}<span class="hint">{t('hosts.fields.vnc_username_note')}</span>{/if}
</div>

{#if forRdp}
  <div class="field">
    <label for="f-domain">{t('hosts.fields.domain')}</label>
    <input id="f-domain" type="text" bind:value={fields.domain} autocomplete="off" />
    {#if !fields.domain && hint('domain')}<span class="hint"><Icon name="route" size={12} /> {hint('domain')}</span>{/if}
  </div>
{/if}

<div class="field">
  <label for="f-pw">{t('common.password')}</label>
  <input id="f-pw" type="password" bind:value={fields.password} autocomplete="new-password"
    placeholder={fields.has_password ? t('hosts.fields.password_placeholder_saved') : t(protocol === null || protocol === 'ssh' ? 'hosts.fields.password_placeholder_empty' : 'hosts.fields.password_placeholder_inherit')} disabled={fields.clear_password} />
  {#if fields.has_password}
    <span class="hint">
      <Icon name="key" size={12} />
      {fields.clear_password ? t('hosts.fields.password_will_be_removed') : t('hosts.fields.password_is_saved')}
      <button type="button" class="link" onclick={() => (fields.clear_password = !fields.clear_password)}>
        {fields.clear_password ? t('hosts.fields.undo') : t('common.delete')}
      </button>
    </span>
  {/if}
  {#if inheritedPw && (!fields.has_password || fields.clear_password)}
    <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.password_inherited', { from: inheritedPw })}</span>
  {/if}
</div>

{#if forSsh}
  <div class="field">
    <label for="f-key">{t('hosts.fields.ssh_key')}</label>
    {#if fields.has_ssh_key}
      <span class="hint mono">
        <Icon name="key" size={12} /> {fields.ssh_key_algorithm} {fields.ssh_key_fingerprint}
      </span>
      <span class="hint">
        {fields.clear_ssh_key ? t('hosts.fields.key_will_be_removed') : t('hosts.fields.key_is_saved')}
        <button type="button" class="link" onclick={() => (fields.clear_ssh_key = !fields.clear_ssh_key)}>
          {fields.clear_ssh_key ? t('hosts.fields.undo') : t('common.delete')}
        </button>
      </span>
    {/if}
    <textarea id="f-key" class="mono" rows="4" bind:value={fields.ssh_key} autocomplete="off" spellcheck="false"
      disabled={fields.clear_ssh_key}
      placeholder={fields.has_ssh_key ? t('hosts.fields.key_placeholder_replace') : t('hosts.fields.key_placeholder_paste')}></textarea>
    <div>
      <button type="button" class="btn" disabled={fields.clear_ssh_key} onclick={() => keyFile?.click()}>{t('hosts.fields.key_load_file')}</button>
      <input bind:this={keyFile} type="file" hidden onchange={loadKeyFile} />
    </div>
    {#if keyError}<span class="error"><Icon name="alert" size={12} /> {keyError}</span>{/if}
    <!-- The field is visible as soon as a key is typed in: the passphrase of an encrypted key
         can be given right away, not only after a failed save. -->
    {#if keyPassphraseNeeded || fields.ssh_key?.trim()}
      <label for="f-key-pass">{t('hosts.fields.key_passphrase')}</label>
      <input id="f-key-pass" type="password" bind:value={fields.ssh_key_passphrase} autocomplete="off" />
    {/if}
    <span class="hint">{t('hosts.fields.key_encrypted_note')}</span>
    {#if inheritedKey && (fields.clear_ssh_key || (!fields.has_ssh_key && !fields.ssh_key?.trim()))}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.key_inherited', { from: inheritedKey.from })} <span class="mono">{inheritedKey.algorithm} {inheritedKey.fingerprint}</span></span>
    {/if}
  </div>
  <div class="field">
    <label for="f-key-path">{t('hosts.fields.key_path')}</label>
    <div class="path-row">
      <input id="f-key-path" type="text" class="mono" bind:value={fields.ssh_key_path} autocomplete="off"
        placeholder={t(isWindows() ? 'hosts.fields.key_path_placeholder_win' : 'hosts.fields.key_path_placeholder')} />
      <PathPickButton kind="file" title={t('hosts.fields.key_path')} current={fields.ssh_key_path ?? ''} onpick={(p) => (fields.ssh_key_path = p)} />
    </div>
    {#if !fields.ssh_key_path && hint('ssh_key_path')}<span class="hint"><Icon name="route" size={12} /> {hint('ssh_key_path')}</span>{/if}
    <span class="hint">{t('hosts.fields.key_path_note')}</span>
    <span class="hint">{t('hosts.fields.login_order')}</span>
  </div>
{/if}

{#if forRdp}
  <div class="field">
    <label for="f-krb">{t('hosts.fields.kerberos')}</label>
    <!-- Three states: "no" must be selectable explicitly to turn off Kerberos inherited from a folder. -->
    <select id="f-krb" value={fields.rdp_kerberos === null ? 'inherit' : fields.rdp_kerberos ? 'yes' : 'no'}
      onchange={(e) => { const v = e.currentTarget.value; fields.rdp_kerberos = v === 'inherit' ? null : v === 'yes'; }}>
      <option value="inherit">{inheritOption(kerberosHint)}</option>
      <option value="yes">{t('common.yes')}</option>
      <option value="no">{t('hosts.fields.kerberos_no')}</option>
    </select>
    {#if fields.rdp_kerberos === null && kerberosHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: kerberosHint.from, value: yesNo(kerberosHint.value) })}</span>
    {/if}
    <span class="hint">{t('hosts.fields.kerberos_note')}</span>
  </div>
  {#if fields.rdp_kerberos ?? kerberosHint?.value}
    <div class="field">
      <label for="f-kdc">{t('hosts.fields.kdc')}</label>
      <input id="f-kdc" type="text" bind:value={fields.rdp_kdc} placeholder={t('hosts.fields.kdc_placeholder')} class="mono" />
      {#if !fields.rdp_kdc && hint('rdp_kdc')}<span class="hint"><Icon name="route" size={12} /> {hint('rdp_kdc')}</span>{/if}
    </div>
  {/if}
{/if}
{:else if section === 'connection'}
<div class="field">
  <label for="f-port">{t('hosts.fields.port')}</label>
  <input id="f-port" type="number" min="1" max="65535" bind:value={fields.port}
    placeholder={protocol === 'rdp' ? '3389' : protocol === 'ssh' ? '22' : protocol === 'ftp' ? '21' : protocol === 'vnc' ? '5900' : t('hosts.fields.port_placeholder')} />
  {#if fields.port === null && hint('port')}<span class="hint"><Icon name="route" size={12} /> {hint('port')}</span>{/if}
</div>

{#if protocol !== 'ftp'}
<div class="field">
  <label for="f-jump">{t('hosts.fields.jump')}</label>
  <select id="f-jump" bind:value={fields.jump_host}>
    <option value={null}>{hint('jump_host') ? t('hosts.fields.inherit') : t('hosts.fields.jump_none')}</option>
    {#each jumpCandidates as h (h.id)}<option value={h.id}>{h.name} ({h.address})</option>{/each}
  </select>
  {#if fields.jump_host === null && hint('jump_host')}
    {@const own = inherited(folders, startFolder, 'jump_host')}
    {@const v = inherited(folders, startFolder, 'jump_host', selfId ?? undefined)}
    {#if v}
      <span class="hint">
        <Icon name="route" size={12} />
        {own?.value === selfId
          ? t('hosts.fields.jump_inherited_skipped', { from: v.from, name: hosts.find((h) => h.id === v.value)?.name ?? '?', folder: own?.from ?? '' })
          : t('hosts.fields.jump_inherited', { from: v.from, name: hosts.find((h) => h.id === v.value)?.name ?? '?' })}
      </span>
    {:else}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.jump_self', { from: own?.from ?? '' })}</span>
    {/if}
  {/if}
  {#if protocol === 'rdp'}<span class="hint">{t('hosts.fields.jump_cli_note')}</span>{/if}
  {#if protocol === 'vnc'}
    <span class="hint">{t('hosts.fields.jump_vnc_note')}</span>
    <span class="hint"><Icon name="alert" size={12} /> {t('hosts.fields.vnc_unencrypted')}</span>
  {/if}
  {#if protocol === null}<span class="hint">{t('hosts.fields.jump_ftp_note')}</span>{/if}
</div>
{/if}

{#if forFtp}
  <div class="field">
    <label for="f-ftp">{t('hosts.fields.ftp_security')}</label>
    <!-- Three states as with Kerberos: FTPS can be set explicitly against plain FTP from a folder. -->
    <select id="f-ftp" value={fields.ftp_plain === null ? 'inherit' : fields.ftp_plain ? 'plain' : 'tls'}
      onchange={(e) => { const v = e.currentTarget.value; fields.ftp_plain = v === 'inherit' ? null : v === 'plain'; }}>
      <option value="inherit">{t('hosts.fields.inherit_value', { value: ftpName(ftpHint?.value ?? false) })}</option>
      <option value="tls">{t('hosts.fields.ftp_tls_option')}</option>
      <option value="plain">{t('hosts.fields.ftp_plain_option')}</option>
    </select>
    {#if fields.ftp_plain === null && ftpHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: ftpHint.from, value: ftpName(ftpHint.value) })}</span>
    {/if}
    {#if fields.ftp_plain ?? ftpHint?.value}
      <span class="hint"><Icon name="alert" size={12} /> {t('hosts.fields.ftp_plain_warning')}</span>
    {/if}
    <span class="hint">{t('hosts.fields.ftp_note')}</span>
  </div>
{/if}

{#if forSsh}
  <div class="field">
    <label for="f-legacy">{t('hosts.fields.legacy')}</label>
    <!-- Three states as with Kerberos: "no" turns off the setting inherited from a folder. -->
    <select id="f-legacy" value={fields.ssh_legacy === null ? 'inherit' : fields.ssh_legacy ? 'yes' : 'no'}
      onchange={(e) => { const v = e.currentTarget.value; fields.ssh_legacy = v === 'inherit' ? null : v === 'yes'; }}>
      <option value="inherit">{inheritOption(legacyHint)}</option>
      <option value="yes">{t('hosts.fields.legacy_allow')}</option>
      <option value="no">{t('hosts.fields.legacy_deny')}</option>
    </select>
    {#if fields.ssh_legacy === null && legacyHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: legacyHint.from, value: yesNo(legacyHint.value) })}</span>
    {/if}
    <span class="hint">{t('hosts.fields.legacy_note')}</span>
  </div>
{/if}

{#if forRdp}
  <div class="field">
    <label for="f-profile">{t('hosts.fields.profile')}</label>
    <select id="f-profile" value={fields.rdp_profile ?? 'inherit'}
      onchange={(e) => { const v = e.currentTarget.value; fields.rdp_profile = v === 'inherit' ? null : (v as 'fast' | 'slow'); }}>
      <option value="inherit">{t('hosts.fields.inherit_value', { value: profileName(profileHint?.value ?? ui.doc?.settings.rdp_profile ?? 'fast') })}</option>
      <option value="fast">{t('hosts.fields.profile_fast_option')}</option>
      <option value="slow">{t('hosts.fields.profile_slow_option')}</option>
    </select>
    {#if fields.rdp_profile === null}
      <span class="hint"><Icon name="route" size={12} />
        {profileHint ? t('hosts.fields.inherited_from', { from: profileHint.from, value: profileName(profileHint.value) }) : t('hosts.fields.profile_from_app', { value: profileName(ui.doc?.settings.rdp_profile ?? 'fast') })}
      </span>
    {/if}
    <span class="hint">{t('hosts.fields.profile_note')}</span>
  </div>
  <div class="field">
    <label for="f-scale">{t('hosts.fields.scale')}</label>
    <!-- Without a value on any level the desktop follows the window (the default). -->
    <select id="f-scale" value={fields.rdp_scale === null ? 'inherit' : fields.rdp_scale ? 'yes' : 'no'}
      onchange={(e) => { const v = e.currentTarget.value; fields.rdp_scale = v === 'inherit' ? null : v === 'yes'; }}>
      <option value="inherit">{t('hosts.fields.inherit_value', { value: scaleName(scaleHint?.value ?? false) })}</option>
      <option value="no">{t('hosts.fields.scale_off_option')}</option>
      <option value="yes">{t('hosts.fields.scale_on_option')}</option>
    </select>
    {#if fields.rdp_scale === null && scaleHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: scaleHint.from, value: scaleName(scaleHint.value) })}</span>
    {/if}
    <span class="hint">{t('hosts.fields.scale_note')}</span>
  </div>
{/if}

{#if forRdp}
  <div class="field">
    <label for="f-cli-port">{t('hosts.fields.cli_port')}</label>
    <input id="f-cli-port" type="number" min="1" max="65535" bind:value={fields.cli_port} placeholder="22" />
    {#if fields.cli_port === null && hint('cli_port')}<span class="hint"><Icon name="route" size={12} /> {hint('cli_port')}</span>{/if}
  </div>
  <div class="field">
    <label for="f-cli-shell">{t('hosts.fields.cli_shell')}</label>
    <select id="f-cli-shell" value={fields.cli_shell ?? 'inherit'}
      onchange={(e) => { const v = e.currentTarget.value; fields.cli_shell = v === 'inherit' ? null : (v as CliShell); }}>
      <option value="inherit">{t('hosts.fields.inherit_value', { value: cliShellName(cliShellHint?.value ?? 'powershell') })}</option>
      {#each CLI_SHELLS as v (v)}<option value={v}>{cliShellName(v)}</option>{/each}
    </select>
    {#if fields.cli_shell === null && cliShellHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: cliShellHint.from, value: cliShellName(cliShellHint.value) })}</span>
    {/if}
    <span class="hint">{t('hosts.fields.cli_note')}</span>
  </div>
{/if}
{:else if section === 'terminal'}
{#if forSsh}
  <div class="field">
    <label for="f-term">{t('hosts.fields.term')}</label>
    <input id="f-term" type="text" class="mono" list="f-term-list" bind:value={fields.ssh_term} autocomplete="off"
      placeholder={settingsTerm} maxlength="64" />
    <datalist id="f-term-list">
      <option value="xterm-256color"></option>
      <option value="xterm"></option>
      <option value="vt220"></option>
      <option value="vt100"></option>
      <option value="aixterm"></option>
      <option value="ansi"></option>
    </datalist>
    {#if !fields.ssh_term}<span class="hint"><Icon name="route" size={12} /> {hint('ssh_term') ?? t('hosts.fields.term_from_settings', { value: settingsTerm })}</span>{/if}
    <span class="hint">{t('hosts.fields.term_note')}</span>
  </div>
  <div class="field">
    <label for="f-scheme">{t('hosts.fields.scheme')}</label>
    <select id="f-scheme" bind:value={fields.terminal_scheme}>
      <option value={null}>{hint('terminal_scheme') ? t('hosts.fields.inherit') : t('hosts.fields.inherit_default_settings')}</option>
      {#each Object.entries(SCHEMES) as [id, name] (id)}<option value={id}>{name}</option>{/each}
    </select>
    {#if fields.terminal_scheme === null && hint('terminal_scheme')}
      <span class="hint"><Icon name="route" size={12} /> {hint('terminal_scheme', (v) => SCHEMES[v] ?? v)}</span>
    {/if}
  </div>
  <div class="field">
    <label for="f-font">{t('hosts.fields.font_size')}</label>
    <input id="f-font" type="number" min="9" max="32" bind:value={fields.terminal_font_size}
      placeholder={String(fontHint?.value ?? settingsFont)} />
    {#if fields.terminal_font_size === null}
      <span class="hint"><Icon name="route" size={12} />
        {fontHint ? t('hosts.fields.font_inherited', { from: fontHint.from, value: String(fontHint.value) }) : t('hosts.fields.font_from_settings', { value: settingsFont })}
      </span>
    {/if}
    <span class="hint">{t('hosts.fields.font_note')}</span>
  </div>
  <div class="field">
    <label for="f-login-cmd">{t('hosts.fields.login_cmd')}</label>
    <input id="f-login-cmd" type="text" class="mono" maxlength="1024" bind:value={fields.ssh_login_command}
      autocomplete="off" spellcheck="false" placeholder={t('hosts.fields.login_cmd_placeholder')} />
    {#if !fields.ssh_login_command && hint('ssh_login_command')}<span class="hint"><Icon name="route" size={12} /> {hint('ssh_login_command')}</span>{/if}
    <span class="hint">{t('hosts.fields.login_cmd_note')}</span>
    <span class="hint"><Icon name="alert" size={12} /> {t('hosts.fields.login_cmd_warning')}</span>
  </div>
{/if}
{:else if section === 'redirects'}
{#if forRdp}
  <div class="field">
    <label for="f-audio">{t('hosts.fields.audio')}</label>
    <!-- Without a value on any level the sound plays (the default). -->
    <select id="f-audio" value={fields.rdp_audio === null ? 'inherit' : fields.rdp_audio ? 'yes' : 'no'}
      onchange={(e) => { const v = e.currentTarget.value; fields.rdp_audio = v === 'inherit' ? null : v === 'yes'; }}>
      <option value="inherit">{t('hosts.fields.inherit_value', { value: audioName(audioHint?.value ?? true) })}</option>
      <option value="yes">{t('hosts.fields.audio_play_option')}</option>
      <option value="no">{t('hosts.fields.audio_off_option')}</option>
    </select>
    {#if fields.rdp_audio === null && audioHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: audioHint.from, value: audioName(audioHint.value) })}</span>
    {/if}
    <span class="hint">{t('hosts.fields.audio_note')}</span>
  </div>
  <div class="field">
    <label for="f-clipboard">{t('hosts.fields.clipboard')}</label>
    <!-- Without a value on any level the clipboard is shared (the default). -->
    <select id="f-clipboard" value={fields.rdp_clipboard === null ? 'inherit' : fields.rdp_clipboard ? 'yes' : 'no'}
      onchange={(e) => { const v = e.currentTarget.value; fields.rdp_clipboard = v === 'inherit' ? null : v === 'yes'; }}>
      <option value="inherit">{t('hosts.fields.inherit_value', { value: clipboardName(clipboardHint?.value ?? true) })}</option>
      <option value="yes">{t('hosts.fields.clipboard_on_option')}</option>
      <option value="no">{t('hosts.fields.clipboard_off_option')}</option>
    </select>
    {#if fields.rdp_clipboard === null && clipboardHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: clipboardHint.from, value: clipboardName(clipboardHint.value) })}</span>
    {/if}
    <span class="hint">{t('hosts.fields.clipboard_note')}</span>
  </div>
  <div class="field">
    <label for="f-webauthn">{t('hosts.fields.webauthn')}</label>
    <!-- Three states as with Kerberos: "no" turns off the redirection inherited from a folder. -->
    <select id="f-webauthn" value={fields.rdp_webauthn === null ? 'inherit' : fields.rdp_webauthn ? 'yes' : 'no'}
      onchange={(e) => { const v = e.currentTarget.value; fields.rdp_webauthn = v === 'inherit' ? null : v === 'yes'; }}>
      <option value="inherit">{inheritOption(webauthnHint)}</option>
      <option value="yes">{t('hosts.fields.redirect')}</option>
      <option value="no">{t('hosts.fields.no_redirect')}</option>
    </select>
    {#if fields.rdp_webauthn === null && webauthnHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: webauthnHint.from, value: yesNo(webauthnHint.value) })}</span>
    {/if}
    <span class="hint">{t('hosts.fields.webauthn_note')}</span>
  </div>
  <div class="field">
    <label for="f-smartcard">{t('hosts.fields.smartcard')}</label>
    <select id="f-smartcard" value={fields.rdp_smartcard ?? 'inherit'}
      onchange={(e) => { const v = e.currentTarget.value; fields.rdp_smartcard = v === 'inherit' ? null : (v as 'off' | 'on' | 'neutral'); }}>
      <option value="inherit">{t('hosts.fields.inherit_value', { value: cardName(cardHint?.value) })}</option>
      <option value="on">{t('hosts.fields.smartcard_on')}</option>
      <option value="neutral">{t('hosts.fields.smartcard_neutral')}</option>
      <option value="off">{t('hosts.fields.no_redirect')}</option>
    </select>
    {#if fields.rdp_smartcard === null && cardHint}
      <span class="hint"><Icon name="route" size={12} /> {t('hosts.fields.inherited_from', { from: cardHint.from, value: cardName(cardHint.value) })}</span>
    {/if}
    <span class="hint">{t('hosts.fields.smartcard_note')}</span>
  </div>
{/if}
{/if}

<style>
  /* Hints, errors and protocol-dependent groups fade in when they appear (opacity only, no lingering transform). */
  @keyframes fade-in { from { opacity: 0; } }
  .hint, .error, .field { animation: fade-in var(--dur) var(--ease-out); }
  .path-row { display: flex; gap: 8px; align-items: center; }
  .link { background: none; border: none; padding: 0; text-decoration: underline; color: var(--text); font-size: 12px; }
</style>
