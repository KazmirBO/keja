import { Channel, invoke } from '@tauri-apps/api/core';
import { createAcker } from './sshAck';
import type { ExportDone, ImportFormat, ImportReport, ImportSummary, Parts } from './transfer';
import type { SyncDiff } from './syncDiff';
import type { MergeKey, MergePick, MergePlan } from './syncMerge';
import type { RemoteList } from './remoteTree';

export type Protocol = 'ssh' | 'rdp' | 'ftp' | 'vnc';
export type Id = string;

export type RdpProfile = 'fast' | 'slow';
export type RdpKeys = 'never' | 'fullscreen' | 'always';

/**
 * Redirection of card readers into the RDP session: off, under their real names or under neutral
 * names.
 */
export type RdpSmartcard = 'off' | 'on' | 'neutral';

/**
 * Shell of the CLI console of a Windows host (SSH): a fixed list, the backend turns it into a
 * command.
 */
export type CliShell = 'powershell' | 'pwsh' | 'cmd' | 'server';

export interface FieldsIo {
  port: number | null;
  username: string | null;
  domain: string | null;
  jump_host: Id | null;
  terminal_scheme: string | null;
  rdp_multimon: boolean | null;
  rdp_kerberos: boolean | null;
  rdp_kdc: string | null;
  /** RDP connection profile; `null` inherits from the folder or from the settings. */
  rdp_profile: RdpProfile | null;
  /** Redirection of security keys (WebAuthn) into the RDP session; `null` inherits from the
   *  folder. */
  rdp_webauthn: boolean | null;
  rdp_audio: boolean | null;
  rdp_clipboard: boolean | null;
  rdp_scale: boolean | null;
  /** Redirection of smart card readers into the RDP session; `null` inherits from the folder. */
  rdp_smartcard: RdpSmartcard | null;
  has_password: boolean;
  /** Input only. */
  password?: string | null;
  clear_password?: boolean;
  /** Path to the private key file; `null` inherits from the folder. */
  ssh_key_path: string | null;
  /** Terminal type reported to the SSH server (TERM); `null` inherits, and with nothing set it is
   *  `xterm-256color`. */
  ssh_term: string | null;
  /** Legacy SSH algorithms for old servers; `null` inherits from the folder. */
  ssh_legacy: boolean | null;
  /** Output only: a key stored in the hosts file at this level. */
  has_ssh_key: boolean;
  ssh_key_algorithm: string | null;
  ssh_key_fingerprint: string | null;
  /** Input only: text of the key to import. */
  ssh_key?: string | null;
  /** Input only: passphrase of the imported key. */
  ssh_key_passphrase?: string | null;
  clear_ssh_key?: boolean;
  /** Terminal font size (px); `null` inherits from the folder or from the program settings. */
  terminal_font_size: number | null;
  /** Command after login (SSH, target only); `null` inherits from the folder. */
  ssh_login_command: string | null;
  /** Port of the CLI console (SSH) of an RDP host; `null` inherits, and with nothing set it is
   *  22. */
  cli_port: number | null;
  /** Shell of the CLI console of an RDP host; `null` inherits, and with nothing set it is
   *  Windows PowerShell. */
  cli_shell: CliShell | null;
  /** Plain FTP without TLS; `null` inherits, and with nothing set it is explicit FTPS. */
  ftp_plain: boolean | null;
}

/** `position`: place among the siblings in the custom order of the tree (`TreeSort` `custom`). */
export interface FolderView { id: Id; name: string; parent: Id | null; fields: FieldsIo; position?: number | null }
/** Port forward saved with an SSH host: local (`ssh -L`), remote (`ssh -R`) or dynamic (SOCKS5,
 *  `ssh -D`). Host-only, not inherited. */
export type ForwardKind = 'local' | 'remote' | 'dynamic';
export interface Forward {
  kind: ForwardKind;
  /** Listening address: on this computer for local and dynamic, on the server for remote. */
  bind: string; port: number;
  /** Target of a local or remote forward; empty and 0 for a dynamic one. */
  host?: string; host_port?: number;
  enabled: boolean;
}
/** State of a forward in a running session. */
export interface ForwardStatus {
  forward: Forward; listening: number | null; error: string | null;
  /** Not started, because it opens this computer to others and its user has not allowed it here. */
  waiting: boolean;
}
export interface HostView {
  id: Id; name: string; address: string; protocol: Protocol; folder: Id | null;
  favorite: boolean; notes: string; fields: FieldsIo; position?: number | null;
  /** Missing in data from versions without forwards. */
  forwards?: Forward[];
}
/** Order of the host tree: by name A-Z, Z-A, or the order set by dragging. */
export type TreeSort = 'name' | 'name_desc' | 'custom';
export type TerminalFont = 'bundled' | 'system' | 'iosevka' | 'custom';
export type CursorShape = 'block' | 'bar' | 'underline';

export interface Settings {
  theme: 'dark' | 'light' | 'system';
  terminal_font_size: number;
  terminal_scheme: string;
  shortcuts: Record<string, string>;
  /** Default RDP connection profile when no level of the tree sets one. */
  rdp_profile: RdpProfile;
  /** When an RDP session captures keys (application and system shortcuts). */
  rdp_keys: RdpKeys;
  terminal_font: TerminalFont;
  /** Name of an installed font family for `terminal_font: 'custom'`. */
  terminal_font_custom: string;
  terminal_cursor: CursorShape;
  terminal_cursor_blink: boolean;
  /** Length of the scrollback in rows. */
  terminal_scrollback: number;
  terminal_copy_on_select: boolean;
  terminal_paste_right_click: boolean;
  /** TERM when neither the host nor a folder sets it. */
  ssh_term: string;
  confirm_close_tab: boolean;
  confirm_quit: boolean;
  /** SSH keepalive interval in seconds; 0 turns it off. */
  ssh_keepalive_secs: number;
  /** Automatic lock after this many minutes of inactivity; 0 turns it off. */
  auto_lock_minutes: number;
  tree_sort: TreeSort;
}
export const defaultSettings = (): Settings => ({
  theme: 'system', terminal_font_size: 13, terminal_scheme: 'default', shortcuts: {},
  rdp_profile: 'fast', rdp_keys: 'never', terminal_font: 'bundled', terminal_font_custom: '', terminal_cursor: 'block',
  terminal_cursor_blink: true, terminal_scrollback: 5000, terminal_copy_on_select: false,
  terminal_paste_right_click: false, ssh_term: 'xterm-256color', confirm_close_tab: true,
  confirm_quit: true, ssh_keepalive_secs: 30, auto_lock_minutes: 0, tree_sort: 'name',
});
/**
 * State of the second factor for opening the file; the secret and the backup codes stay in the
 * backend.
 */
export interface MfaView { totp: boolean; recovery_left: number }
/** A registered hardware key; `id` only points at the key when removing it. */
export interface KeyView { id: string; name: string }
export interface KeyStatus {
  /** Whether the program supports hardware keys on this system. */
  available: boolean;
  /** Who asks for the key PIN: `app` (a field in the program) or `system` (a system window). */
  pin: 'app' | 'system' | null;
  max: number;
  keys: KeyView[];
  /** Whether the file has a recovery code. */
  recovery: boolean;
  /** Removal in progress (`id` is a key or `CODE_ID`): names of the keys that still have to be touched. */
  removal: { id: string; waiting: string[] } | null;
}
/** Identifier of the recovery code in the place of a key (`keyRemove`, `KeyStatus.removal`). */
export const CODE_ID = 'recovery';
/** A command snippet (`model::snippet`): `enter` presses Enter after the text. */
export interface Snippet { id: Id; name: string; text: string; enter: boolean }
export interface SnippetInput { id: Id | null; name: string; text: string; enter: boolean }
export interface DocView { folders: FolderView[]; hosts: HostView[]; settings: Settings; trusted_count: number; mfa: MfaView; snippets: Snippet[] }

export type VaultState = 'missing' | 'locked' | 'unlocked';
/** What the system picker (`pick_path`) selects. */
export type PickKind = 'folder' | 'file';

/** A trusted SSH host key, a certificate or an accepted VNC address from the hosts file. */
export interface TrustedKey { protocol: Protocol; host: string; port: number; algorithm: string; fingerprint: string;
  /** The bastion (address and port) the server was reached through; missing for a direct connection. */
  via?: string }

export interface TrustRequest {
  id: string; protocol: Protocol; host: string; port: number; algorithm: string; fingerprint: string; previous: string | null;
  /** Name of the host on the list and the bastion on the way to it. */
  name: string; via: string | null;
}

/**
 * A question from the SSH server at login (keyboard-interactive). The texts come from the server.
 */
export interface ServerPromptRequest {
  id: string; host: string; port: number; username: string; name: string; instructions: string;
  fields: { prompt: string; echo: boolean }[];
}

export type ShellControl = { t: 'exit'; code: number } | { t: 'closed' };

export const emptyFields = (): FieldsIo => ({
  port: null, username: null, domain: null, jump_host: null,
  terminal_scheme: null, rdp_multimon: null, rdp_kerberos: null, rdp_kdc: null, rdp_profile: null, rdp_webauthn: null, rdp_smartcard: null, rdp_audio: null, rdp_clipboard: null, rdp_scale: null, has_password: false,
  ssh_key_path: null, ssh_term: null, ssh_legacy: null, has_ssh_key: false, ssh_key_algorithm: null, ssh_key_fingerprint: null,
  terminal_font_size: null, ssh_login_command: null, cli_port: null, cli_shell: null, ftp_plain: null,
});

/** The backend returns errors as text; we reduce everything to `string`. */
const call = async <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
  }
};

export type SyncStatus = 'no_file' | 'in_sync' | 'local_changes' | 'remote_changes' | 'conflict';
/**
 * `mergeable`: in a conflict, the two versions can be merged; `merge_refused` says why not.
 * `keep_notes`: what keeping one whole version does to the security keys and the recovery code.
 * `review`: with `remote_changes`, the program cannot tell that the version in the folder contains the
 * local changes, so the user has to choose which version to keep.
 */
export interface SyncView { folder: string | null; status: SyncStatus | null; mergeable: boolean; merge_refused: string | null; keep_notes: { local: string | null; remote: string | null }; review: boolean; error: string | null }
/** `save`: from before one of the last saves; `download`: replaced by the last download from the sync
 *  folder; `day`: from before the first save of a day, whose number (days since the epoch, UTC) is
 *  `n`. `modified` is the time when the version itself was saved, in a daily copy an earlier day. */
export interface BackupInfo { n: number; kind: 'save' | 'download' | 'day'; modified: number; size: number }
/** Copy of the hosts file that opens with an earlier password or key list (`remote`: in the sync
 *  folder). */
export interface OldCopy { name: string; remote: boolean }
/** `folder_error`: why the sync folder could not be checked; `copies` then has only the local ones. */
export interface OldCopies { copies: OldCopy[]; folder_error: string | null }
/** Backup offered on the unlock screen when the hosts file is absent (`missing`) or damaged. */
export interface BackupRescue { n: number; modified: number; missing: boolean }
export interface LocalConfig { log_sessions: boolean; rdp_clipboard: boolean; hardware_acceleration: boolean; logs_dir: string; backup_count: number; check_updates: boolean; prerelease_updates: boolean;
  /** Saved language choice (`en` or `pl`); `null` when the user has not chosen yet. */
  language: string | null;
  /** The settings were damaged at the start and are the defaults now; `kept` names the previous file. */
  reset: { kept: string | null } | null }
export interface QuitRequest { sessions: number }
/** How this copy of the program can be updated; `command` only for `portage`. */
export interface UpdateMethod { kind: 'installer' | 'deb' | 'portage' | 'restart' | 'dmg' | 'page'; command: string | null }
export interface UpdateProgress { bytes: number; total: number }
export interface LinkView {
  protocol: Protocol; host: string; port: number | null; username: string | null;
  /** Port from the link or the default for the protocol (the backend decides). */
  resolved_port: number;
  domain: string | null; matching_host: Id | null;
}

export const api = {
  vaultState: () => call<VaultState>('vault_state'),
  createVault: (password: string) => call<void>('create_vault', { password }),
  // First run with a file from another computer: the encrypted bytes go as a raw body, the
  // interface does not interpret them. The file stays locked and waits for a normal unlock.
  adoptVault: async (data: Uint8Array): Promise<void> => {
    try {
      await invoke<void>('adopt_vault', data);
    } catch (e) {
      throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
    }
  },
  /** Sets aside a freshly adopted file (wrong file or unknown password); returns its new path. */
  discardAdopted: () => call<string>('discard_adopted'),
  unlock: (password: string) => call<void>('unlock', { password }),
  /** Second step of unlocking a file that requires a TOTP code or a backup code. */
  unlockTotp: (code: string) => call<void>('unlock_totp', { code }),
  totpBegin: () => call<{ secret: string; uri: string }>('totp_begin'),
  /** Turns on the code requirement; returns backup codes to show once. */
  totpEnable: (code: string) => call<string[]>('totp_enable', { code }),
  totpDisable: (code: string) => call<void>('totp_disable', { code }),
  /** Second step of unlocking a file with a hardware key; `pin` only when the program asks for
   *  it. */
  unlockKey: (pin: string | null) => call<void>('unlock_key', { pin }),
  /** The same step with the recovery code in place of the key. */
  unlockRecovery: (code: string) => call<void>('unlock_recovery', { code }),
  keyStatus: () => call<KeyStatus>('key_status'),
  keyAdd: (pin: string | null, name: string) => call<KeyStatus>('key_add', { pin, name }),
  /** Removes a key or the recovery code (`CODE_ID`); a result with `removal` means it has to be called again with the next key. */
  keyRemove: (id: string, pin: string | null) => call<KeyStatus>('key_remove', { id, pin }),
  keyRemoveCancel: () => call<void>('key_remove_cancel'),
  /** Checks the connected key; returns the name it is registered under. */
  keyCheck: (pin: string | null) => call<string>('key_check', { pin }),
  /** A new recovery code to show once; `recoveryConfirm` with its last group saves it. */
  recoveryBegin: () => call<string>('recovery_begin'),
  recoveryConfirm: (lastGroup: string) => call<KeyStatus>('recovery_confirm', { lastGroup }),
  /** Drops a shown code that will not be confirmed. */
  recoveryCancel: () => call<void>('recovery_cancel'),
  /** Removes all keys, confirmed with the recovery code (lost keys). */
  recoveryResetKeys: (code: string) => call<KeyStatus>('recovery_reset_keys', { code }),
  lock: () => call<void>('lock'),
  changePassword: (old: string, nw: string) => call<void>('change_password', { old, new: nw }),
  getDoc: () => call<DocView>('get_doc'),
  listTrustedKeys: () => call<TrustedKey[]>('list_trusted_keys'),
  /** Removes the given trusted keys; returns the number removed. */
  removeTrustedKeys: (keys: TrustedKey[]) => call<number>('remove_trusted_keys', { keys }),
  saveFolder: (input: { id: Id | null; name: string; parent: Id | null; fields: FieldsIo }) =>
    call<Id>('save_folder', { input }),
  saveHost: (input: {
    id: Id | null; name: string; address: string; protocol: Protocol; folder: Id | null;
    notes: string; fields: FieldsIo;
    /** A new host as a copy of an existing one: the backend carries over the stored password and
     *  key of the source. */
    copy_from?: Id | null;
    /** Port forwards of an SSH host; leaving it out keeps the saved ones. */
    forwards?: Forward[];
  }) => call<Id>('save_host', { input }),
  deleteFolder: (id: Id) => call<number>('delete_folder', { id }),
  deleteHost: (id: Id) => call<void>('delete_host', { id }),
  moveHost: (id: Id, folder: Id | null) => call<void>('move_host', { id, folder }),
  moveFolder: (id: Id, parent: Id | null) => call<void>('move_folder', { id, parent }),
  /** Moves a host to `folder` and sets the custom order of that folder's hosts in one save. */
  placeHost: (id: Id, folder: Id | null, order: Id[]) => call<void>('place_host', { id, folder, order }),
  placeFolder: (id: Id, parent: Id | null, order: Id[]) => call<void>('place_folder', { id, parent, order }),
  setFavorite: (id: Id, favorite: boolean) => call<void>('set_favorite', { id, favorite }),
  saveSettings: (settings: Settings) => call<void>('save_settings', { settings }),
  saveSnippet: (input: SnippetInput) => call<Id>('save_snippet', { input }),
  deleteSnippet: (id: Id) => call<void>('delete_snippet', { id }),
  syncStatus: () => call<SyncView>('sync_status'),
  syncSetFolder: (folder: string | null) => call<SyncView>('sync_set_folder', { folder }),
  syncRun: (keep?: 'local' | 'remote') => call<{ view: SyncView; locked: boolean }>('sync_run', { keep: keep ?? null }),
  syncDiff: () => call<SyncDiff>('sync_diff'),
  syncMergePlan: () => call<MergePlan>('sync_merge_plan'),
  syncMerge: (choices: { key: MergeKey; pick: MergePick }[], local: string, remote: string) =>
    call<{ view: SyncView; locked: boolean }>('sync_merge', { choices, local, remote }),
  listBackups: () => call<BackupInfo[]>('list_backups'),
  restoreBackup: (n: number, password: string) => call<void>('restore_backup', { n, password }),
  oldCopies: () => call<OldCopies>('old_copies'),
  deleteOldCopies: () => call<number>('delete_old_copies'),
  backupRescue: () => call<BackupRescue | null>('backup_rescue'),
  /** Returns the path under which the damaged file was kept (or `null` when there was no file). */
  rescueBackup: (n: number) => call<string | null>('rescue_backup', { n }),
  getDiagnostics: () => call<string[]>('get_diagnostics'),
  clearDiagnostics: () => call<void>('clear_diagnostics'),
  getLocalConfig: () => call<LocalConfig>('get_local_config'),
  setCheckUpdates: (enabled: boolean) => call<void>('set_check_updates', { enabled }),
  setPrereleaseUpdates: (enabled: boolean) => call<void>('set_prerelease_updates', { enabled }),
  /** Saves the interface language for this computer (`pl` or `en`); also works with the file locked. */
  setLanguage: (language: string) => call<void>('set_language', { language }),
  /** Tells the backend which language the interface runs in (without saving a choice). */
  uiLanguage: (language: string) => call<void>('ui_language', { language }),
  openReleasesPage: () => call<void>('open_releases_page'),
  updateMethod: () => call<UpdateMethod>('update_method'),
  updateCancel: () => call<void>('update_cancel'),
  /** Installs the downloaded package. `restarting`: the program ends and starts again; `opened`: the
   *  disk image is open and the user moves the program. */
  updateInstall: () => call<'restarting' | 'opened'>('update_install'),
  /** Opens an http(s) link from the terminal in the system browser (the backend checks it). */
  openLink: (address: string) => call<void>('open_link', { address }),
  setRdpClipboard: (enabled: boolean) => call<void>('set_rdp_clipboard', { enabled }),
  setHardwareAcceleration: (enabled: boolean) => call<void>('set_hardware_acceleration', { enabled }),
  setBackupCount: (count: number) => call<void>('set_backup_count', { count }),
  userActivity: () => call<void>('user_activity'),
  answerQuit: (quit: boolean) => call<void>('answer_quit', { quit }),
  readClipboardText: () => call<string>('read_clipboard_text'),
  setLogSessions: (enabled: boolean) => call<void>('set_log_sessions', { enabled }),
  resolveLink: (url: string) => call<LinkView>('resolve_link', { url }),
  takePendingLink: () => call<string | null>('take_pending_link'),
  // System picker for a folder or a file; `null` when it was closed without a choice. Returns only
  // the path.
  pickPath: (kind: PickKind, title: string, current: string) =>
    call<string | null>('pick_path', { kind, title, current }),
  exportDefaultPath: () => call<string>('export_default_path'),
  exportHosts: (path: string, password: string, parts: Parts, folder: Id | null) =>
    call<ExportDone>('export_hosts', { path, password, parts, folder }),
  // The import file goes to the backend as encrypted bytes; the interface does not see its
  // contents.
  // `name` is the file name (it names the host of an `.rdp` file).
  importPreview: (data: Uint8Array, password: string, format: ImportFormat, name: string) =>
    call<ImportSummary>('import_preview', { data: Array.from(data), password, format, name }),
  importHosts: (data: Uint8Array, password: string, format: ImportFormat, name: string, parts: Parts, existing: 'skip' | 'update') =>
    call<ImportReport>('import_hosts', { data: Array.from(data), password, format, name, parts, existing }),
  answerTrust: (id: string, accept: boolean, remember: boolean) =>
    call<void>('answer_trust', { id, accept, remember }),
  /** Answers to the SSH server's question, one per field; `null` cancels the login. */
  answerSshPrompt: (id: string, answers: string[] | null) => call<void>('answer_ssh_prompt', { id, answers }),
  sshResize: (id: string, cols: number, rows: number) => call<void>('ssh_resize', { id, cols, rows }),
  /** States of the port forwards of an SSH session (empty without forwards). */
  sshForwards: (id: string) => call<ForwardStatus[]>('ssh_forwards', { id }),
  /** Starts the forward at `index` of `sshForwards` again; `allow` also remembers the user's agreement. */
  sshForwardStart: (id: string, index: number, allow: boolean) =>
    call<ForwardStatus[]>('ssh_forward_start', { id, index, allow }),
  /** Gives up a connection attempt that has not returned a session yet. */
  cancelConnect: (attempt: string) => call<void>('cancel_connect', { attempt }),
  sshClose: (id: string) => {
    // Closing a tab does not always end with a control message, so the document visibility listener
    // of this session is removed here as well.
    sshStops.get(id)?.();
    sshStops.delete(id);
    return call<void>('ssh_close', { id });
  },
  sshAck: (id: string, bytes: number) => call<void>('ssh_ack', { id, bytes }),
  /** Home directory on the server of the SSH session (opens the SFTP channel on first use). */
  sftpHome: (id: string) => call<string>('sftp_home', { id }),
  /** Starts a file upload; error `EXISTS:<name>` when the file exists and `overwrite` is false. */
  uploadStart: (id: string, dir: string, name: string, size: number, overwrite: boolean) =>
    call<string>('upload_start', { id, dir, name, size, overwrite }),
  uploadFinish: (upload: string) => call<void>('upload_finish', { upload }),
  uploadCancel: (upload: string) => call<void>('upload_cancel', { upload }),
  /** Current directory of the SSH session's shell; `null` when the server does not reveal it. */
  remoteCwd: (id: string) => call<string | null>('remote_cwd', { id }),
  /** Contents of a directory on the server of the SSH session (SFTP). */
  remoteList: (id: string, path: string) => call<RemoteList>('remote_list', { id, path }),
  /** Creates the folder `name` in `dir` on the server; returns its path. */
  remoteMkdir: (id: string, dir: string, name: string) => call<string>('remote_mkdir', { id, dir, name }),
  /** Gives the entry `path` the name `name` in the same directory; returns the new path. */
  remoteRename: (id: string, path: string, name: string) => call<string>('remote_rename', { id, path, name }),
  /** Counts what removing `path` would remove (the numbers for the question). `scan` is an identifier
   *  for `scanCancel`. */
  remoteRemoveScan: (id: string, path: string, scan: string) => call<RemovalPlan>('remote_remove_scan', { id, path, scan }),
  /** Removes `path` when it still has the confirmed numbers of items. */
  remoteRemove: (id: string, path: string, files: number, dirs: number) => call<void>('remote_remove', { id, path, files, dirs }),
  /** Scans a file or directory on the server before a download; `scan` as in `remoteRemoveScan`. */
  downloadPrepare: (id: string, path: string, scan: string) => call<DownloadPlan>('download_prepare', { id, path, scan }),
  /** Ends a walk over a directory whose window was closed. */
  scanCancel: (scan: string) => call<void>('scan_cancel', { scan }),
  downloadCancel: (token: string) => call<void>('download_cancel', { token }),
};

/** Result of the scan before a download (`download_prepare`). */
export interface DownloadPlan {
  token: string;
  name: string;
  kind: 'file' | 'dir';
  files: number;
  dirs: number;
  size: number;
  /** Files whose size the server did not say (not counted in `size`). */
  unsized_files: number;
  skipped_links: number;
  skipped_other: number;
  unreadable: number;
  default_path: string;
}

export type DownloadEvent =
  | { t: 'progress'; bytes: number; files: number }
  | { t: 'done'; path: string; files: number; renamed: number; unreadable: number; unnamed: number; cancelled: boolean }
  | { t: 'error'; message: string; files: number; path: string };

/** Starts a download: an error means nothing was created (e.g. the path is taken); the rest
 * arrives as events. */
export async function downloadStart(token: string, target: string, onEvent: (e: DownloadEvent) => void): Promise<void> {
  const channel = new Channel<DownloadEvent>();
  channel.onmessage = onEvent;
  try {
    await invoke<void>('download_start', { token, target, onEvent: channel });
  } catch (e) {
    throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
  }
}

/** Downloads and checks the package of a newer release; resolves when it is ready to install. */
export async function updateDownload(version: string, onEvent: (e: UpdateProgress) => void): Promise<void> {
  const channel = new Channel<UpdateProgress>();
  channel.onmessage = onEvent;
  try {
    await invoke<void>('update_download', { version, onEvent: channel });
  } catch (e) {
    throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
  }
}

/** A chunk of the uploaded file as raw bytes; the upload identifier is in a header. */
export async function uploadChunk(upload: string, data: Uint8Array): Promise<void> {
  try {
    await invoke<void>('upload_chunk', data, { headers: { 'x-upload': upload } });
  } catch (e) {
    throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
  }
}

/** What removing an entry on the server would remove: items other than directories (files, links,
 *  special files) and directories, both with the entry itself. */
export interface RemovalPlan {
  name: string;
  kind: 'file' | 'dir' | 'link' | 'other';
  files: number;
  dirs: number;
}

/** Cleanup of the document visibility listener for open SSH sessions (see `connectSsh`). */
const sshStops = new Map<string, () => void>();

/** Prefix of the error of `ssh_write` when the server does not receive data and the bytes were dropped. */
const WRITE_BACKLOG = 'WRITE_BACKLOG:';

/**
 * Sends terminal input: a call with a raw body and the session identifier in a header. Gives `false`
 * when the input was dropped because too much of it already waits for the server. Any other error
 * means a session that has ended, which the view shows by itself.
 */
export function sshWrite(id: string, data: Uint8Array): Promise<boolean> {
  return invoke<void>('ssh_write', data, { headers: { 'x-session': id } }).then(
    () => true,
    (e) => !String(e).startsWith(WRITE_BACKLOG),
  );
}

/** Connects a files tab of an FTP host. The backend sends no data, only `closed` when the
 *  connection ends; `sshClose` closes it like an SSH session. */
export async function connectFtp(
  hostId: Id, password: string | null, attempt: string, onControl: (c: ShellControl) => void,
): Promise<string> {
  const channel = new Channel<ShellControl>();
  channel.onmessage = (msg) => onControl(msg);
  return call<string>('connect_ftp', { hostId, password, attempt, onEvent: channel });
}

/**
 * Connects a terminal tab. `cli` opens the CLI console of an RDP host: SSH to the same address with
 * the port and shell from the `cli_port` and `cli_shell` fields (OpenSSH server on Windows). `files`
 * opens a files tab: the same SSH connection without a shell, only SFTP (no data, only the
 * `closed` message when the connection ends).
 */
export async function connectSsh(
  hostId: Id, cols: number, rows: number, password: string | null, keyPassphrase: string | null, attempt: string,
  onData: (bytes: Uint8Array, done: () => void) => void, onControl: (c: ShellControl) => void,
  cli = false,
  files = false,
): Promise<string> {
  const channel = new Channel<ArrayBuffer | ShellControl>();
  // Flow control: the backend pauses output after 1 MiB of unacknowledged bytes. `done` is called
  // by the view once the terminal has processed a chunk (`term.write(data, done)`); in a hidden
  // document we acknowledge right away (see `sshAck.ts`). Data may arrive before the session
  // identifier; the counter then waits.
  let id: string | null = null;
  const acker = createAcker(
    (bytes) => id !== null && void api.sshAck(id, bytes).catch(() => {}),
    () => document.hidden,
    SSH_ACK_BYTES,
  );
  const onVisibility = () => document.hidden && acker.hide();
  document.addEventListener('visibilitychange', onVisibility);
  const stop = () => {
    document.removeEventListener('visibilitychange', onVisibility);
    if (id !== null) sshStops.delete(id);
  };
  const data = (bytes: Uint8Array) => onData(bytes, acker.receive(bytes.length));
  channel.onmessage = (msg) => {
    if (msg instanceof ArrayBuffer) data(new Uint8Array(msg));
    else if (ArrayBuffer.isView(msg)) {
      const v = msg as ArrayBufferView;
      data(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
    }
    else if (Array.isArray(msg)) data(Uint8Array.from(msg as number[]));
    else {
      stop();
      onControl(msg as ShellControl);
    }
  };
  try {
    id = await call<string>('connect_ssh', { hostId, cols, rows, password, keyPassphrase, cli, files, attempt, onEvent: channel });
  } catch (e) {
    stop();
    throw e;
  }
  sshStops.set(id, stop);
  acker.ready();
  return id;
}
/**
 * Every this many processed bytes of SSH output the interface sends an acknowledgement (the backend
 * window is 1 MiB).
 */
const SSH_ACK_BYTES = 256 * 1024;

export type RdpControl =
  | { t: 'connected'; width: number; height: number }
  | { t: 'resized'; width: number; height: number }
  | { t: 'error'; message: string }
  | { t: 'notice'; message: string }
  | { t: 'pointer'; width: number; height: number; hot_x: number; hot_y: number; rgba: number[] }
  | { t: 'pointer_default' }
  | { t: 'pointer_hidden' }
  /** The H.264 decoder of the image changed (`hardware`: on the graphics card). */
  | { t: 'video'; decoder: string; hardware: boolean }
  /** TLS of the connection; without `modern` the server has only older ciphers. */
  | { t: 'tls'; modern: boolean; summary: string }
  | { t: 'closed'; reason: string };

/** Desktop asked for: the size in physical pixels and the scale of the screen in percent. */
export interface RdpDesktop { width: number; height: number; scale: number }

export type RdpCommand =
  | { t: 'mouse_move'; x: number; y: number }
  | { t: 'mouse_button'; button: number; down: boolean }
  | { t: 'wheel'; vertical: boolean; delta: number }
  | { t: 'key'; scancode: number; extended: boolean; down: boolean }
  | { t: 'ctrl_alt_del' }
  /** Size in physical pixels, the scale of the screen in percent. */
  | ({ t: 'resize' } & RdpDesktop)
  /** The view was hidden or shown: the server does not send the image of a hidden one. */
  | { t: 'visible'; visible: boolean }
  /** State of the lock keys on this computer. */
  | { t: 'locks'; caps: boolean; num: boolean; scroll: boolean }
  /** The interface lost its image (a lost WebGL context): the process sends the whole desktop again. */
  | { t: 'refresh' };

/** RDP image: 8 header bytes (x, y, width, height as u16 LE), then RGBA. */
export async function connectRdp(
  hostId: Id, desktop: RdpDesktop, password: string | null, attempt: string,
  onImage: (x: number, y: number, w: number, h: number, rgba: Uint8ClampedArray) => void,
  onControl: (c: RdpControl) => void,
): Promise<string> {
  return connectImage<RdpControl>('rdp_ack', onImage, onControl, (onEvent) =>
    call<string>('connect_rdp', { hostId, desktop, password, attempt, onEvent }));
}

/**
 * A session whose image comes in frames of `connectRdp` (RDP and VNC): image chunks are
 * acknowledged with `ack` for the flow control of the backend, control messages go to `onControl`.
 */
async function connectImage<C>(
  ack: 'rdp_ack' | 'vnc_ack',
  onImage: (x: number, y: number, w: number, h: number, rgba: Uint8ClampedArray) => void,
  onControl: (c: C) => void,
  start: (channel: Channel<ArrayBuffer | C>) => Promise<string>,
): Promise<string> {
  const channel = new Channel<ArrayBuffer | C>();
  // Flow control: the backend pauses the image when too many bytes wait to be received, so we
  // acknowledge received chunks. The image may arrive before the session identifier; the counter
  // then waits.
  let id: string | null = null;
  let unacked = 0;
  const acknowledge = () => {
    if (id === null || unacked < RDP_ACK_BYTES) return;
    const bytes = unacked;
    unacked = 0;
    void call<void>(ack, { id, bytes }).catch(() => {});
  };
  channel.onmessage = (msg) => {
    if (msg instanceof ArrayBuffer) {
      const v = new DataView(msg);
      // Bytes are counted before drawing: an exception in `onImage` must not skip the
      // acknowledgement.
      unacked += msg.byteLength;
      try {
        onImage(v.getUint16(0, true), v.getUint16(2, true), v.getUint16(4, true), v.getUint16(6, true),
          new Uint8ClampedArray(msg, 8));
      } finally {
        acknowledge();
      }
    } else {
      onControl(msg as C);
    }
  };
  id = await start(channel);
  acknowledge();
  return id;
}
/**
 * Every this many received image bytes the interface sends an acknowledgement (the backend window
 * is 4 to 64 MiB, depending on the size of the desktop).
 */
const RDP_ACK_BYTES = 1024 * 1024;

/** Control messages of a VNC session (the image comes in the frames of RDP). */
export type VncControl =
  | { t: 'connected'; width: number; height: number }
  | { t: 'resized'; width: number; height: number }
  | { t: 'pointer'; width: number; height: number; hot_x: number; hot_y: number; rgba: number[] }
  | { t: 'pointer_default' }
  | { t: 'closed'; reason: string };

/** Input of a VNC session: X11 keysyms (`vncKeys.ts`) and the RFB button mask. */
export type VncInput =
  | { t: 'key'; keysym: number; down: boolean }
  | { t: 'pointer'; x: number; y: number; buttons: number }
  /** The interface lost its image (a lost WebGL context): the whole desktop is sent again. */
  | { t: 'refresh' }
  /** Whether the session is shown; a hidden one does not fetch the changes of its image. */
  | { t: 'visible'; visible: boolean };

export function connectVnc(
  hostId: Id, password: string | null, attempt: string,
  onImage: (x: number, y: number, w: number, h: number, rgba: Uint8ClampedArray) => void,
  onControl: (c: VncControl) => void,
): Promise<string> {
  return connectImage<VncControl>('vnc_ack', onImage, onControl, (onEvent) =>
    call<string>('connect_vnc', { hostId, password, attempt, onEvent }));
}
export const vncSend = (id: string, input: VncInput) => call<void>('vnc_send', { id, input }).catch(() => {});
export const vncClose = (id: string) => call<void>('vnc_close', { id });

export const rdpSend = (id: string, cmd: RdpCommand) => call<void>('rdp_send', { id, cmd }).catch(() => {});
export const rdpClipboardFocus = (id: string, focused: boolean) =>
  call<void>('rdp_clipboard_focus', { id, focused }).catch(() => {});
export const rdpClose = (id: string) => call<void>('rdp_close', { id });

/** Shortcut that releases captured keys: a scancode from `scancodes.ts` and modifiers. */
export interface ReleaseCombo { scancode: number; extended: boolean; ctrl: boolean; alt: boolean; shift: boolean; meta: boolean }
/** Turns key capture on or off; `system` says whether system keys were taken over too. A failed
 * call (e.g. the session no longer exists) gives `null`. */
export const rdpGrabKeys = (id: string, on: boolean, release: ReleaseCombo | null) =>
  call<{ system: boolean }>('rdp_grab_keys', { id, on, release }).catch(() => null);
