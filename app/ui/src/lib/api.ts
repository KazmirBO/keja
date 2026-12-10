import { Channel, invoke } from '@tauri-apps/api/core';
import { createAcker } from './sshAck';
import type { ExportDone, ImportFormat, ImportReport, ImportSummary, Parts } from './transfer';
import type { SyncDiff } from './syncDiff';
import type { RemoteList } from './remoteTree';

export type Protocol = 'ssh' | 'rdp';
export type Id = string;

export type RdpProfile = 'fast' | 'slow';
export type RdpKeys = 'never' | 'fullscreen' | 'always';

/** Przekierowanie czytników kart do sesji RDP: wyłączone, pod prawdziwymi albo neutralnymi nazwami. */
export type RdpSmartcard = 'off' | 'on' | 'neutral';

/** Powłoka konsoli CLI hosta Windows (SSH): stała lista, backend zamienia ją na polecenie. */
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
  /** Profil łącza RDP; `null` dziedziczy z katalogu albo z ustawień. */
  rdp_profile: RdpProfile | null;
  /** Przekierowanie kluczy bezpieczeństwa (WebAuthn) do sesji RDP; `null` dziedziczy z katalogu. */
  rdp_webauthn: boolean | null;
  /** Przekierowanie czytników kart inteligentnych do sesji RDP; `null` dziedziczy z katalogu. */
  rdp_smartcard: RdpSmartcard | null;
  has_password: boolean;
  /** Tylko wejście. */
  password?: string | null;
  clear_password?: boolean;
  /** Ścieżka do pliku klucza prywatnego; `null` dziedziczy z katalogu. */
  ssh_key_path: string | null;
  /** Typ terminala zgłaszany serwerowi SSH (TERM); `null` dziedziczy, a bez ustawienia `xterm-256color`. */
  ssh_term: string | null;
  /** Starsze algorytmy SSH dla starych serwerów; `null` dziedziczy z katalogu. */
  ssh_legacy: boolean | null;
  /** Tylko wyjście: klucz zapisany w pliku hostów na tym poziomie. */
  has_ssh_key: boolean;
  ssh_key_algorithm: string | null;
  ssh_key_fingerprint: string | null;
  /** Tylko wejście: tekst klucza do importu. */
  ssh_key?: string | null;
  /** Tylko wejście: hasło importowanego klucza. */
  ssh_key_passphrase?: string | null;
  clear_ssh_key?: boolean;
  /** Rozmiar czcionki terminala (px); `null` dziedziczy z katalogu albo z ustawień programu. */
  terminal_font_size: number | null;
  /** Polecenie po zalogowaniu (SSH, tylko cel); `null` dziedziczy z katalogu. */
  ssh_login_command: string | null;
  /** Port konsoli CLI (SSH) hosta RDP; `null` dziedziczy, a bez ustawienia 22. */
  cli_port: number | null;
  /** Powłoka konsoli CLI hosta RDP; `null` dziedziczy, a bez ustawienia Windows PowerShell. */
  cli_shell: CliShell | null;
}

export interface FolderView { id: Id; name: string; parent: Id | null; fields: FieldsIo }
export interface HostView {
  id: Id; name: string; address: string; protocol: Protocol; folder: Id | null;
  favorite: boolean; notes: string; fields: FieldsIo;
}
export type TerminalFont = 'bundled' | 'system';
export type CursorShape = 'block' | 'bar' | 'underline';

export interface Settings {
  theme: 'dark' | 'light' | 'system';
  terminal_font_size: number;
  terminal_scheme: string;
  shortcuts: Record<string, string>;
  /** Domyślny profil łącza RDP, gdy żaden poziom drzewa go nie ustawia. */
  rdp_profile: RdpProfile;
  /** Kiedy sesja RDP przechwytuje klawisze (skróty aplikacji i systemu). */
  rdp_keys: RdpKeys;
  terminal_font: TerminalFont;
  terminal_cursor: CursorShape;
  terminal_cursor_blink: boolean;
  /** Długość historii przewijania w wierszach. */
  terminal_scrollback: number;
  terminal_copy_on_select: boolean;
  terminal_paste_right_click: boolean;
  /** TERM, gdy host ani katalog go nie ustawia. */
  ssh_term: string;
  confirm_close_tab: boolean;
  confirm_quit: boolean;
  /** Odstęp podtrzymywania połączenia SSH w sekundach; 0 wyłącza. */
  ssh_keepalive_secs: number;
  /** Automatyczna blokada po tylu minutach bezczynności; 0 wyłącza. */
  auto_lock_minutes: number;
}
export const defaultSettings = (): Settings => ({
  theme: 'system', terminal_font_size: 13, terminal_scheme: 'domyslny', shortcuts: {},
  rdp_profile: 'fast', rdp_keys: 'never', terminal_font: 'bundled', terminal_cursor: 'block',
  terminal_cursor_blink: true, terminal_scrollback: 5000, terminal_copy_on_select: false,
  terminal_paste_right_click: false, ssh_term: 'xterm-256color', confirm_close_tab: true,
  confirm_quit: true, ssh_keepalive_secs: 30, auto_lock_minutes: 0,
});
/** Stan dodatkowego składnika przy otwieraniu pliku; sekret i kody zapasowe zostają w backendzie. */
export interface MfaView { totp: boolean; recovery_left: number }
/** Zarejestrowany klucz sprzętowy; `id` służy tylko do wskazania klucza przy usuwaniu. */
export interface KeyView { id: string; name: string }
export interface KeyStatus {
  /** Czy program obsługuje klucze sprzętowe na tym systemie. */
  available: boolean;
  /** Kto pyta o PIN klucza: `app` (pole w programie) albo `system` (okno systemu). */
  pin: 'app' | 'system' | null;
  max: number;
  keys: KeyView[];
  /** Rozpoczęte usuwanie: nazwy kluczy, które trzeba jeszcze dotknąć. */
  removal: { id: string; waiting: string[] } | null;
}
export interface DocView { folders: FolderView[]; hosts: HostView[]; settings: Settings; trusted_count: number; mfa: MfaView }

export type VaultState = 'missing' | 'locked' | 'unlocked';
/** Co wskazuje systemowe okno wyboru (`pick_path`). */
export type PickKind = 'folder' | 'file';

/** Zaufany klucz hosta SSH albo certyfikat RDP z pliku z hostami. */
export interface TrustedKey { protocol: Protocol; host: string; port: number; algorithm: string; fingerprint: string }

export interface TrustRequest {
  id: string; protocol: Protocol; host: string; port: number; algorithm: string; fingerprint: string; previous: string | null;
}

/** Pytanie serwera SSH przy logowaniu (keyboard-interactive). Teksty pochodzą z serwera. */
export interface ServerPromptRequest {
  id: string; host: string; port: number; username: string; name: string; instructions: string;
  fields: { prompt: string; echo: boolean }[];
}

export type ShellControl = { t: 'exit'; code: number } | { t: 'closed' };

export const emptyFields = (): FieldsIo => ({
  port: null, username: null, domain: null, jump_host: null,
  terminal_scheme: null, rdp_multimon: null, rdp_kerberos: null, rdp_kdc: null, rdp_profile: null, rdp_webauthn: null, rdp_smartcard: null, has_password: false,
  ssh_key_path: null, ssh_term: null, ssh_legacy: null, has_ssh_key: false, ssh_key_algorithm: null, ssh_key_fingerprint: null,
  terminal_font_size: null, ssh_login_command: null, cli_port: null, cli_shell: null,
});

/** Backend zwraca błędy jako tekst; sprowadzamy wszystko do `string`. */
const call = async <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
  }
};

export type SyncStatus = 'brak_pliku' | 'aktualny' | 'lokalne_zmiany' | 'zdalne_zmiany' | 'konflikt';
export interface SyncView { folder: string | null; status: SyncStatus | null; error: string | null }
export interface BackupInfo { n: number; modified: number; size: number }
/** Kopia proponowana na ekranie odblokowania, gdy pliku z hostami nie ma (`missing`) albo jest uszkodzony. */
export interface BackupRescue { n: number; modified: number; missing: boolean }
export interface LocalConfig { log_sessions: boolean; rdp_clipboard: boolean; logs_dir: string; backup_count: number; check_updates: boolean; prerelease_updates: boolean;
  /** Zapisany wybór języka (`en` albo `pl`); `null`, gdy użytkownik jeszcze nie wybierał. */
  language: string | null }
export interface QuitRequest { sessions: number }
export interface LinkView {
  protocol: Protocol; host: string; port: number | null; username: string | null;
  /** Port z linku albo domyślny dla protokołu (rozstrzyga backend). */
  resolved_port: number;
  domain: string | null; matching_host: Id | null;
}

export const api = {
  vaultState: () => call<VaultState>('vault_state'),
  createVault: (password: string) => call<void>('create_vault', { password }),
  // Pierwsze uruchomienie z plikiem z innego komputera: zaszyfrowane bajty idą surowym ciałem,
  // interfejs ich nie interpretuje. Plik zostaje zablokowany i czeka na zwykłe odblokowanie.
  adoptVault: async (data: Uint8Array): Promise<void> => {
    try {
      await invoke<void>('adopt_vault', data);
    } catch (e) {
      throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
    }
  },
  /** Odkłada świeżo przyjęty plik (zły plik albo nieznane hasło); zwraca jego nową ścieżkę. */
  discardAdopted: () => call<string>('discard_adopted'),
  unlock: (password: string) => call<void>('unlock', { password }),
  /** Drugi krok odblokowania pliku, który wymaga kodu TOTP albo kodu zapasowego. */
  unlockTotp: (code: string) => call<void>('unlock_totp', { code }),
  totpBegin: () => call<{ secret: string; uri: string }>('totp_begin'),
  /** Włącza wymóg kodu; zwraca kody zapasowe do jednorazowego pokazania. */
  totpEnable: (code: string) => call<string[]>('totp_enable', { code }),
  totpDisable: (code: string) => call<void>('totp_disable', { code }),
  /** Drugi krok odblokowania pliku z kluczem sprzętowym; `pin` tylko, gdy pyta o niego program. */
  unlockKey: (pin: string | null) => call<void>('unlock_key', { pin }),
  keyStatus: () => call<KeyStatus>('key_status'),
  keyAdd: (pin: string | null, name: string) => call<KeyStatus>('key_add', { pin, name }),
  /** Usuwa klucz; wynik z `removal` oznacza, że trzeba wywołać ponownie z kolejnym kluczem. */
  keyRemove: (id: string, pin: string | null) => call<KeyStatus>('key_remove', { id, pin }),
  keyRemoveCancel: () => call<void>('key_remove_cancel'),
  /** Sprawdza podłączony klucz; zwraca nazwę, pod którą jest zarejestrowany. */
  keyCheck: (pin: string | null) => call<string>('key_check', { pin }),
  lock: () => call<void>('lock'),
  changePassword: (old: string, nw: string) => call<void>('change_password', { old, new: nw }),
  getDoc: () => call<DocView>('get_doc'),
  listTrustedKeys: () => call<TrustedKey[]>('list_trusted_keys'),
  /** Usuwa wskazane zaufane klucze; zwraca liczbę usuniętych. */
  removeTrustedKeys: (keys: TrustedKey[]) => call<number>('remove_trusted_keys', { keys }),
  saveFolder: (input: { id: Id | null; name: string; parent: Id | null; fields: FieldsIo }) =>
    call<Id>('save_folder', { input }),
  saveHost: (input: {
    id: Id | null; name: string; address: string; protocol: Protocol; folder: Id | null;
    notes: string; fields: FieldsIo;
    /** Nowy host jako kopia istniejącego: backend przenosi zapisane hasło i klucz źródła. */
    copy_from?: Id | null;
  }) => call<Id>('save_host', { input }),
  deleteFolder: (id: Id) => call<number>('delete_folder', { id }),
  deleteHost: (id: Id) => call<void>('delete_host', { id }),
  moveHost: (id: Id, folder: Id | null) => call<void>('move_host', { id, folder }),
  moveFolder: (id: Id, parent: Id | null) => call<void>('move_folder', { id, parent }),
  setFavorite: (id: Id, favorite: boolean) => call<void>('set_favorite', { id, favorite }),
  saveSettings: (settings: Settings) => call<void>('save_settings', { settings }),
  syncStatus: () => call<SyncView>('sync_status'),
  syncSetFolder: (folder: string | null) => call<SyncView>('sync_set_folder', { folder }),
  syncRun: (keep?: 'local' | 'remote') => call<{ view: SyncView; locked: boolean }>('sync_run', { keep: keep ?? null }),
  syncDiff: () => call<SyncDiff>('sync_diff'),
  listBackups: () => call<BackupInfo[]>('list_backups'),
  restoreBackup: (n: number, password: string) => call<void>('restore_backup', { n, password }),
  backupRescue: () => call<BackupRescue | null>('backup_rescue'),
  /** Zwraca ścieżkę, pod którą zachowano uszkodzony plik (albo `null`, gdy pliku nie było). */
  rescueBackup: (n: number) => call<string | null>('rescue_backup', { n }),
  getDiagnostics: () => call<string[]>('get_diagnostics'),
  clearDiagnostics: () => call<void>('clear_diagnostics'),
  getLocalConfig: () => call<LocalConfig>('get_local_config'),
  setCheckUpdates: (enabled: boolean) => call<void>('set_check_updates', { enabled }),
  setPrereleaseUpdates: (enabled: boolean) => call<void>('set_prerelease_updates', { enabled }),
  /** Zapisuje język interfejsu dla tego komputera (`pl` albo `en`); działa także przy zablokowanym pliku. */
  setLanguage: (language: string) => call<void>('set_language', { language }),
  /** Zgłasza backendowi język, w którym działa interfejs (bez zapisu wyboru). */
  uiLanguage: (language: string) => call<void>('ui_language', { language }),
  openReleasesPage: () => call<void>('open_releases_page'),
  setRdpClipboard: (enabled: boolean) => call<void>('set_rdp_clipboard', { enabled }),
  setBackupCount: (count: number) => call<void>('set_backup_count', { count }),
  userActivity: () => call<void>('user_activity'),
  answerQuit: (quit: boolean) => call<void>('answer_quit', { quit }),
  readClipboardText: () => call<string>('read_clipboard_text'),
  setLogSessions: (enabled: boolean) => call<void>('set_log_sessions', { enabled }),
  resolveLink: (url: string) => call<LinkView>('resolve_link', { url }),
  takePendingLink: () => call<string | null>('take_pending_link'),
  // Systemowe okno wyboru folderu albo pliku; `null`, gdy zamknięto je bez wyboru. Zwraca tylko ścieżkę.
  pickPath: (kind: PickKind, title: string, current: string) =>
    call<string | null>('pick_path', { kind, title, current }),
  exportDefaultPath: () => call<string>('export_default_path'),
  exportHosts: (path: string, password: string, parts: Parts, folder: Id | null) =>
    call<ExportDone>('export_hosts', { path, password, parts, folder }),
  // Plik importu idzie do backendu jako zaszyfrowane bajty; interfejs nie widzi jego treści.
  importPreview: (data: Uint8Array, password: string, format: ImportFormat) =>
    call<ImportSummary>('import_preview', { data: Array.from(data), password, format }),
  importHosts: (data: Uint8Array, password: string, format: ImportFormat, parts: Parts, existing: 'skip' | 'update') =>
    call<ImportReport>('import_hosts', { data: Array.from(data), password, format, parts, existing }),
  answerTrust: (id: string, accept: boolean, remember: boolean) =>
    call<void>('answer_trust', { id, accept, remember }),
  /** Odpowiedzi na pytanie serwera SSH, po jednej na pole; `null` anuluje logowanie. */
  answerSshPrompt: (id: string, answers: string[] | null) => call<void>('answer_ssh_prompt', { id, answers }),
  sshResize: (id: string, cols: number, rows: number) => call<void>('ssh_resize', { id, cols, rows }),
  sshClose: (id: string) => {
    // Zamknięcie karty nie zawsze kończy się komunikatem sterującym, więc nasłuch widoczności
    // dokumentu tej sesji zdejmujemy także tutaj.
    sshStops.get(id)?.();
    sshStops.delete(id);
    return call<void>('ssh_close', { id });
  },
  sshAck: (id: string, bytes: number) => call<void>('ssh_ack', { id, bytes }),
  /** Katalog domowy na serwerze sesji SSH (otwiera kanał SFTP przy pierwszym użyciu). */
  sftpHome: (id: string) => call<string>('sftp_home', { id }),
  /** Zaczyna wysyłkę pliku; błąd `EXISTS:<nazwa>`, gdy plik istnieje, a `overwrite` jest fałszywe. */
  uploadStart: (id: string, dir: string, name: string, size: number, overwrite: boolean) =>
    call<string>('upload_start', { id, dir, name, size, overwrite }),
  uploadFinish: (upload: string) => call<void>('upload_finish', { upload }),
  uploadCancel: (upload: string) => call<void>('upload_cancel', { upload }),
  /** Bieżący katalog powłoki sesji SSH; `null`, gdy serwer go nie zdradza. */
  remoteCwd: (id: string) => call<string | null>('remote_cwd', { id }),
  /** Zawartość katalogu na serwerze sesji SSH (SFTP). */
  remoteList: (id: string, path: string) => call<RemoteList>('remote_list', { id, path }),
  /** Przegląda plik albo katalog na serwerze przed pobraniem. */
  downloadPrepare: (id: string, path: string) => call<DownloadPlan>('download_prepare', { id, path }),
  downloadCancel: (token: string) => call<void>('download_cancel', { token }),
};

/** Wynik przeglądu przed pobraniem (`download_prepare`). */
export interface DownloadPlan {
  token: string;
  name: string;
  kind: 'file' | 'dir';
  files: number;
  dirs: number;
  size: number;
  skipped_links: number;
  skipped_other: number;
  unreadable: number;
  default_path: string;
}

export type DownloadEvent =
  | { t: 'progress'; bytes: number; files: number }
  | { t: 'done'; path: string; files: number; renamed: number; unreadable: number; cancelled: boolean }
  | { t: 'error'; message: string; files: number; path: string };

/** Zaczyna pobieranie: błąd oznacza, że nic nie powstało (np. zajęta ścieżka); dalszy przebieg
 * przychodzi zdarzeniami. */
export async function downloadStart(token: string, target: string, onEvent: (e: DownloadEvent) => void): Promise<void> {
  const channel = new Channel<DownloadEvent>();
  channel.onmessage = onEvent;
  try {
    await invoke<void>('download_start', { token, target, onEvent: channel });
  } catch (e) {
    throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
  }
}

/** Porcja wysyłanego pliku jako surowe bajty; identyfikator wysyłki w nagłówku. */
export async function uploadChunk(upload: string, data: Uint8Array): Promise<void> {
  try {
    await invoke<void>('upload_chunk', data, { headers: { 'x-upload': upload } });
  } catch (e) {
    throw typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
  }
}

/** Sprzątanie nasłuchu widoczności dokumentu dla otwartych sesji SSH (patrz `connectSsh`). */
const sshStops = new Map<string, () => void>();

/** Wywołanie z surowym ciałem i identyfikatorem sesji w nagłówku. */
export function sshWrite(id: string, data: Uint8Array): Promise<void> {
  return invoke<void>('ssh_write', data, { headers: { 'x-session': id } }).catch(() => {});
}

/**
 * Łączy kartę terminala. `cli` otwiera konsolę CLI hosta RDP: SSH na ten sam adres z portem
 * i powłoką z pól `cli_port` i `cli_shell` (serwer OpenSSH na Windows).
 */
export async function connectSsh(
  hostId: Id, cols: number, rows: number, password: string | null, keyPassphrase: string | null,
  onData: (bytes: Uint8Array, done: () => void) => void, onControl: (c: ShellControl) => void,
  cli = false,
): Promise<string> {
  const channel = new Channel<ArrayBuffer | ShellControl>();
  // Kontrola przepływu: backend wstrzymuje wyjście po 4 MiB niepotwierdzonych bajtów. `done` wywołuje
  // widok, gdy terminal przetworzył porcję (`term.write(dane, done)`); w ukrytym dokumencie potwierdzamy
  // od razu (patrz `sshAck.ts`). Dane mogą przyjść przed identyfikatorem sesji; licznik wtedy czeka.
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
    id = await call<string>('connect_ssh', { hostId, cols, rows, password, keyPassphrase, cli, onEvent: channel });
  } catch (e) {
    stop();
    throw e;
  }
  sshStops.set(id, stop);
  acker.ready();
  return id;
}
/** Co tyle przetworzonych bajtów wyjścia SSH interfejs wysyła potwierdzenie (okno backendu to 4 MiB). */
const SSH_ACK_BYTES = 256 * 1024;

export type RdpControl =
  | { t: 'connected'; width: number; height: number }
  | { t: 'resized'; width: number; height: number }
  | { t: 'error'; message: string }
  | { t: 'notice'; message: string }
  | { t: 'pointer'; width: number; height: number; hot_x: number; hot_y: number; rgba: number[] }
  | { t: 'pointer_default' }
  | { t: 'pointer_hidden' }
  | { t: 'closed'; reason: string };

export type RdpCommand =
  | { t: 'mouse_move'; x: number; y: number }
  | { t: 'mouse_button'; button: number; down: boolean }
  | { t: 'wheel'; vertical: boolean; delta: number }
  | { t: 'key'; scancode: number; extended: boolean; down: boolean }
  | { t: 'ctrl_alt_del' }
  | { t: 'resize'; width: number; height: number };

/** Obraz RDP: 8 bajtów nagłówka (x, y, szerokość, wysokość jako u16 LE), potem RGBA. */
export async function connectRdp(
  hostId: Id, width: number, height: number, password: string | null,
  onImage: (x: number, y: number, w: number, h: number, rgba: Uint8ClampedArray) => void,
  onControl: (c: RdpControl) => void,
): Promise<string> {
  const channel = new Channel<ArrayBuffer | RdpControl>();
  // Kontrola przepływu: backend wstrzymuje obraz, gdy za dużo bajtów czeka na odebranie, więc
  // potwierdzamy odebrane porcje. Obraz może przyjść przed identyfikatorem sesji; licznik wtedy czeka.
  let id: string | null = null;
  let unacked = 0;
  const ack = () => {
    if (id === null || unacked < RDP_ACK_BYTES) return;
    const bytes = unacked;
    unacked = 0;
    void call<void>('rdp_ack', { id, bytes }).catch(() => {});
  };
  channel.onmessage = (msg) => {
    if (msg instanceof ArrayBuffer) {
      const v = new DataView(msg);
      // Bajty liczymy przed rysowaniem: wyjątek w `onImage` nie może pominąć potwierdzenia.
      unacked += msg.byteLength;
      try {
        onImage(v.getUint16(0, true), v.getUint16(2, true), v.getUint16(4, true), v.getUint16(6, true),
          new Uint8ClampedArray(msg, 8));
      } finally {
        ack();
      }
    } else {
      onControl(msg as RdpControl);
    }
  };
  id = await call<string>('connect_rdp', { hostId, width, height, password, onEvent: channel });
  ack();
  return id;
}
/** Co tyle odebranych bajtów obrazu interfejs wysyła potwierdzenie (okno backendu to 64 MiB). */
const RDP_ACK_BYTES = 1024 * 1024;

export const rdpSend = (id: string, cmd: RdpCommand) => call<void>('rdp_send', { id, cmd }).catch(() => {});
export const rdpClipboardFocus = (id: string, focused: boolean) =>
  call<void>('rdp_clipboard_focus', { id, focused }).catch(() => {});
export const rdpClose = (id: string) => call<void>('rdp_close', { id });

/** Skrót zwalniający przechwycone klawisze: scancode z `scancodes.ts` i modyfikatory. */
export interface ReleaseCombo { scancode: number; extended: boolean; ctrl: boolean; alt: boolean; shift: boolean; meta: boolean }
/** Włącza albo wyłącza przechwytywanie klawiszy; `system` mówi, czy przejęto też klawisze systemowe.
 * Błąd wywołania (np. sesja już nie istnieje) daje `null`. */
export const rdpGrabKeys = (id: string, on: boolean, release: ReleaseCombo | null) =>
  call<{ system: boolean }>('rdp_grab_keys', { id, on, release }).catch(() => null);
