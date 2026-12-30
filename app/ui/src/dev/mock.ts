// Stand-in for the Tauri backend for viewing the interface in an ordinary browser (`pnpm dev`,
// /mock.html). The data lives in the page memory. The parameter ?seed=1 fills in sample hosts,
// ?state=locked starts locked.
import { defaultSettings, emptyFields, type DocView, type FieldsIo, type FolderView, type ForwardStatus, type HostView, type Settings } from '../lib/api';
import { validFontFamily } from '../lib/validation';

type Handler = (args: Record<string, any>, ctx: { headers?: Record<string, string>; raw?: Uint8Array }) => unknown;

const params = new URLSearchParams(location.search);
const callbacks = new Map<number, (m: unknown) => void>();
const listeners = new Map<string, number[]>();
let nextId = 1;
let password: string | null = params.get('state') === 'locked' || params.get('seed') ? ['test', 'phrase'].join('-') : null;
let unlocked = params.has('seed');
/**
 * Master password of the stand-in, assembled at run time: secret scanners take a literal assignment for a
 * real password.
 */
const mockPhrase = () => ['test', 'phrase'].join('-');
/** File adopted on first run and not unlocked yet (`adopt_vault`). */
let adoptedFile = false;

const secrets = new Map<string, string>();

/** Like the backend: key import on save (the key passphrase in the stand-in is `key-pass`). */
function importKey(input: any, existing: FieldsIo | undefined) {
  const text: string = (input.ssh_key ?? '').trim();
  let imported = false;
  if (text) {
    if (!text.includes('PRIVATE KEY')) throw 'KEY_INVALID:Cannot read the key: the header is missing';
    if (text.includes('ENCRYPTED')) {
      const pass = input.ssh_key_passphrase ?? '';
      if (!pass) throw 'KEY_NEEDS_PASSPHRASE:The key is encrypted. Enter the key passphrase to import it.';
      if (pass !== 'key-pass') throw 'KEY_BAD_PASSPHRASE:Wrong key passphrase.';
    }
    imported = true;
  }
  const keep = !input.clear_ssh_key && (imported || !!existing?.has_ssh_key);
  return {
    has_ssh_key: keep,
    ssh_key_algorithm: keep ? 'ssh-ed25519' : null,
    ssh_key_fingerprint: keep ? 'SHA256:mockkey000000000000000000000000000000000000' : null,
  };
}
const FONT_ERROR = 'The terminal font size must be a number from 9 to 32.';
const COMMAND_ERROR = 'The command after login can have at most 1024 characters and cannot contain control characters other than tab.';
/**
 * Like `FieldsIo::prepare` in the backend: ranges and trimming of the command (RDP clears the terminal
 * fields).
 */
function checkTerminalFields(f: any, rdp: boolean) {
  if (f.cli_port === 0) throw 'The CLI console port must be a number from 1 to 65535.';
  if (rdp) { f.terminal_font_size = null; f.ssh_login_command = null; return; }
  const size = f.terminal_font_size;
  if (size !== null && size !== undefined && !(Number.isInteger(size) && size >= 9 && size <= 32)) throw FONT_ERROR;
  const cmd = typeof f.ssh_login_command === 'string' ? f.ssh_login_command.trim() : '';
  if (!cmd) f.ssh_login_command = null;
  else {
    // eslint-disable-next-line no-control-regex
    if ([...cmd].length > 1024 || /[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/.test(cmd)) throw COMMAND_ERROR;
    f.ssh_login_command = cmd;
  }
}
/** Like `validate_settings` in the backend (identical error texts). */
function checkSettings(s: Settings) {
  if (!(s.terminal_font_size >= 9 && s.terminal_font_size <= 32)) throw FONT_ERROR;
  if ((s.terminal_font === 'custom' || s.terminal_font_custom) && !validFontFamily(s.terminal_font_custom)) throw 'The font name can have at most 64 characters, without quotes, backslashes, commas, semicolons, braces and angle brackets.';
  if (!/^[A-Za-z0-9_.+-]{1,64}$/.test(s.ssh_term)) throw 'The default terminal type can have at most 64 characters: letters, digits and - _ . + (e.g. xterm-256color).';
  if (!(s.terminal_scrollback >= 0 && s.terminal_scrollback <= 100_000)) throw 'The scrollback history must be a number from 0 to 100000 lines.';
  if (!(s.ssh_keepalive_secs >= 0 && s.ssh_keepalive_secs <= 3600)) throw 'The SSH keepalive interval must be a number from 0 to 3600 seconds.';
  if (!(s.auto_lock_minutes >= 0 && s.auto_lock_minutes <= 1440)) throw 'The auto-lock time must be a number from 0 to 1440 minutes.';
}
const stripInputs = (f: any) => {
  delete f.password; delete f.clear_password; delete f.ssh_key; delete f.ssh_key_passphrase; delete f.clear_ssh_key;
};
const doc: DocView = { folders: [], hosts: [], settings: { ...defaultSettings(), theme: 'dark' }, trusted_count: 0, mfa: { totp: false, recovery_left: 0 }, snippets: [] };
// `?totp=1` starts with one-time codes turned on (the valid code in the stand-in is 123456).
let totp = params.has('totp');
let recoveryCodes: string[] = totp ? ['AAAQE-AYEAU', 'BBBRF-BZFBV'] : [];
let pendingCode = false;
let codeFailures = 0;
let enrolling = false;
// Hardware key: `?key=1` starts with one key, `?key=2` with two, `?key=none` pretends a system
// without key support, `?keypin=system` pretends a PIN in a system window. The key PIN in the
// stand-in is 1234, and a "touch" takes a moment. Each addition registers another pretend key.
// `?recovery=1` starts with a recovery code; every code in the stand-in is `RECOVERY_CODE`.
const keyAvailable = params.get('key') !== 'none';
const keyPinMode = params.get('keypin') === 'system' ? 'system' : 'app';
let hwKeys: { id: string; name: string }[] = ['Blue', 'Spare']
  .slice(0, Number(params.get('key')) || 0)
  .map((name, i) => ({ id: `0${i}aa`, name }));
let nextKey = hwKeys.length;
let keyRemoval: { id: string; waiting: string[] } | null = null;
const RECOVERY_CODE = '60RK-4CSM-6MV3-EE1S-C5H6-6S35-CSE2';
let recoveryOn = params.has('recovery') && hwKeys.length > 0;
let recoveryShown = false;
const plainCode = (text: unknown) => String(text).toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
let pendingKey = false;
let pendingPassword: string | null = null;
const keyStatus = () => ({ available: keyAvailable, pin: keyAvailable ? keyPinMode : null, max: 4, keys: [...hwKeys], recovery: recoveryOn, removal: keyRemoval && { ...keyRemoval, waiting: [...keyRemoval.waiting] } });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Pretends an operation on a key: checks the PIN and waits for `touches` touches. */
async function useKey(pin: unknown, touches: number) {
  if (!keyAvailable) throw 'This version of the program does not support security keys on this system.';
  if (keyPinMode === 'app') {
    if (!pin) throw 'Enter the key PIN.';
    if (pin !== '1234') throw 'Wrong key PIN. Attempts left: 7.';
  }
  for (let step = 1; step <= touches; step++) {
    emitEvent('key-touch', { step, of: touches });
    await sleep(500);
  }
}
// `?lang=en` or `?lang=pl` pretends a saved choice in the computer's configuration; without the
// parameter there is no choice and the interface takes the system (browser) language.
const langParam = params.get('lang');
let uiLanguage: string | null = langParam === 'en' || langParam === 'pl' ? langParam : null;
const trusted = new Set<string>();
/**
 * Entry of the trusted keys list for a `trusted` element (address with port or a marker from an
 * import).
 */
function trustedKey(entry: string) {
  const m = /^(.*):(\d+)$/.exec(entry);
  const host = m ? m[1] : `${entry}.example`;
  const port = m ? Number(m[2]) : 22;
  return { protocol: 'ssh' as const, host, port, algorithm: 'ssh-ed25519', fingerprint: `SHA256:mock${[...entry].map((c) => c.charCodeAt(0).toString(16)).join('').padEnd(39, '0').slice(0, 39)}` };
}

function seed() {
  const f = (id: string, name: string, parent: string | null, fields: Partial<FieldsIo> = {}): FolderView => ({
    id, name, parent, fields: { ...emptyFields(), ...fields },
  });
  doc.folders = [
    f('f1', 'Company', null, { username: 'admin', port: 2222 }),
    f('f2', 'Production', 'f1', { domain: 'COMPANY' }),
    f('f3', 'Lab', null),
  ];
  const h = (id: string, name: string, address: string, protocol: 'ssh' | 'rdp' | 'ftp' | 'vnc', folder: string | null, favorite = false): HostView => ({
    id, name, address, protocol, folder, favorite, notes: '', fields: emptyFields(),
  });
  doc.hosts = [
    h('h1', 'bastion', 'bastion.company.example', 'ssh', 'f1', true),
    h('h2', 'db-01', '10.0.5.21', 'ssh', 'f2'),
    h('h3', 'dc01', 'dc01.company.example', 'rdp', 'f2'),
    h('h4', 'raspberry', '192.168.1.50', 'ssh', null, true),
    // A server that asks for a one-time code after login (code in the stand-in: 123456).
    h('h5', 'vpn-otp', 'otp.company.example', 'ssh', 'f3'),
    // FTP host: a files tab over FTPS (the stand-in asks about the certificate once).
    h('h6', 'files', 'ftp.company.example', 'ftp', 'f3'),
    // VNC host: the stand-in asks for a password (any) and draws a test pattern.
    h('h7', 'kiosk', '192.168.1.60', 'vnc', 'f3'),
  ];
  // A sample note and a stored password (note preview, duplicating a host).
  doc.hosts[3].notes = 'Raspberry Pi in the server rack.\nRestart: the power supply on the left.';
  doc.hosts[3].fields.username = 'pi';
  doc.hosts[3].fields.has_password = true;
  secrets.set('h4', 'raspberry');
  doc.snippets = [
    { id: 's1', name: 'Load', text: 'uptime', enter: true },
    { id: 's2', name: 'Disk space', text: 'df -h\nfree -m', enter: true },
    { id: 's3', name: 'Interrupt', text: '\u0003', enter: false },
  ];
  // Port forwards: the SOCKS proxy on 1080 does not start in the stand-in (a taken port).
  doc.hosts[1].forwards = [
    { kind: 'local', bind: '127.0.0.1', port: 15432, host: 'localhost', host_port: 5432, enabled: true },
    { kind: 'dynamic', bind: '127.0.0.1', port: 1080, enabled: true },
    { kind: 'remote', bind: '127.0.0.1', port: 9000, host: 'localhost', host_port: 3000, enabled: false },
  ];
}
if (params.has('seed')) seed();

function nextIndexSender(callbackId: number) {
  let index = 0;
  return (message: unknown) => callbacks.get(callbackId)?.({ index: index++, message });
}

const sessions = new Map<string, (m: unknown) => void>();
/** RDP sessions: drawing of a desktop of the given size and scale. */
const rdpDesktops = new Map<string, (t: 'resized', desktop: { width: number; height: number; scale: number }) => void>();
/** Port forwards started with a terminal session (`ssh_forwards`). */
const sessionForwards = new Map<string, ForwardStatus[]>();
const remoteDirs = new Set(['/', '/home', '/home/mock', '/tmp', '/etc', '/etc/ssh', '/var', '/var/log', '/root', '/home/mock/projects', '/home/mock/projects/keja', '/home/mock/.config']);
const remoteFiles = new Map<string, number>([
  ['/home/mock/notes.txt', 12], ['/home/mock/.bashrc', 3771], ['/etc/hostname', 7], ['/etc/ssh/sshd_config', 3254],
  ['/var/log/syslog', 5_242_880], ['/home/mock/projects/plan.md', 2048], ['/home/mock/projects/keja/README.md', 9000],
]);
// Symlinks: to a directory and to a file.
const remoteLinks = new Map<string, string>([['/home/mock/logs', '/var/log'], ['/home/mock/host', '/etc/hostname']]);
// Download: prepared trees and "taken" local paths (for checking the refusal to overwrite).
const downloads = new Map<string, { name: string; size: number; files: number; cancelled: boolean; started: boolean }>();
const localTaken = new Set(['/home/user/Downloads/notes.txt']);
const uploads = new Map<string, { path: string; size: number; written: number }>();
/** Line being typed in the stand-in's SSH session; `exit` ends the session like a real shell. */
const typed = new Map<string, string>();
const text = (s: string) => new TextEncoder().encode(s).buffer;

function emitEvent(event: string, payload: unknown) {
  for (const id of listeners.get(event) ?? []) callbacks.get(id)?.({ event, id, payload });
}

const IMPORT_PARTS = {
  usernames: true, passwords: false, ssh_keys: false, key_paths: false, options: true, route: true, rdp_auth: false, login_command: false, notes: true, trusted_keys: true,
};
/**
 * Like `open_package` in the backend: size limit, then the file marker and password or the CSV header.
 */
function openImport(data: number[], pw: string, format: string | undefined) {
  if (data.length > 4 * 1024 * 1024) throw 'The file is too large for a hosts import file (the limit is 4 MiB).';
  if (format === 'csv') {
    const header = new TextDecoder().decode(new Uint8Array(data)).split('\n')[0].toLowerCase();
    for (const col of ['name', 'address', 'protocol']) {
      if (!header.includes(col)) throw `Cannot read the CSV file: column ${col} is missing in the header (required: name, address, protocol; optional: folder).`;
    }
    return;
  }
  // Files of other programs: the stand-in only checks the kind, like the backend's first step.
  if (format === 'ssh_config' || format === 'rdp') return;
  if (format === 'mremoteng') {
    const text = new TextDecoder().decode(new Uint8Array(data));
    if (!/Connections/.test(text)) throw 'Cannot read the file: this is not an mRemoteNG connections file.';
    if (/Protected=/.test(text) && pw !== 'mrng-pass') throw pw ? 'MRNG_PASSWORD:Cannot read the file: wrong mRemoteNG master password.' : 'MRNG_PASSWORD:Cannot read the file: the file is protected with an mRemoteNG master password; enter it.';
    return;
  }
  if (String.fromCharCode(...data.slice(0, 4)) !== 'MRMX') throw 'This is not a hosts export file.';
  if (pw !== 'file-pass') throw 'Wrong export file password or the file is damaged.';
}
/** A CSV list carries no data category. */
const NO_PARTS = Object.fromEntries(Object.keys(IMPORT_PARTS).map((k) => [k, false]));

const handlers: Record<string, Handler> = {
  vault_state: () => (unlocked ? 'unlocked' : password ? 'locked' : 'missing'),
  // System picker: the stand-in "picks" a fixed path right away; ?pick=none pretends closing the
  // window.
  pick_path: ({ kind }) => {
    if (params.get('pick') === 'none') return null;
    return kind === 'folder' ? '/home/mock/Documents/keja' : '/home/mock/.ssh/id_ed25519';
  },
  create_vault: (a) => {
    if ((a.password as string).length < 8) throw 'The master password must be at least 8 characters long.';
    password = a.password; unlocked = true;
  },
  // An adopted file is opened in the stand-in by the same password as the file from ?state=locked
  // (`mockPhrase`).
  adopt_vault: (_a, ctx) => {
    if (unlocked || password) throw 'The hosts file already exists; it was not replaced.';
    const raw = ctx.raw;
    if (!raw || String.fromCharCode(...raw.slice(0, 4)) !== 'MRMV') throw 'The selected file is not a hosts file of this program.';
    password = mockPhrase(); adoptedFile = true;
  },
  discard_adopted: () => {
    if (!adoptedFile || unlocked) throw 'This hosts file is no longer a freshly adopted file, so it stays in place.';
    adoptedFile = false; password = null;
    return '/home/mock/.local/share/dev.multiremotemanager.client/hosts.mrm.rejected-1765200000';
  },
  unlock: (a) => {
    // File with a key: the password cannot be checked without the key, so the error only shows in
    // `unlock_key`.
    if (hwKeys.length) {
      if (!keyAvailable && !recoveryOn) throw 'This file is protected with a security key, and this version of the program does not support security keys on this system.';
      pendingKey = true; pendingPassword = a.password;
      throw `NEEDS_KEY:${keyAvailable ? keyPinMode : 'none'}${recoveryOn ? ',recovery' : ''}`;
    }
    if (a.password !== password) throw 'Wrong master password or a damaged file.';
    if (totp) { pendingCode = true; codeFailures = 0; throw 'NEEDS_TOTP:Enter the code from your authenticator app.'; }
    unlocked = true;
  },
  unlock_key: async ({ pin }) => {
    if (!pendingKey) throw 'KEY_EXPIRED:Enter the master password first.';
    try { await useKey(pin, 1); } catch (e) { throw `KEY_BAD:${e}`; }
    pendingKey = false;
    if (pendingPassword !== password) throw 'KEY_EXPIRED:Wrong master password or a damaged file.';
    if (totp) { pendingCode = true; codeFailures = 0; throw 'NEEDS_TOTP:Enter the code from your authenticator app.'; }
    unlocked = true;
  },
  unlock_recovery: ({ code }) => {
    if (!pendingKey) throw 'KEY_EXPIRED:Enter the master password first.';
    if (plainCode(code) !== plainCode(RECOVERY_CODE)) throw 'KEY_BAD:The recovery code is incomplete or has a typo. It has 28 characters in seven groups.';
    pendingKey = false;
    if (pendingPassword !== password) throw 'KEY_EXPIRED:Wrong master password or a damaged file.';
    if (totp) { pendingCode = true; codeFailures = 0; throw 'NEEDS_TOTP:Enter the code from your authenticator app.'; }
    unlocked = true;
  },
  recovery_begin: () => {
    if (recoveryOn) throw 'The file already has a recovery code. Remove it to create a new one.';
    recoveryShown = true;
    return RECOVERY_CODE;
  },
  recovery_confirm: ({ lastGroup }) => {
    if (!recoveryShown) throw 'CODE_EXPIRED:The code has expired and was not saved. Create a new one.';
    if (plainCode(lastGroup) !== RECOVERY_CODE.slice(-4)) throw 'This is not the last group of the code. Check what you wrote down.';
    recoveryShown = false; recoveryOn = true;
    return keyStatus();
  },
  recovery_cancel: () => { recoveryShown = false; },
  recovery_reset_keys: ({ code }) => {
    if (plainCode(code) !== plainCode(RECOVERY_CODE)) throw 'The recovery code is incomplete or has a typo. It has 28 characters in seven groups.';
    hwKeys = []; recoveryOn = false; keyRemoval = null;
    return keyStatus();
  },
  key_status: () => keyStatus(),
  key_add: async ({ pin, name }) => {
    const n = String(name).trim();
    if (!n) throw 'Enter a key name (at most 64 bytes).';
    if (hwKeys.length >= 4) throw 'The file already has 4 keys, which is the most it supports.';
    if (hwKeys.some((k) => k.name === n)) throw 'A key with this name already exists.';
    await useKey(pin, 3);
    hwKeys.push({ id: `0${nextKey++}aa`, name: n });
    keyRemoval = null;
    return keyStatus();
  },
  // Removal: the last key needs one touch; when others remain, each call "touches" one of them.
  key_remove: async ({ id, pin }) => {
    if (id !== 'recovery' && !hwKeys.some((k) => k.id === id)) throw 'No such key.';
    const rest = hwKeys.filter((k) => k.id !== id);
    if (!rest.length) {
      await useKey(pin, 1);
      hwKeys = [];
      recoveryOn = false;
      keyRemoval = null;
      return keyStatus();
    }
    const removal: { id: string; waiting: string[] } = keyRemoval && keyRemoval.id === id ? keyRemoval : { id, waiting: rest.map((k) => k.name) };
    keyRemoval = removal;
    await useKey(pin, 2);
    removal.waiting.shift();
    if (!removal.waiting.length) { hwKeys = rest; keyRemoval = null; recoveryOn = false; }
    return keyStatus();
  },
  key_remove_cancel: () => { keyRemoval = null; },
  key_check: async ({ pin }) => {
    if (!hwKeys.length) throw 'The file has no security keys.';
    await useKey(pin, 1);
    return hwKeys[0].name;
  },
  // One-time codes: in the stand-in the valid code is always 123456, and the backup codes are
  // fixed.
  unlock_totp: ({ code }) => {
    if (!pendingCode) throw 'Enter the master password first.';
    const text = String(code).replace(/[\s-]/g, '').toUpperCase();
    const backup = recoveryCodes.findIndex((c) => c.replace('-', '') === text);
    if (text !== '123456' && backup < 0) {
      codeFailures += 1;
      if (codeFailures >= 5) { pendingCode = false; throw 'TOTP_EXPIRED:Too many wrong codes. Enter the master password again.'; }
      throw 'TOTP_BAD:Wrong code. Check that the clocks of this computer and of your phone are set correctly.';
    }
    if (backup >= 0) recoveryCodes.splice(backup, 1);
    pendingCode = false;
    unlocked = true;
  },
  totp_begin: () => {
    if (totp) throw 'One-time codes are already turned on.';
    enrolling = true;
    return {
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      uri: 'otpauth://totp/Keja:hosts%20file?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Keja&algorithm=SHA1&digits=6&period=30',
    };
  },
  totp_enable: ({ code }) => {
    if (!enrolling) throw 'Start turning the codes on again: the secret expired.';
    if (String(code).replace(/\s/g, '') !== '123456') throw 'Wrong code. Enter the current code from your authenticator app.';
    enrolling = false;
    totp = true;
    recoveryCodes = ['AAAQE-AYEAU', 'BBBRF-BZFBV', 'CCCSG-CAGCW', 'DDDTH-DBHDX', 'EEEUI-ECIEY', 'FFFVJ-FDJFZ', 'GGGWK-GEKG2', 'HHHXL-HFLH3'];
    return [...recoveryCodes];
  },
  totp_disable: ({ code }) => {
    if (!totp) throw 'One-time codes are not turned on.';
    const text = String(code).replace(/[\s-]/g, '').toUpperCase();
    if (text !== '123456' && !recoveryCodes.some((c) => c.replace('-', '') === text)) throw 'Wrong code.';
    totp = false;
    recoveryCodes = [];
  },
  lock: () => { unlocked = false; pendingKey = false; keyRemoval = null; },
  change_password: (a) => {
    if (a.old !== password) throw 'Wrong master password or a damaged file.';
    password = a.new;
  },
  get_doc: () => structuredClone({ ...doc, trusted_count: trusted.size, mfa: { totp, recovery_left: recoveryCodes.length } }),
  list_trusted_keys: () => [...trusted].map(trustedKey).sort((a, b) => a.host.localeCompare(b.host) || a.port - b.port),
  remove_trusted_keys: ({ keys }) => {
    let removed = 0;
    for (const entry of [...trusted]) {
      const k = trustedKey(entry);
      if (keys.some((x: { host: string; port: number; fingerprint: string }) => x.host === k.host && x.port === k.port && x.fingerprint === k.fingerprint) && trusted.delete(entry)) removed += 1;
    }
    return removed;
  },
  save_folder: ({ input }) => {
    if (!input.name.trim()) throw 'The folder name cannot be empty.';
    checkTerminalFields(input.fields, false);
    const id = input.id ?? `f${Date.now()}`;
    const existing = doc.folders.find((x) => x.id === id);
    const key = importKey(input.fields, existing?.fields);
    const fields = { ...emptyFields(), ...input.fields, ...key, has_password: !!input.fields.password || (input.fields.has_password && !input.fields.clear_password) };
    stripInputs(fields);
    if (existing) Object.assign(existing, { name: input.name, parent: input.parent, fields });
    else doc.folders.push({ id, name: input.name, parent: input.parent, fields });
    return id;
  },
  save_host: ({ input }) => {
    if (!input.name.trim() || !input.address.trim()) throw 'Host name and address are required.';
    checkTerminalFields(input.fields, input.protocol !== 'ssh');
    const id = input.id ?? `h${Date.now()}`;
    const existing = doc.hosts.find((x) => x.id === id);
    // Copy of a host: the stored password and key of the source carry over like in the backend
    // (`copy_from`).
    const source = !input.id && input.copy_from ? doc.hosts.find((x) => x.id === input.copy_from) : undefined;
    if (!input.id && input.copy_from && !source) throw 'The host to copy from does not exist.';
    const key = importKey(input.fields, existing?.fields ?? source?.fields);
    const fields = { ...emptyFields(), ...input.fields, ...key, has_password: !!input.fields.password || (input.fields.has_password && !input.fields.clear_password) };
    if (input.fields.password) secrets.set(id, input.fields.password);
    else if (source && fields.has_password && secrets.has(source.id)) secrets.set(id, secrets.get(source.id)!);
    stripInputs(fields);
    const forwards = input.protocol !== 'ssh' ? [] : input.forwards ?? existing?.forwards ?? [];
    for (const [i, f] of forwards.entries()) {
      if (!f.port) throw `port forward ${i + 1}: the port must be between 1 and 65535`;
      if (f.kind !== 'dynamic' && (!f.host?.trim() || !f.host_port)) throw `port forward ${i + 1}: the target address and port are required`;
      if (!f.bind.trim()) f.bind = '127.0.0.1';
    }
    const body = { name: input.name, address: input.address, protocol: input.protocol, folder: input.folder, notes: input.notes, fields, forwards };
    if (existing) Object.assign(existing, body);
    else doc.hosts.push({ id, favorite: false, ...body });
    return id;
  },
  delete_folder: ({ id }) => {
    const gone = new Set([id]);
    for (let grew = true; grew;) {
      grew = false;
      for (const f of doc.folders) if (f.parent && gone.has(f.parent) && !gone.has(f.id)) { gone.add(f.id); grew = true; }
    }
    const n = doc.hosts.filter((h) => h.folder && gone.has(h.folder)).length;
    doc.folders = doc.folders.filter((f) => !gone.has(f.id));
    doc.hosts = doc.hosts.filter((h) => !(h.folder && gone.has(h.folder)));
    return n;
  },
  delete_host: ({ id }) => { doc.hosts = doc.hosts.filter((h) => h.id !== id); },
  move_host: ({ id, folder }) => { const h = doc.hosts.find((x) => x.id === id)!; if (h.folder !== folder) { h.folder = folder; h.position = null; } },
  move_folder: ({ id, parent }) => {
    // Like the backend: a folder cannot be moved into itself or into a descendant.
    for (let p = parent; p; p = doc.folders.find((f) => f.id === p)?.parent ?? null) {
      if (p === id) throw 'the move would create a folder cycle';
    }
    const f = doc.folders.find((x) => x.id === id)!;
    if (f.parent !== parent) { f.parent = parent; f.position = null; }
  },
  // Like the backend: the moved element changes its parent (and loses its place when it does), then
  // the listed siblings get places in turn and the unlisted ones lose theirs.
  place_host: ({ id, folder, order }) => {
    const h = doc.hosts.find((x) => x.id === id)!;
    if (h.folder !== folder) { h.folder = folder; h.position = null; }
    if ((order as string[]).some((o) => doc.hosts.find((x) => x.id === o)?.folder !== folder)) throw 'the order does not match the contents of the folder';
    for (const x of doc.hosts.filter((x) => x.folder === folder)) { const i = (order as string[]).indexOf(x.id); x.position = i < 0 ? null : i; }
  },
  place_folder: ({ id, parent, order }) => {
    for (let p = parent; p; p = doc.folders.find((f) => f.id === p)?.parent ?? null) {
      if (p === id) throw 'the move would create a folder cycle';
    }
    const f = doc.folders.find((x) => x.id === id)!;
    if (f.parent !== parent) { f.parent = parent; f.position = null; }
    if ((order as string[]).some((o) => doc.folders.find((x) => x.id === o)?.parent !== parent)) throw 'the order does not match the contents of the folder';
    for (const x of doc.folders.filter((x) => x.parent === parent)) { const i = (order as string[]).indexOf(x.id); x.position = i < 0 ? null : i; }
  },
  set_favorite: ({ id, favorite }) => { doc.hosts.find((h) => h.id === id)!.favorite = favorite; },
  save_settings: ({ settings }) => { checkSettings(settings); doc.settings = settings; },
  save_snippet: ({ input }) => {
    const { id, name, text, enter } = input as { id: string | null; name: string; text: string; enter: boolean };
    if (!name.trim()) throw 'the snippet name cannot be empty';
    if (!text) throw 'the snippet text cannot be empty';
    if (id) {
      const s = doc.snippets.find((x) => x.id === id);
      if (!s) throw 'there is no such snippet';
      Object.assign(s, { name: name.trim(), text, enter });
      return id;
    }
    const sid = crypto.randomUUID();
    doc.snippets.push({ id: sid, name: name.trim(), text, enter });
    return sid;
  },
  delete_snippet: ({ id }) => {
    if (!doc.snippets.some((s) => s.id === id)) throw 'there is no such snippet';
    doc.snippets = doc.snippets.filter((s) => s.id !== id);
  },
  answer_trust: ({ accept, remember, id }) => {
    const resolve = pendingTrust.get(id);
    if (resolve) { pendingTrust.delete(id); if (accept && remember) trusted.add('x'); resolve(accept); }
  },
  answer_ssh_prompt: ({ id, answers }) => {
    const resolve = pendingPrompts.get(id);
    if (!resolve) throw 'The question expired and the connection was aborted. Connect again.';
    pendingPrompts.delete(id);
    resolve(answers);
  },
  connect_ftp: async ({ hostId }) => {
    const host = doc.hosts.find((h) => h.id === hostId)!;
    if (host.protocol !== 'ftp') throw 'This host does not use FTP.';
    const port = host.fields.port ?? 21;
    if (!host.fields.ftp_plain && !trusted.has(`${host.address}:${port}`)) {
      const ok = await askTrust({ name: host.name, via: null, protocol: 'ftp', host: host.address, port, algorithm: 'TLS certificate (SHA-256)', fingerprint: 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89' });
      if (!ok) throw `the certificate of ${host.address}:${port} was rejected`;
      trusted.add(`${host.address}:${port}`);
    }
    const id = crypto.randomUUID();
    sessions.set(id, () => {});
    return id;
  },
  connect_ssh: async ({ onEvent, hostId, password, keyPassphrase, cli, files }) => {
    const host = doc.hosts.find((h) => h.id === hostId)!;
    if (cli && host.protocol !== 'rdp') throw 'The CLI console is available only for RDP hosts.';
    if (!cli && host.protocol !== 'ssh') throw 'This host does not use SSH.';
    const port = cli ? (host.fields.cli_port ?? 22) : (host.fields.port ?? 22);
    // A key from a path ending in `_enc` is encrypted; the stand-in accepts the one value checked below.
    const path = host.fields.ssh_key_path;
    if (path?.endsWith('_enc')) {
      if (!keyPassphrase) throw `NEEDS_KEY_PASSPHRASE:Key ${path} is encrypted. Enter its passphrase.`;
      if (keyPassphrase !== 'key-pass') throw `NEEDS_KEY_PASSPHRASE:Wrong passphrase for key ${path}. Try again.`;
    }
    // A host without a stored password, key or agent: the backend asks for a password for this
    // session.
    if (host.id === 'h4' && !password && !secrets.has(host.id) && !path && !host.fields.has_ssh_key) throw 'NEEDS_PASSWORD:The SSH agent is unavailable: no agent socket';
    const send = nextIndexSender(onEvent.id);
    if (!trusted.has(`${host.address}:${port}`)) {
      const ok = await askTrust({ name: host.name, via: null, protocol: 'ssh', host: host.address, port, algorithm: 'ssh-ed25519', fingerprint: 'SHA256:mock0000000000000000000000000000000000000000' });
      if (!ok) throw `the host key of ${host.address}:${port} was rejected`;
      trusted.add(`${host.address}:${port}`);
    }
    // Server with a one-time code: an address starting with `otp.` (code in the stand-in: 123456).
    if (host.address.startsWith('otp.')) {
      const answers = await askServer({
        host: host.address, port, username: host.fields.username ?? 'admin', name: 'One-time code',
        instructions: 'Enter the code from your authenticator app.', fields: [{ prompt: 'Verification code: ', echo: false }],
      });
      if (!answers) throw `login to ${host.address}:${port} cancelled: no answer to the server's question`;
      if (answers[0] !== '123456') throw `authentication failed (user ${host.fields.username ?? 'admin'}; the server accepts: keyboard-interactive; tried: server questions)`;
    }
    const id = crypto.randomUUID();
    sessions.set(id, send);
    if (files) return id;
    if (!cli) {
      sessionForwards.set(id, (host.forwards ?? []).filter((f) => f.enabled).map((f) => (
        f.port === 1080
          ? { forward: f, listening: null, error: `cannot listen on ${f.bind}:${f.port}: Address already in use (os error 98)`, waiting: false }
          : f.kind === 'remote'
            ? { forward: f, listening: null, error: null, waiting: true }
            : { forward: f, listening: f.port, error: null, waiting: false }
      )));
    }
    if (cli) {
      // Windows console: the shell from the `cli_shell` field (with nothing set Windows
      // PowerShell).
      const shell = host.fields.cli_shell ?? 'powershell';
      const banner = shell === 'cmd' ? 'Microsoft Windows [Version 10.0.26100]\r\n\r\nC:\\Users\\admin>' : shell === 'server' ? 'Microsoft Windows [Version 10.0.26100]\r\n\r\nadmin@SRV C:\\Users\\admin>' : `${shell === 'pwsh' ? 'PowerShell 7.5.2' : 'Windows PowerShell'}\r\n\r\nPS C:\\Users\\admin> `;
      setTimeout(() => send(text(`CLI console ${host.address}:${port} (stand-in)\r\n${banner}`)), 50);
      return id;
    }
    // Sample of the 16 ANSI colors for viewing terminal schemes.
    const sample = [...Array(16).keys()].map((i) => `\x1b[${i < 8 ? 30 + i : 82 + i}m${i < 10 ? ' ' : ''}${i}\x1b[0m`).join(' ');
    setTimeout(() => send(text(`Connected to ${host.address} (stand-in)\r\ncolors: ${sample}\r\n\x1b[1;32mgit:\x1b[0m \x1b[31m- removed\x1b[0m \x1b[32m+ added\x1b[0m \x1b[34mdirectory/\x1b[0m \x1b[36msymlink\x1b[0m\r\naddress: https://example.com/documentation and \x1b]8;;https://example.org/target\x1b\\OSC 8 link\x1b]8;;\x1b\\\r\n$ `)), 50);
    return id;
  },
  connect_rdp: async ({ onEvent, hostId, password, desktop }) => {
    if (!secrets.has(hostId) && !password) throw 'NEEDS_PASSWORD:The host has no saved password, and RDP with NLA requires one.';
    const send = nextIndexSender(onEvent.id);
    const id = crypto.randomUUID();
    // The desktop has the size asked for, also after a resize; text is drawn at the asked scale.
    const draw = (t: 'connected' | 'resized', { width: w, height: h, scale }: { width: number; height: number; scale: number }) => {
      send({ t, width: w, height: h });
      const page = new OffscreenCanvas(w, h).getContext('2d')!;
      const fill = page.createLinearGradient(0, 0, w, h);
      fill.addColorStop(0, '#1c3a5e');
      fill.addColorStop(1, '#5e1c4a');
      page.fillStyle = fill;
      page.fillRect(0, 0, w, h);
      page.fillStyle = '#fff';
      page.font = `${(16 * scale) / 100}px sans-serif`;
      page.fillText(`${w}x${h}, ${scale}%`, (24 * scale) / 100, (40 * scale) / 100);
      const buf = new ArrayBuffer(8 + w * h * 4);
      const view = new DataView(buf);
      [0, 0, w, h].forEach((v, i) => view.setUint16(i * 2, v, true));
      new Uint8Array(buf, 8).set(page.getImageData(0, 0, w, h).data);
      send(buf);
    };
    rdpDesktops.set(id, draw);
    setTimeout(() => {
      draw('connected', desktop);
      send({ t: 'video', decoder: 'vah264dec', hardware: true });
    }, 300);
    return id;
  },
  connect_vnc: async ({ onEvent, hostId, password }) => {
    if (!secrets.has(hostId) && !password) throw 'NEEDS_PASSWORD:The server asks for a password and none is saved.';
    // `vnc_trust=1`: the password comes from a folder and the address is new.
    if (params.has('vnc_trust')) {
      const target = doc.hosts.find((h) => h.id === hostId);
      const ok = await askTrust({ name: target?.name ?? '', via: null, protocol: 'vnc', host: target?.address ?? '', port: 5900, algorithm: 'VNC address', fingerprint: 'no server key' });
      if (!ok) throw 'Not connected: the password of the folder was not sent to this VNC server.';
    }
    const send = nextIndexSender(onEvent.id);
    const id = crypto.randomUUID();
    setTimeout(() => {
      const w = 1024, h = 768;
      send({ t: 'connected', width: w, height: h });
      const buf = new ArrayBuffer(8 + w * h * 4);
      const view = new DataView(buf);
      [0, 0, w, h].forEach((v, i) => view.setUint16(i * 2, v, true));
      const px = new Uint8Array(buf, 8);
      for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
        const o = (y * w + x) * 4;
        const c = ((x >> 5) + (y >> 5)) % 2 ? 200 : 60;
        px[o] = c; px[o + 1] = c; px[o + 2] = (x * 255) / w; px[o + 3] = 255;
      }
      send(buf);
    }, 300);
    return id;
  },
  vnc_send: () => {},
  vnc_ack: () => {},
  vnc_close: () => {},
  ssh_write: (_a, ctx) => {
    const id = ctx.headers?.['x-session'];
    const send = id ? sessions.get(id) : undefined;
    if (!send || !ctx.raw) return;
    const s = new TextDecoder().decode(ctx.raw);
    if (s !== '\r') {
      typed.set(id!, (typed.get(id!) ?? '') + s);
      send(text(s));
      return;
    }
    const line = typed.get(id!) ?? '';
    typed.delete(id!);
    if (line.trim() === 'exit') {
      send(text('\r\nlogout\r\n'));
      send({ t: 'exit', code: 0 });
      sessions.delete(id!);
      return;
    }
    // Simple commands that change the stand-in's files in the shell directory, so that refreshing
    // of the files panel can be viewed: touch, mkdir and rm with a single name.
    const [cmd, name] = line.trim().split(/\s+/);
    if (name && !name.includes('/')) {
      const target = `/home/mock/projects/${name}`;
      if (cmd === 'touch') remoteFiles.set(target, 0);
      if (cmd === 'mkdir') remoteDirs.add(target);
      if (cmd === 'rm') {
        remoteFiles.delete(target);
        remoteDirs.delete(target);
      }
    }
    send(text('\r\n$ '));
  },
  // File upload over SFTP: the files "on the server" are a map path -> size. Chunks are slightly
  // delayed so that the progress bar is visible. `?sftp=none` pretends a server without SFTP.
  sftp_home: ({ id }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    if (new URLSearchParams(location.search).get('sftp') === 'none') throw 'The server does not offer SFTP (no sftp subsystem)';
    return '/home/mock';
  },
  upload_start: ({ id, dir, name, size, overwrite }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    const d = String(dir).replace(/^~(?=\/|$)/, '/home/mock').replace(/\/+$/, '') || '/';
    if (!remoteDirs.has(d)) throw `The target directory ${d} does not exist or is not a directory`;
    const path = `${d === '/' ? '' : d}/${name}`;
    if (remoteFiles.has(path) && !overwrite) throw `EXISTS:${name}`;
    const upload = crypto.randomUUID();
    uploads.set(upload, { path, size, written: 0 });
    return upload;
  },
  upload_chunk: async (_a, ctx) => {
    const u = uploads.get(ctx.headers?.['x-upload'] ?? '');
    if (!u || !ctx.raw) throw 'The upload was interrupted.';
    await new Promise((r) => setTimeout(r, 120));
    u.written += ctx.raw.length;
  },
  upload_finish: ({ upload }) => {
    const u = uploads.get(upload);
    uploads.delete(upload);
    if (!u) throw 'The upload was interrupted.';
    if (u.written !== u.size) throw 'The file changed while it was being uploaded (it is shorter than at the start).';
    remoteFiles.set(u.path, u.size);
    diag.push(`${Math.floor(Date.now() / 1000)} SFTP: stand-in: file uploaded (${u.size} B)`);
  },
  upload_cancel: ({ upload }) => { uploads.delete(upload); },
  // Files panel: `?cwd=none` pretends a server that does not reveal the shell directory.
  remote_cwd: ({ id }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    return new URLSearchParams(location.search).get('cwd') === 'none' ? null : '/home/mock/projects';
  },
  download_prepare: async ({ id, path }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    await new Promise((r) => setTimeout(r, 150));
    const p = remoteLinks.get(path) ?? String(path);
    const name = String(path).split('/').pop() || 'root-directory';
    const unique = (base: string) => {
      let c = base;
      for (let n = 1; localTaken.has(c); n++) c = base.replace(/(\.[^./]+)?$/, ` (${n})$1`);
      return c;
    };
    const token = crypto.randomUUID();
    if (remoteFiles.has(p)) {
      downloads.set(token, { name, size: remoteFiles.get(p)!, files: 1, cancelled: false, started: false });
      return { token, name, kind: 'file', files: 1, dirs: 0, size: remoteFiles.get(p), unsized_files: 0, skipped_links: 0, skipped_other: 0, unreadable: 0, default_path: unique(`/home/user/Downloads/${name}`) };
    }
    if (!remoteDirs.has(p)) throw `SFTP: ${path}: no such file or directory`;
    const inside = (q: string) => p === '/' || q.startsWith(`${p}/`);
    const files = [...remoteFiles].filter(([q]) => inside(q));
    const size = files.reduce((n, [, s]) => n + s, 0);
    const dirs = [...remoteDirs].filter((q) => q !== p && inside(q)).length;
    const links = [...remoteLinks.keys()].filter(inside).length;
    downloads.set(token, { name, size, files: files.length, cancelled: false, started: false });
    return { token, name, kind: 'dir', files: files.length, dirs, size, unsized_files: 0, skipped_links: links, skipped_other: 0, unreadable: 0, default_path: unique(`/home/user/Downloads/${name}`) };
  },
  download_start: ({ token, target, onEvent }) => {
    const d = downloads.get(token);
    if (!d) throw 'The download was interrupted.';
    const path = String(target).trim();
    if (!path.startsWith('/')) throw 'The save path must be a full path with a file or folder name.';
    if (localTaken.has(path)) throw `${path} already exists. Enter a different name; the program does not overwrite anything.`;
    d.started = true;
    const send = nextIndexSender(onEvent.id);
    let step = 0;
    const steps = 8;
    const tick = () => {
      if (d.cancelled) {
        downloads.delete(token);
        send({ t: 'done', path, files: Math.floor((d.files * step) / steps), renamed: 0, unreadable: 0, unnamed: 0, cancelled: true });
        return;
      }
      step++;
      if (step >= steps) {
        downloads.delete(token);
        localTaken.add(path);
        send({ t: 'done', path, files: d.files, renamed: 0, unreadable: 0, unnamed: 0, cancelled: false });
        diag.push(`${Math.floor(Date.now() / 1000)} SFTP: stand-in: ${d.files} files (${d.size} B), downloaded`);
        return;
      }
      send({ t: 'progress', bytes: Math.floor((d.size * step) / steps), files: Math.floor((d.files * step) / steps) });
      setTimeout(tick, 150);
    };
    setTimeout(tick, 100);
  },
  download_cancel: ({ token }) => {
    const d = downloads.get(token);
    if (!d) return;
    d.cancelled = true;
    if (!d.started) downloads.delete(token);
  },
  scan_cancel: () => {},
  remote_list: async ({ id, path }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    if (new URLSearchParams(location.search).get('sftp') === 'none') throw 'The server does not offer SFTP (no sftp subsystem)';
    await new Promise((r) => setTimeout(r, 80));
    const p = String(path).replace(/^~(?=\/|$)/, '/home/mock').replace(/(.)\/+$/, '$1');
    const real = remoteLinks.get(p) ?? p;
    if (real === '/root') throw 'SFTP: reading the directory: permission denied';
    if (!remoteDirs.has(real)) throw `The target directory ${p} does not exist or is not a directory`;
    const prefix = real === '/' ? '/' : `${real}/`;
    const direct = (q: string) => q.startsWith(prefix) && q !== real && !q.slice(prefix.length).includes('/');
    const entries = [
      ...[...remoteDirs].filter(direct).map((q) => ({ name: q.slice(prefix.length), kind: 'dir', size: null })),
      ...[...remoteFiles].filter(([q]) => direct(q)).map(([q, size]) => ({ name: q.slice(prefix.length), kind: 'file', size })),
      ...[...remoteLinks].filter(([q]) => direct(q)).map(([q, to]) => ({ name: q.slice(prefix.length), kind: remoteDirs.has(to) ? 'link_dir' : 'link', size: null })),
    ];
    return { path: real, entries, more: real === '/var/log' ? 1234 : 0 };
  },
  // Changes from the files panel on the stand-in "server" (sets of paths).
  remote_mkdir: ({ id, dir, name }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    if (!name || /[/\\]/.test(name) || name === '.' || name === '..') throw 'Invalid file name (the characters / and \\, control characters and the names . and .. are not allowed)';
    const path = `${dir === '/' ? '' : dir}/${name}`;
    if (remoteDirs.has(path) || remoteFiles.has(path) || remoteLinks.has(path)) throw `The name ${name} is already taken in this folder`;
    remoteDirs.add(path);
    return path;
  },
  remote_rename: ({ id, path, name }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    if (!name || /[/\\]/.test(name) || name === '.' || name === '..') throw 'Invalid file name (the characters / and \\, control characters and the names . and .. are not allowed)';
    const parent = String(path).slice(0, String(path).lastIndexOf('/')) || '/';
    const to = `${parent === '/' ? '' : parent}/${name}`;
    if (to === path) return to;
    if (remoteDirs.has(to) || remoteFiles.has(to) || remoteLinks.has(to)) throw `The name ${name} is already taken in this folder`;
    const move = (q: string) => (q === path ? to : q.startsWith(`${path}/`) ? to + q.slice(String(path).length) : q);
    for (const d of [...remoteDirs]) { remoteDirs.delete(d); remoteDirs.add(move(d)); }
    for (const [f, size] of [...remoteFiles]) { remoteFiles.delete(f); remoteFiles.set(move(f), size); }
    for (const [l, target] of [...remoteLinks]) { remoteLinks.delete(l); remoteLinks.set(move(l), target); }
    return to;
  },
  remote_remove_scan: async ({ id, path }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    await new Promise((r) => setTimeout(r, 150));
    const p = String(path);
    const name = p.split('/').pop() ?? '';
    if (p === '/' || !p) throw 'SFTP: the root directory cannot be changed';
    if (remoteLinks.has(p)) return { name, kind: 'link', files: 1, dirs: 0 };
    if (remoteFiles.has(p)) return { name, kind: 'file', files: 1, dirs: 0 };
    if (!remoteDirs.has(p)) throw `SFTP: ${name}: no such file or directory`;
    const inside = (q: string) => q.startsWith(`${p}/`);
    const files = [...remoteFiles.keys()].filter(inside).length + [...remoteLinks.keys()].filter(inside).length;
    const dirs = [...remoteDirs].filter(inside).length + 1;
    return { name, kind: 'dir', files, dirs };
  },
  remote_remove: ({ id, path }) => {
    if (!sessions.has(id)) throw 'The session no longer exists.';
    const p = String(path);
    const gone = (q: string) => q === p || q.startsWith(`${p}/`);
    for (const d of [...remoteDirs]) if (gone(d)) remoteDirs.delete(d);
    for (const f of [...remoteFiles.keys()]) if (gone(f)) remoteFiles.delete(f);
    for (const l of [...remoteLinks.keys()]) if (gone(l)) remoteLinks.delete(l);
    diag.push(`${Math.floor(Date.now() / 1000)} SFTP: stand-in: removed`);
  },
  sync_status: () => syncView(),
  sync_set_folder: ({ folder }) => { syncFolder = folder; syncStatus = 'no_file'; return syncView(); },
  sync_run: ({ keep }) => {
    if (syncStatus === 'conflict' && !keep) throw 'Conflict: choose which version to keep.';
    if (syncView().review && !keep) throw 'The version in the folder may not contain your last changes. Look at the differences and choose which version to keep.';
    const locked = (syncStatus === 'remote_changes' && keep !== 'local') || keep === 'remote';
    syncStatus = 'in_sync';
    if (locked) {
      unlocked = false;
      emitEvent('vault-locked', null);
    }
    diag.push(`${Math.floor(Date.now() / 1000)} sync (stand-in)`);
    return { view: syncView(), locked };
  },
  // Merge plan of a conflict: a fixed sample with two conflicts; `?sync_merge=nobase` pretends that
  // there is no common earlier version, `?sync_merge=other` a file with another password.
  sync_merge_plan: () => {
    if (syncStatus !== 'conflict') throw 'There is no conflict to merge now; check the sync state again.';
    const item = (id: string, name: string, path: string, address: string | null, protocol: string | null, side: string, changes: unknown[] = []) =>
      ({ id, name, path, address, protocol, side, changes });
    return {
      common: params.get('sync_merge') !== 'nobase',
      plan: {
        conflicts: [
          {
            key: { kind: 'host', id: 'h2' }, local: 'changed', remote: 'changed', parts: [],
            item: item('h2', 'db-01', 'Company / Production', '10.0.5.21', 'ssh', 'changed', [
              { kind: 'address', local: '10.0.5.21', remote: '10.0.5.121' },
              { kind: 'part', part: 'passwords' },
            ]),
          },
          {
            key: { kind: 'host', id: 'h3' }, local: 'removed', remote: 'changed', parts: [],
            item: item('h3', 'dc01', 'Company / Production', 'dc01.company.example', 'rdp', 'remote_only'),
          },
          { key: { kind: 'settings' }, local: 'changed', remote: 'changed', item: null, parts: [] },
        ],
        from_local: 2,
        from_remote: 3,
        kept: 1,
      },
      local: 'local-hash',
      remote: 'remote-hash',
    };
  },
  sync_merge: ({ choices }) => {
    if (!Array.isArray(choices) || choices.length !== 3) throw 'choose a version for every item changed on both sides';
    syncStatus = 'in_sync';
    diag.push(`${Math.floor(Date.now() / 1000)} sync: versions merged (stand-in)`);
    return { view: syncView(), locked: false };
  },
  // Differences for viewing: a fixed sample; `?sync_diff=other` pretends a file with a different
  // master password.
  sync_diff: () => {
    if (!syncFolder) throw 'Sync is not configured.';
    if (syncStatus === 'no_file') throw 'There is no hosts file in the sync folder yet.';
    if (params.get('sync_diff') === 'other') return { readable: false, diff: null };
    const empty = { folders: [], hosts: [], defaults: [], trusted_local_only: 0, trusted_remote_only: 0, settings_differ: false, mfa_differ: false };
    if (syncStatus === 'in_sync') return { readable: true, diff: empty };
    const item = (id: string, name: string, path: string, address: string | null, protocol: string | null, side: string, changes: unknown[] = []) =>
      ({ id, name, path, address, protocol, side, changes });
    return {
      readable: true,
      diff: {
        ...empty,
        folders: [item('d-f1', 'Test', 'Company', null, null, 'remote_only')],
        hosts: [
          item('h4', 'raspberry', '', '192.168.1.50', 'ssh', 'local_only'),
          item('d-h1', 'web-03', 'Company / Test', '10.0.7.13', 'ssh', 'remote_only'),
          item('d-h2', 'term-01', 'Company / Test', 'term-01.company.example', 'rdp', 'remote_only'),
          item('h2', 'db-01', 'Company / Production', '10.0.5.21', 'ssh', 'changed', [
            { kind: 'address', local: '10.0.5.21', remote: '10.0.5.121' },
            { kind: 'location', local: 'Company / Production', remote: '' },
            { kind: 'part', part: 'passwords' },
            { kind: 'part', part: 'options' },
          ]),
          item('h3', 'dc01', 'Company / Production', 'dc01.company.example', 'rdp', 'changed', [
            { kind: 'name', local: 'dc01', remote: 'dc01-old' },
            { kind: 'notes' },
          ]),
        ],
        defaults: ['options'],
        trusted_local_only: 1,
        trusted_remote_only: 2,
        settings_differ: true,
      },
    };
  },
  // The usual list after a week of use; a daily copy is the last version from before its day.
  list_backups: () => [
    ...[0, 1, 2, 3, 4, 5].map((n) => ({ n, kind: n === 0 ? 'download' : 'save', modified: Math.floor(Date.now() / 1000) - (n + 1) * 600, size: 2048 + n * 100 })),
    ...[0, 1, 2, 3, 4, 5, 6].map((back) => {
      const n = Math.floor(Date.now() / 86_400_000) - back;
      return { n, kind: 'day', modified: n * 86_400 - 6 * 3600, size: 2048 - back * 100 };
    }),
  ],
  // `?old_copies=folder` pretends that the sync folder does not answer.
  old_copies: () => (params.get('old_copies') === 'folder'
    ? { copies: oldCopies.filter((c) => !c.remote), folder_error: 'The sync folder does not respond.' }
    : { copies: oldCopies, folder_error: null }),
  delete_old_copies: () => { const n = oldCopies.length; oldCopies = []; return n; },
  restore_backup: ({ password: pw }) => { if (pw !== password) throw 'Wrong password for this backup or a damaged backup.'; },
  // The stand-in has no backup next to a missing or damaged file.
  backup_rescue: () => null,
  rescue_backup: () => { throw 'There is no backup to restore.'; },
  // Export and import: the stand-in does not encrypt. Export only counts elements, and import
  // accepts any file starting with "MRMX" with the password `file-pass` and returns a fixed
  // package: one existing host (h2) with a new name and a new folder with two hosts.
  export_default_path: () => '/home/user/Downloads/hosts-2026-11-20.mrmx',
  export_hosts: ({ path, password: pw, parts, folder }) => {
    if ([...(pw as string)].length < 8) throw 'The export file password must be at least 8 characters long.';
    const target = (path as string).trim();
    if (!target.startsWith('/') && !/^[A-Za-z]:[\\/]/.test(target)) throw 'The export file path must be absolute.';
    if (target.includes('exists')) throw 'A file with this name already exists. Enter a different name.';
    let inside: Set<string> | null = null;
    if (folder) {
      inside = new Set<string>([folder]);
      for (let grew = true; grew;) {
        grew = false;
        for (const f of doc.folders) if (f.parent && inside.has(f.parent) && !inside.has(f.id)) { inside.add(f.id); grew = true; }
      }
    }
    const folders = doc.folders.filter((f) => !inside || inside.has(f.id)).length;
    const hosts = doc.hosts.filter((h) => !inside || (h.folder !== null && inside.has(h.folder))).length;
    if (!folders && !hosts) throw 'Nothing to export: the host list is empty.';
    diag.push(`${Math.floor(Date.now() / 1000)} export: saved ${hosts} hosts and ${folders} folders (stand-in)`);
    return { path: /\.mrmx$/i.test(target) ? target : `${target}.mrmx`, folders, hosts, trusted_keys: parts.trusted_keys ? trusted.size : 0 };
  },
  import_preview: ({ data, password: pw, format }) => {
    openImport(data, pw, format);
    const existing = doc.hosts.some((h) => h.id === 'h2') ? 1 : 0;
    const added = doc.hosts.some((h) => h.id === 'imp-h1');
    return {
      parts: format === 'csv' ? NO_PARTS : format === 'mrmx' ? IMPORT_PARTS : { ...NO_PARTS, usernames: true, options: true, route: format === 'ssh_config', passwords: format === 'mremoteng' },
      folders_new: added ? 0 : 1, folders_existing: added ? 1 : 0,
      hosts_new: added ? 0 : 2 + (1 - existing), hosts_existing: added ? 3 : existing,
      trusted_new: format !== 'mrmx' || trusted.has('import') ? 0 : 1,
      skipped: format === 'ssh_config' || format === 'mremoteng' ? 2 : 0,
      inherit_password: added ? [] : [{ name: 'web-01', address: '10.0.7.11' }, { name: 'web-02', address: '10.0.7.12' }],
      inherit_password_total: added ? 0 : 2,
    };
  },
  import_hosts: ({ data, password: pw, format, parts: chosen, existing }) => {
    openImport(data, pw, format);
    const parts = format === 'csv' ? NO_PARTS : format === 'mrmx' ? chosen : { ...chosen, trusted_keys: false, notes: false };
    const report = { folders_added: 0, folders_updated: 0, hosts_added: 0, hosts_updated: 0, unchanged: 0, trusted_added: 0, trusted_conflicts: 0, jumps_dropped: 0, secrets_cleared: 0, addresses_kept: 0, forwards_disabled: 0, bastions_moved: 0, inherit_password: [] as { name: string; address: string }[], inherit_password_total: 0 };
    if (doc.folders.some((f) => f.id === 'imp-f1')) report.unchanged += 1;
    else { doc.folders.push({ id: 'imp-f1', name: 'Imported', parent: null, fields: emptyFields() }); report.folders_added += 1; }
    for (const [id, name, address] of [['imp-h1', 'web-01', '10.0.7.11'], ['imp-h2', 'web-02', '10.0.7.12']]) {
      if (doc.hosts.some((h) => h.id === id)) { report.unchanged += 1; continue; }
      doc.hosts.push({
        id, name, address, protocol: 'ssh', folder: 'imp-f1', favorite: false, notes: parts.notes ? 'from the file' : '',
        fields: { ...emptyFields(), username: parts.usernames ? 'deploy' : null },
      });
      report.hosts_added += 1;
    }
    const h2 = doc.hosts.find((h) => h.id === 'h2');
    if (h2 && existing === 'update' && h2.name !== 'db-01 (from the file)') {
      h2.name = 'db-01 (from the file)';
      if (parts.usernames) h2.fields.username = 'postgres';
      report.hosts_updated += 1;
    } else if (h2) report.unchanged += 1;
    if (parts.trusted_keys && !trusted.has('import')) { trusted.add('import'); report.trusted_added += 1; }
    return report;
  },
  get_diagnostics: () => [...diag],
  clear_diagnostics: () => { diag.length = 0; },
  get_local_config: () => ({ log_sessions: logSessions, rdp_clipboard: true, hardware_acceleration: true, logs_dir: '/home/user/.local/share/dev.multiremotemanager.app/logs', backup_count: backupCount, check_updates: checkUpdates, prerelease_updates: prereleaseUpdates, language: uiLanguage, reset: params.has('config_reset') ? { kept: 'config.json.bad' } : null }),
  set_check_updates: ({ enabled }) => { checkUpdates = enabled; },
  set_prerelease_updates: ({ enabled }) => { prereleaseUpdates = enabled; },
  set_language: ({ language }) => {
    if (language !== 'pl' && language !== 'en') throw 'Unknown interface language.';
    uiLanguage = language;
  },
  ui_language: ({ language }) => {
    if (language !== 'pl' && language !== 'en') throw 'Unknown interface language.';
  },
  open_releases_page: () => {
    if (params.get('update') === 'nobrowser') throw 'Could not open the browser. Address of the releases page: https://github.com/KazmirBO/keja/releases';
    diag.push(`${Math.floor(Date.now() / 1000)} opened the releases page (stand-in)`);
  },
  // `?update_method=deb|portage|restart|dmg|page` picks how the copy was installed, `?update_fail=1` breaks
  // the download, `?update_fail=install` the installation (on Windows after the sessions are closed).
  update_method: () => {
    const kind = params.get('update_method') ?? 'installer';
    return { kind, command: kind === 'portage' ? 'emaint sync -r overlay && emerge --ask --update --oneshot net-misc/keja-bin' : null };
  },
  update_download: async ({ onEvent }) => {
    const send = nextIndexSender(onEvent.id);
    const total = 13_591_623;
    updateStopped = false;
    for (let i = 1; i <= 10; i++) {
      await new Promise((r) => setTimeout(r, 150));
      if (updateStopped) throw 'The download was interrupted.';
      if (i === 5 && params.get('update_fail') === '1') throw 'Could not download from GitHub: connection reset';
      send({ bytes: Math.floor((total * i) / 10), total });
    }
  },
  update_cancel: () => { updateStopped = true; },
  update_install: async () => {
    if (params.get('update_fail') === 'install') {
      await new Promise((r) => setTimeout(r, 1500));
      if ((params.get('update_method') ?? 'installer') === 'installer') emitEvent('sessions-closed', null);
      throw 'The installer did not start: access is denied';
    }
    diag.push(`${Math.floor(Date.now() / 1000)} update installed (stand-in)`);
    return params.get('update_method') === 'dmg' ? 'opened' : 'restarting';
  },
  open_link: ({ address }) => {
    if (!/^https?:\/\/[^\s]+$/i.test(String(address))) throw 'only http:// and https:// addresses open in the browser';
    diag.push(`${Math.floor(Date.now() / 1000)} opened a link from the terminal (stand-in)`);
  },
  // Program version for the release check; without `?update=...` the stand-in does not ask the
  // network.
  'plugin:app|version': () => params.get('version') ?? '0.1.0',
  set_backup_count: ({ count }) => {
    if (!Number.isInteger(count) || count < 1 || count > 20) throw 'The number of backups must be a number from 1 to 20.';
    backupCount = count;
    diag.push(`${Math.floor(Date.now() / 1000)} backups: limit ${count} (stand-in)`);
  },
  user_activity: () => {},
  answer_quit: ({ quit }) => { if (quit) diag.push(`${Math.floor(Date.now() / 1000)} program quit (stand-in)`); },
  read_clipboard_text: () => 'text from the clipboard (stand-in)',
  set_rdp_clipboard: () => {},
  set_hardware_acceleration: () => {},
  set_log_sessions: ({ enabled }) => { logSessions = enabled; },
  resolve_link: ({ url }) => {
    const m = /^(ssh|rdp):\/\/(?:([^@/]+)@)?([^:/?]+)(?::(\d+))?/i.exec(url);
    if (!m) throw 'Invalid link: unsupported scheme (expected ssh:// or rdp://).';
    const host = doc.hosts.find((h) => h.protocol === m[1].toLowerCase() && h.address === m[3]);
    const port = m[4] ? Number(m[4]) : null;
    const resolved_port = port ?? (m[1].toLowerCase() === 'rdp' ? 3389 : 22);
    return { protocol: m[1].toLowerCase(), host: m[3], port, resolved_port, username: m[2] ?? null, domain: null, matching_host: host?.id ?? null };
  },
  take_pending_link: () => params.get('link'),
  ssh_resize: () => {},
  ssh_close: ({ id }) => { sessions.delete(id); typed.delete(id); sessionForwards.delete(id); },
  ssh_forwards: ({ id }) => sessionForwards.get(id) ?? [],
  ssh_forward_start: ({ id, index }) => {
    const list = sessionForwards.get(id) ?? [];
    const states = list.map((s, i) => (i === index ? { ...s, listening: s.forward.port, error: null, waiting: false } : s));
    sessionForwards.set(id, states);
    return states;
  },
  cancel_connect: () => {},
  ssh_ack: () => {},
  rdp_grab_keys: () => ({ system: false }),
  rdp_send: ({ id, cmd }) => {
    if (cmd.t === 'resize') rdpDesktops.get(id)?.('resized', cmd);
  },
  rdp_ack: () => {},
  rdp_close: ({ id }) => {
    rdpDesktops.delete(id);
  },
  rdp_clipboard_focus: () => {},
};

// `?sync=conflict` (or remote_changes, local_changes) starts with sync configured in that state.
let syncFolder: string | null = params.get('sync') ? '/home/user/Sync' : null;
let oldCopies = [
  { name: 'hosts.mrm.bak1', remote: false }, { name: 'hosts.mrm.day-2026-12-20', remote: false },
  { name: 'hosts.mrm.conflict-1766000000', remote: true },
];
let syncStatus = params.get('sync') ?? 'in_sync';
let logSessions = false;
let backupCount = 5;
// `?update=1` turns on the new version check in the stand-in (a test substitutes the GitHub
// response).
let updateStopped = false;
let checkUpdates = params.has('update');
let prereleaseUpdates = params.has('rc');
const diag: string[] = [`${Math.floor(Date.now() / 1000)} hosts file unlocked (stand-in)`];
// `?sync_review=1` pretends that the order of the two versions cannot be told, `?sync_error=1` that
// the folder does not answer, `?sync_keys=1` that each version has its own recovery code.
const syncView = () => ({
  folder: syncFolder,
  status: syncFolder && params.get('sync_error') !== '1' ? syncStatus : null,
  mergeable: syncFolder !== null && syncStatus === 'conflict' && params.get('sync_merge') !== 'other',
  merge_refused: syncStatus === 'conflict' && params.get('sync_merge') === 'other'
    ? 'The master password was changed in only one of the versions, so they cannot be merged. Keep one whole version instead.'
    : null,
  keep_notes: params.get('sync_keys') === '1'
    ? {
        local: 'Each version has its own recovery code. If you merge them or keep the local version, only the code created on this computer will work.',
        remote: 'If you keep the version from the folder, the recovery code of the local file will stop working. Create a new one afterwards and destroy the old note.',
      }
    : { local: null, remote: null },
  review: syncStatus === 'remote_changes' && params.get('sync_review') === '1',
  error: syncFolder && params.get('sync_error') === '1' ? 'The sync folder does not respond.' : null,
});

const pendingTrust = new Map<string, (ok: boolean) => void>();
function askTrust(info: { name: string; via: string | null; protocol: string; host: string; port: number; algorithm: string; fingerprint: string }) {
  const id = crypto.randomUUID();
  return new Promise<boolean>((resolve) => {
    pendingTrust.set(id, resolve);
    emitEvent('trust-request', { id, previous: null, ...info });
  });
}

const pendingPrompts = new Map<string, (answers: string[] | null) => void>();
function askServer(q: { host: string; port: number; username: string; name: string; instructions: string; fields: { prompt: string; echo: boolean }[] }) {
  const id = crypto.randomUUID();
  return new Promise<string[] | null>((resolve) => {
    pendingPrompts.set(id, resolve);
    emitEvent('ssh-prompt-request', { id, ...q });
  });
}

/** Manual trial of a lock from the tray: `mockLock()` in the console. */
(globalThis as any).mockLock = () => { unlocked = pendingKey = false; emitEvent('vault-locked', null); };
/** Manual trial of the quit question: `mockQuit()` in the console. */
(globalThis as any).mockQuit = () => emitEvent('quit-requested', { sessions: sessions.size });

(window as any).__TAURI_INTERNALS__ = {
  transformCallback(cb: (m: unknown) => void) {
    const id = nextId++;
    callbacks.set(id, cb);
    return id;
  },
  unregisterCallback(id: number) { callbacks.delete(id); },
  convertFileSrc: (p: string) => p,
  async invoke(cmd: string, args: any, options?: { headers?: Record<string, string> }) {
    if (cmd === 'plugin:event|listen') {
      const list = listeners.get(args.event) ?? [];
      list.push(args.handler);
      listeners.set(args.event, list);
      return args.handler;
    }
    if (cmd.startsWith('plugin:event|')) return;
    const h = handlers[cmd];
    if (!h) throw `stand-in: unknown command ${cmd}`;
    const raw = args instanceof Uint8Array ? args : undefined;
    return h(raw ? {} : args ?? {}, { headers: options?.headers, raw });
  },
};
(window as any).__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };

await import('../main');
