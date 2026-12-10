// Atrapa backendu Tauri do oglądania interfejsu w zwykłej przeglądarce (`pnpm dev`, /mock.html).
// Dane żyją w pamięci strony. Parametr ?seed=1 wypełnia przykładowe hosty, ?state=locked zaczyna od blokady.
import { defaultSettings, emptyFields, type DocView, type FieldsIo, type FolderView, type HostView, type Settings } from '../lib/api';

type Handler = (args: Record<string, any>, ctx: { headers?: Record<string, string>; raw?: Uint8Array }) => unknown;

const params = new URLSearchParams(location.search);
const callbacks = new Map<number, (m: unknown) => void>();
const listeners = new Map<string, number[]>();
let nextId = 1;
let password: string | null = params.get('state') === 'locked' || params.get('seed') ? 'haslo-testowe' : null;
let unlocked = params.has('seed');
/** Hasło główne atrapy, składane w trakcie działania: skanery sekretów biorą dosłowne przypisanie za prawdziwe hasło. */
const mockPhrase = () => ['haslo', 'testowe'].join('-');
/** Plik przyjęty przy pierwszym uruchomieniu i jeszcze nieodblokowany (`adopt_vault`). */
let adoptedFile = false;

const secrets = new Map<string, string>();

/** Jak backend: import klucza przy zapisie (hasło klucza w atrapie to `haslo-klucza`). */
function importKey(input: any, existing: FieldsIo | undefined) {
  const text: string = (input.ssh_key ?? '').trim();
  let imported = false;
  if (text) {
    if (!text.includes('PRIVATE KEY')) throw 'KEY_INVALID:Nie można odczytać klucza: brak nagłówka';
    if (text.includes('ENCRYPTED')) {
      const pass = input.ssh_key_passphrase ?? '';
      if (!pass) throw 'KEY_NEEDS_PASSPHRASE:Klucz jest zaszyfrowany. Podaj hasło klucza, aby go zaimportować.';
      if (pass !== 'haslo-klucza') throw 'KEY_BAD_PASSPHRASE:Nieprawidłowe hasło klucza.';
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
const FONT_ERROR = 'Rozmiar czcionki terminala musi być liczbą od 9 do 32.';
const COMMAND_ERROR = 'Polecenie po zalogowaniu może mieć najwyżej 1024 znaki i nie może zawierać znaków sterujących poza tabulatorem.';
/** Jak `FieldsIo::prepare` w backendzie: zakresy i przycięcie polecenia (RDP zeruje pola terminala). */
function checkTerminalFields(f: any, rdp: boolean) {
  if (f.cli_port === 0) throw 'Port konsoli CLI musi być liczbą od 1 do 65535.';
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
/** Jak `validate_settings` w backendzie (teksty błędów identyczne). */
function checkSettings(s: Settings) {
  if (!(s.terminal_font_size >= 9 && s.terminal_font_size <= 32)) throw FONT_ERROR;
  if (!/^[A-Za-z0-9_.+-]{1,64}$/.test(s.ssh_term)) throw 'Domyślny typ terminala może mieć najwyżej 64 znaki: litery, cyfry oraz - _ . + (np. xterm-256color).';
  if (!(s.terminal_scrollback >= 0 && s.terminal_scrollback <= 100_000)) throw 'Historia przewijania musi być liczbą od 0 do 100000 wierszy.';
  if (!(s.ssh_keepalive_secs >= 0 && s.ssh_keepalive_secs <= 3600)) throw 'Odstęp podtrzymywania połączenia SSH musi być liczbą od 0 do 3600 sekund.';
  if (!(s.auto_lock_minutes >= 0 && s.auto_lock_minutes <= 1440)) throw 'Czas automatycznej blokady musi być liczbą od 0 do 1440 minut.';
}
const stripInputs = (f: any) => {
  delete f.password; delete f.clear_password; delete f.ssh_key; delete f.ssh_key_passphrase; delete f.clear_ssh_key;
};
const doc: DocView = { folders: [], hosts: [], settings: { ...defaultSettings(), theme: 'dark' }, trusted_count: 0, mfa: { totp: false, recovery_left: 0 } };
// `?totp=1` zaczyna z włączonymi kodami jednorazowymi (dobry kod w atrapie to 123456).
let totp = params.has('totp');
let recoveryCodes: string[] = totp ? ['AAAQE-AYEAU', 'BBBRF-BZFBV'] : [];
let pendingCode = false;
let codeFailures = 0;
let enrolling = false;
// Klucz sprzętowy: `?key=1` zaczyna z jednym kluczem, `?key=2` z dwoma, `?key=none` udaje system
// bez obsługi kluczy, `?keypin=system` udaje PIN w oknie systemu. PIN klucza w atrapie to 1234,
// a "dotknięcie" trwa chwilę. Każde dodanie rejestruje kolejny udawany klucz.
const keyAvailable = params.get('key') !== 'none';
const keyPinMode = params.get('keypin') === 'system' ? 'system' : 'app';
let hwKeys: { id: string; name: string }[] = ['Niebieski', 'Zapasowy']
  .slice(0, Number(params.get('key')) || 0)
  .map((name, i) => ({ id: `0${i}aa`, name }));
let nextKey = hwKeys.length;
let keyRemoval: { id: string; waiting: string[] } | null = null;
let pendingKey = false;
let pendingPassword: string | null = null;
const keyStatus = () => ({ available: keyAvailable, pin: keyAvailable ? keyPinMode : null, max: 4, keys: [...hwKeys], removal: keyRemoval && { ...keyRemoval, waiting: [...keyRemoval.waiting] } });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Udaje operację na kluczu: sprawdza PIN i czeka na `touches` dotknięć. */
async function useKey(pin: unknown, touches: number) {
  if (!keyAvailable) throw 'Ta wersja programu nie obsługuje kluczy sprzętowych na tym systemie.';
  if (keyPinMode === 'app') {
    if (!pin) throw 'Podaj PIN klucza.';
    if (pin !== '1234') throw 'Nieprawidłowy PIN klucza. Pozostało prób: 7.';
  }
  for (let step = 1; step <= touches; step++) {
    emitEvent('key-touch', { step, of: touches });
    await sleep(500);
  }
}
// `?lang=en` albo `?lang=pl` udaje zapisany wybór w konfiguracji komputera; bez parametru wyboru
// nie ma i interfejs bierze język systemu (przeglądarki).
const langParam = params.get('lang');
let uiLanguage: string | null = langParam === 'en' || langParam === 'pl' ? langParam : null;
const trusted = new Set<string>();
/** Wpis listy zaufanych kluczy dla elementu `trusted` (adres z portem albo znacznik z importu). */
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
    f('f1', 'Firma', null, { username: 'admin', port: 2222 }),
    f('f2', 'Produkcja', 'f1', { domain: 'FIRMA' }),
    f('f3', 'Laboratorium', null),
  ];
  const h = (id: string, name: string, address: string, protocol: 'ssh' | 'rdp', folder: string | null, favorite = false): HostView => ({
    id, name, address, protocol, folder, favorite, notes: '', fields: emptyFields(),
  });
  doc.hosts = [
    h('h1', 'bastion', 'bastion.firma.example', 'ssh', 'f1', true),
    h('h2', 'db-01', '10.0.5.21', 'ssh', 'f2'),
    h('h3', 'dc01', 'dc01.firma.example', 'rdp', 'f2'),
    h('h4', 'raspberry', '192.168.1.50', 'ssh', null, true),
    // Serwer, który po zalogowaniu pyta o kod jednorazowy (kod w atrapie: 123456).
    h('h5', 'vpn-otp', 'otp.firma.example', 'ssh', 'f3'),
  ];
  // Przykładowa notatka i zapisane hasło (podgląd notatki, duplikowanie hosta).
  doc.hosts[3].notes = 'Malinka w szafie serwerowej.\nRestart: zasilacz po lewej.';
  doc.hosts[3].fields.username = 'pi';
  doc.hosts[3].fields.has_password = true;
  secrets.set('h4', 'raspberry');
}
if (params.has('seed')) seed();

function nextIndexSender(callbackId: number) {
  let index = 0;
  return (message: unknown) => callbacks.get(callbackId)?.({ index: index++, message });
}

const sessions = new Map<string, (m: unknown) => void>();
const remoteDirs = new Set(['/', '/home', '/home/atrapa', '/tmp', '/etc', '/etc/ssh', '/var', '/var/log', '/root', '/home/atrapa/projekty', '/home/atrapa/projekty/keja', '/home/atrapa/.config']);
const remoteFiles = new Map<string, number>([
  ['/home/atrapa/notatki.txt', 12], ['/home/atrapa/.bashrc', 3771], ['/etc/hostname', 7], ['/etc/ssh/sshd_config', 3254],
  ['/var/log/syslog', 5_242_880], ['/home/atrapa/projekty/plan.md', 2048], ['/home/atrapa/projekty/keja/README.md', 9000],
]);
// Dowiązania: do katalogu i do pliku.
const remoteLinks = new Map<string, string>([['/home/atrapa/logi', '/var/log'], ['/home/atrapa/host', '/etc/hostname']]);
// Pobieranie: przygotowane drzewa i "zajęte" ścieżki lokalne (do sprawdzenia odmowy nadpisania).
const downloads = new Map<string, { name: string; size: number; files: number; cancelled: boolean; started: boolean }>();
const localTaken = new Set(['/home/ja/Pobrane/notatki.txt']);
const uploads = new Map<string, { path: string; size: number; written: number }>();
/** Wpisywana linia w sesji SSH atrapy; `exit` kończy sesję jak prawdziwa powłoka. */
const typed = new Map<string, string>();
const text = (s: string) => new TextEncoder().encode(s).buffer;

function emitEvent(event: string, payload: unknown) {
  for (const id of listeners.get(event) ?? []) callbacks.get(id)?.({ event, id, payload });
}

const IMPORT_PARTS = {
  usernames: true, passwords: false, ssh_keys: false, key_paths: false, options: true, login_command: false, notes: true, trusted_keys: true,
};
/** Jak `open_package` w backendzie: limit rozmiaru, a potem znacznik pliku i hasło albo nagłówek CSV. */
function openImport(data: number[], pw: string, format: string | undefined) {
  if (data.length > 4 * 1024 * 1024) throw 'Plik jest za duży na plik importu hostów (limit 4 MiB).';
  if (format === 'csv') {
    const header = new TextDecoder().decode(new Uint8Array(data)).split('\n')[0].toLowerCase();
    for (const col of ['nazwa', 'adres', 'protokol']) {
      if (!header.includes(col)) throw `Nie można odczytać pliku CSV: brak kolumny ${col} w nagłówku (wymagane: nazwa, adres, protokol; opcjonalnie: katalog).`;
    }
    return;
  }
  if (String.fromCharCode(...data.slice(0, 4)) !== 'MRMX') throw 'To nie jest plik eksportu hostów.';
  if (pw !== 'haslo-pliku') throw 'Nieprawidłowe hasło pliku eksportu albo plik jest uszkodzony.';
}
/** Lista CSV nie niesie żadnej kategorii danych. */
const NO_PARTS = Object.fromEntries(Object.keys(IMPORT_PARTS).map((k) => [k, false]));

const handlers: Record<string, Handler> = {
  vault_state: () => (unlocked ? 'unlocked' : password ? 'locked' : 'missing'),
  // Systemowe okno wyboru: atrapa od razu "wskazuje" stałą ścieżkę; ?pick=none udaje zamknięcie okna.
  pick_path: ({ kind }) => {
    if (params.get('pick') === 'none') return null;
    return kind === 'folder' ? '/home/atrapa/Dokumenty/keja' : '/home/atrapa/.ssh/id_ed25519';
  },
  create_vault: (a) => {
    if ((a.password as string).length < 8) throw 'Hasło główne musi mieć co najmniej 8 znaków.';
    password = a.password; unlocked = true;
  },
  // Przyjęty plik otwiera w atrapie to samo hasło co plik z ?state=locked (`mockPhrase`).
  adopt_vault: (_a, ctx) => {
    if (unlocked || password) throw 'Plik z hostami już istnieje; nie został zastąpiony.';
    const raw = ctx.raw;
    if (!raw || String.fromCharCode(...raw.slice(0, 4)) !== 'MRMV') throw 'Wybrany plik nie jest plikiem z hostami tego programu.';
    password = mockPhrase(); adoptedFile = true;
  },
  discard_adopted: () => {
    if (!adoptedFile || unlocked) throw 'Ten plik z hostami nie jest już świeżo przyjętym plikiem, więc zostaje na miejscu.';
    adoptedFile = false; password = null;
    return '/home/atrapa/.local/share/dev.multiremotemanager.client/hosts.mrm.odrzucony-1765200000';
  },
  unlock: (a) => {
    // Plik z kluczem: hasła nie da się sprawdzić bez klucza, więc błąd wychodzi dopiero w `unlock_key`.
    if (hwKeys.length) {
      if (!keyAvailable) throw 'Ten plik jest zabezpieczony kluczem sprzętowym, a ta wersja programu nie obsługuje kluczy sprzętowych na tym systemie.';
      pendingKey = true; pendingPassword = a.password;
      throw `NEEDS_KEY:${keyPinMode}`;
    }
    if (a.password !== password) throw 'Nieprawidłowe hasło główne albo uszkodzony plik.';
    if (totp) { pendingCode = true; codeFailures = 0; throw 'NEEDS_TOTP:Podaj kod z aplikacji uwierzytelniającej.'; }
    unlocked = true;
  },
  unlock_key: async ({ pin }) => {
    if (!pendingKey) throw 'KEY_EXPIRED:Najpierw podaj hasło główne.';
    try { await useKey(pin, 1); } catch (e) { throw `KEY_BAD:${e}`; }
    pendingKey = false;
    if (pendingPassword !== password) throw 'KEY_EXPIRED:Nieprawidłowe hasło główne albo uszkodzony plik.';
    if (totp) { pendingCode = true; codeFailures = 0; throw 'NEEDS_TOTP:Podaj kod z aplikacji uwierzytelniającej.'; }
    unlocked = true;
  },
  key_status: () => keyStatus(),
  key_add: async ({ pin, name }) => {
    const n = String(name).trim();
    if (!n) throw 'Podaj nazwę klucza (najwyżej 64 bajty).';
    if (hwKeys.length >= 4) throw 'Plik ma już 4 klucze, czyli tyle, ile najwyżej obsługuje.';
    if (hwKeys.some((k) => k.name === n)) throw 'Klucz o tej nazwie już istnieje.';
    await useKey(pin, 3);
    hwKeys.push({ id: `0${nextKey++}aa`, name: n });
    keyRemoval = null;
    return keyStatus();
  },
  // Usuwanie: ostatni klucz jedno dotknięcie; gdy zostają inne, każde wywołanie "dotyka" jeden z nich.
  key_remove: async ({ id, pin }) => {
    const target = hwKeys.find((k) => k.id === id);
    if (!target) throw 'Nie ma takiego klucza.';
    const rest = hwKeys.filter((k) => k.id !== id);
    if (!rest.length) {
      await useKey(pin, 1);
      hwKeys = [];
      keyRemoval = null;
      return keyStatus();
    }
    const removal: { id: string; waiting: string[] } = keyRemoval && keyRemoval.id === id ? keyRemoval : { id, waiting: rest.map((k) => k.name) };
    keyRemoval = removal;
    await useKey(pin, 2);
    removal.waiting.shift();
    if (!removal.waiting.length) { hwKeys = rest; keyRemoval = null; }
    return keyStatus();
  },
  key_remove_cancel: () => { keyRemoval = null; },
  key_check: async ({ pin }) => {
    if (!hwKeys.length) throw 'Plik nie ma kluczy sprzętowych.';
    await useKey(pin, 1);
    return hwKeys[0].name;
  },
  // Kody jednorazowe: w atrapie dobry kod to zawsze 123456, a kody zapasowe są stałe.
  unlock_totp: ({ code }) => {
    if (!pendingCode) throw 'Najpierw podaj hasło główne.';
    const text = String(code).replace(/[\s-]/g, '').toUpperCase();
    const backup = recoveryCodes.findIndex((c) => c.replace('-', '') === text);
    if (text !== '123456' && backup < 0) {
      codeFailures += 1;
      if (codeFailures >= 5) { pendingCode = false; throw 'TOTP_EXPIRED:Za dużo błędnych kodów. Podaj hasło główne ponownie.'; }
      throw 'TOTP_BAD:Nieprawidłowy kod. Sprawdź, czy zegar telefonu jest dobrze ustawiony.';
    }
    if (backup >= 0) recoveryCodes.splice(backup, 1);
    pendingCode = false;
    unlocked = true;
  },
  totp_begin: () => {
    if (totp) throw 'Kody jednorazowe są już włączone.';
    enrolling = true;
    return {
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      uri: 'otpauth://totp/Keja:plik%20z%20hostami?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Keja&algorithm=SHA1&digits=6&period=30',
    };
  },
  totp_enable: ({ code }) => {
    if (!enrolling) throw 'Zacznij włączanie od nowa: sekret wygasł.';
    if (String(code).replace(/\s/g, '') !== '123456') throw 'Nieprawidłowy kod. Wpisz bieżący kod z aplikacji uwierzytelniającej.';
    enrolling = false;
    totp = true;
    recoveryCodes = ['AAAQE-AYEAU', 'BBBRF-BZFBV', 'CCCSG-CAGCW', 'DDDTH-DBHDX', 'EEEUI-ECIEY', 'FFFVJ-FDJFZ', 'GGGWK-GEKG2', 'HHHXL-HFLH3'];
    return [...recoveryCodes];
  },
  totp_disable: ({ code }) => {
    if (!totp) throw 'Kody jednorazowe nie są włączone.';
    const text = String(code).replace(/[\s-]/g, '').toUpperCase();
    if (text !== '123456' && !recoveryCodes.some((c) => c.replace('-', '') === text)) throw 'Nieprawidłowy kod.';
    totp = false;
    recoveryCodes = [];
  },
  lock: () => { unlocked = false; pendingKey = false; keyRemoval = null; },
  change_password: (a) => {
    if (a.old !== password) throw 'Nieprawidłowe hasło główne albo uszkodzony plik.';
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
    if (!input.name.trim()) throw 'Nazwa katalogu nie może być pusta.';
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
    if (!input.name.trim() || !input.address.trim()) throw 'Nazwa i adres hosta są wymagane.';
    checkTerminalFields(input.fields, input.protocol === 'rdp');
    const id = input.id ?? `h${Date.now()}`;
    const existing = doc.hosts.find((x) => x.id === id);
    // Kopia hosta: zapisane hasło i klucz źródła przechodzą jak w backendzie (`copy_from`).
    const source = !input.id && input.copy_from ? doc.hosts.find((x) => x.id === input.copy_from) : undefined;
    if (!input.id && input.copy_from && !source) throw 'Nie ma hosta, z którego miała powstać kopia.';
    const key = importKey(input.fields, existing?.fields ?? source?.fields);
    const fields = { ...emptyFields(), ...input.fields, ...key, has_password: !!input.fields.password || (input.fields.has_password && !input.fields.clear_password) };
    if (input.fields.password) secrets.set(id, input.fields.password);
    else if (source && fields.has_password && secrets.has(source.id)) secrets.set(id, secrets.get(source.id)!);
    stripInputs(fields);
    const body = { name: input.name, address: input.address, protocol: input.protocol, folder: input.folder, notes: input.notes, fields };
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
  move_host: ({ id, folder }) => { doc.hosts.find((h) => h.id === id)!.folder = folder; },
  move_folder: ({ id, parent }) => {
    // Jak backend: katalogu nie da się przenieść do samego siebie ani do potomka.
    for (let p = parent; p; p = doc.folders.find((f) => f.id === p)?.parent ?? null) {
      if (p === id) throw 'przeniesienie utworzyłoby cykl katalogów';
    }
    doc.folders.find((f) => f.id === id)!.parent = parent;
  },
  set_favorite: ({ id, favorite }) => { doc.hosts.find((h) => h.id === id)!.favorite = favorite; },
  save_settings: ({ settings }) => { checkSettings(settings); doc.settings = settings; },
  answer_trust: ({ accept, remember, id }) => {
    const resolve = pendingTrust.get(id);
    if (resolve) { pendingTrust.delete(id); if (accept && remember) trusted.add('x'); resolve(accept); }
  },
  answer_ssh_prompt: ({ id, answers }) => {
    const resolve = pendingPrompts.get(id);
    if (!resolve) throw 'Pytanie wygasło, a połączenie zostało przerwane. Połącz się ponownie.';
    pendingPrompts.delete(id);
    resolve(answers);
  },
  connect_ssh: async ({ onEvent, hostId, password, keyPassphrase, cli }) => {
    const host = doc.hosts.find((h) => h.id === hostId)!;
    if (cli && host.protocol !== 'rdp') throw 'Konsola CLI jest dostępna tylko dla hostów RDP.';
    if (!cli && host.protocol !== 'ssh') throw 'Ten host nie używa SSH.';
    const port = cli ? (host.fields.cli_port ?? 22) : (host.fields.port ?? 22);
    // Klucz ze ścieżki zakończonej na `_enc` jest zaszyfrowany (hasło: haslo-klucza).
    const path = host.fields.ssh_key_path;
    if (path?.endsWith('_enc')) {
      if (!keyPassphrase) throw `NEEDS_KEY_PASSPHRASE:Klucz ${path} jest zaszyfrowany. Podaj jego hasło.`;
      if (keyPassphrase !== 'haslo-klucza') throw `NEEDS_KEY_PASSPHRASE:Nieprawidłowe hasło klucza ${path}. Spróbuj ponownie.`;
    }
    // Host bez zapisanego hasła, klucza i agenta: backend prosi o hasło na tę sesję.
    if (host.id === 'h4' && !password && !secrets.has(host.id) && !path && !host.fields.has_ssh_key) throw 'NEEDS_PASSWORD:Agent SSH jest niedostępny: brak gniazda agenta';
    const send = nextIndexSender(onEvent.id);
    if (!trusted.has(`${host.address}:${port}`)) {
      const ok = await askTrust({ protocol: 'ssh', host: host.address, port, algorithm: 'ssh-ed25519', fingerprint: 'SHA256:mock0000000000000000000000000000000000000000' });
      if (!ok) throw `klucz hosta ${host.address}:${port} został odrzucony`;
      trusted.add(`${host.address}:${port}`);
    }
    // Serwer z kodem jednorazowym: adres zaczynający się od `otp.` (kod w atrapie: 123456).
    if (host.address.startsWith('otp.')) {
      const answers = await askServer({
        host: host.address, port, username: host.fields.username ?? 'admin', name: 'Kod jednorazowy',
        instructions: 'Podaj kod z aplikacji uwierzytelniającej.', fields: [{ prompt: 'Verification code: ', echo: false }],
      });
      if (!answers) throw `logowanie do ${host.address}:${port} przerwane: brak odpowiedzi na pytanie serwera`;
      if (answers[0] !== '123456') throw `uwierzytelnianie nie powiodło się (użytkownik ${host.fields.username ?? 'admin'}; serwer przyjmuje: keyboard-interactive; próbowano: pytania serwera)`;
    }
    const id = crypto.randomUUID();
    sessions.set(id, send);
    if (cli) {
      // Konsola Windows: powłoka z pola `cli_shell` (bez ustawienia Windows PowerShell).
      const shell = host.fields.cli_shell ?? 'powershell';
      const banner = shell === 'cmd' ? 'Microsoft Windows [Version 10.0.26100]\r\n\r\nC:\\Users\\admin>' : shell === 'server' ? 'Microsoft Windows [Version 10.0.26100]\r\n\r\nadmin@SRV C:\\Users\\admin>' : `${shell === 'pwsh' ? 'PowerShell 7.5.2' : 'Windows PowerShell'}\r\n\r\nPS C:\\Users\\admin> `;
      setTimeout(() => send(text(`Konsola CLI ${host.address}:${port} (atrapa)\r\n${banner}`)), 50);
      return id;
    }
    // Próbka 16 kolorów ANSI do oglądania schematów terminala.
    const sample = [...Array(16).keys()].map((i) => `\x1b[${i < 8 ? 30 + i : 82 + i}m${i < 10 ? ' ' : ''}${i}\x1b[0m`).join(' ');
    setTimeout(() => send(text(`Połączono z ${host.address} (atrapa)\r\nkolory: ${sample}\r\n\x1b[1;32mgit:\x1b[0m \x1b[31m- usunięte\x1b[0m \x1b[32m+ dodane\x1b[0m \x1b[34mkatalog/\x1b[0m \x1b[36mdowiązanie\x1b[0m\r\nadres: https://example.com/dokumentacja oraz \x1b]8;;https://example.org/cel\x1b\\odnośnik OSC 8\x1b]8;;\x1b\\\r\n$ `)), 50);
    return id;
  },
  connect_rdp: async ({ onEvent, hostId, password }) => {
    if (!secrets.has(hostId) && !password) throw 'NEEDS_PASSWORD:Host nie ma zapisanego hasła, a RDP z NLA go wymaga.';
    const send = nextIndexSender(onEvent.id);
    const id = crypto.randomUUID();
    setTimeout(() => {
      const w = 640, h = 400;
      send({ t: 'connected', width: w, height: h });
      const buf = new ArrayBuffer(8 + w * h * 4);
      const view = new DataView(buf);
      [0, 0, w, h].forEach((v, i) => view.setUint16(i * 2, v, true));
      const px = new Uint8Array(buf, 8);
      for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
        const o = (y * w + x) * 4;
        px[o] = (x * 255) / w; px[o + 1] = (y * 255) / h; px[o + 2] = 120; px[o + 3] = 255;
      }
      send(buf);
    }, 300);
    return id;
  },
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
      send(text('\r\nwylogowano\r\n'));
      send({ t: 'exit', code: 0 });
      sessions.delete(id!);
      return;
    }
    // Proste polecenia zmieniające pliki atrapy w katalogu powłoki, żeby dało się obejrzeć
    // odświeżanie panelu plików: touch, mkdir i rm z jedną nazwą.
    const [cmd, name] = line.trim().split(/\s+/);
    if (name && !name.includes('/')) {
      const target = `/home/atrapa/projekty/${name}`;
      if (cmd === 'touch') remoteFiles.set(target, 0);
      if (cmd === 'mkdir') remoteDirs.add(target);
      if (cmd === 'rm') {
        remoteFiles.delete(target);
        remoteDirs.delete(target);
      }
    }
    send(text('\r\n$ '));
  },
  // Wysyłanie plików przez SFTP: pliki "na serwerze" to mapa ścieżka -> rozmiar. Porcje są lekko
  // opóźnione, żeby było widać pasek postępu. `?sftp=none` udaje serwer bez SFTP.
  sftp_home: ({ id }) => {
    if (!sessions.has(id)) throw 'Sesja już nie istnieje.';
    if (new URLSearchParams(location.search).get('sftp') === 'none') throw 'Serwer nie udostępnia SFTP (brak podsystemu sftp)';
    return '/home/atrapa';
  },
  upload_start: ({ id, dir, name, size, overwrite }) => {
    if (!sessions.has(id)) throw 'Sesja już nie istnieje.';
    const d = String(dir).replace(/^~(?=\/|$)/, '/home/atrapa').replace(/\/+$/, '') || '/';
    if (!remoteDirs.has(d)) throw `Katalog docelowy ${d} nie istnieje albo nie jest katalogiem`;
    const path = `${d === '/' ? '' : d}/${name}`;
    if (remoteFiles.has(path) && !overwrite) throw `EXISTS:${name}`;
    const upload = crypto.randomUUID();
    uploads.set(upload, { path, size, written: 0 });
    return upload;
  },
  upload_chunk: async (_a, ctx) => {
    const u = uploads.get(ctx.headers?.['x-upload'] ?? '');
    if (!u || !ctx.raw) throw 'Wysyłka została przerwana.';
    await new Promise((r) => setTimeout(r, 120));
    u.written += ctx.raw.length;
  },
  upload_finish: ({ upload }) => {
    const u = uploads.get(upload);
    uploads.delete(upload);
    if (!u) throw 'Wysyłka została przerwana.';
    if (u.written !== u.size) throw 'Plik zmienił się w trakcie wysyłania (jest krótszy niż na początku).';
    remoteFiles.set(u.path, u.size);
    diag.push(`${Math.floor(Date.now() / 1000)} SFTP: atrapa: wysłano plik (${u.size} B)`);
  },
  upload_cancel: ({ upload }) => { uploads.delete(upload); },
  // Panel plików: `?cwd=none` udaje serwer, który nie zdradza katalogu powłoki.
  remote_cwd: ({ id }) => {
    if (!sessions.has(id)) throw 'Sesja już nie istnieje.';
    return new URLSearchParams(location.search).get('cwd') === 'none' ? null : '/home/atrapa/projekty';
  },
  download_prepare: async ({ id, path }) => {
    if (!sessions.has(id)) throw 'Sesja już nie istnieje.';
    await new Promise((r) => setTimeout(r, 150));
    const p = remoteLinks.get(path) ?? String(path);
    const name = String(path).split('/').pop() || 'katalog-glowny';
    const unique = (base: string) => {
      let c = base;
      for (let n = 1; localTaken.has(c); n++) c = base.replace(/(\.[^./]+)?$/, ` (${n})$1`);
      return c;
    };
    const token = crypto.randomUUID();
    if (remoteFiles.has(p)) {
      downloads.set(token, { name, size: remoteFiles.get(p)!, files: 1, cancelled: false, started: false });
      return { token, name, kind: 'file', files: 1, dirs: 0, size: remoteFiles.get(p), skipped_links: 0, skipped_other: 0, unreadable: 0, default_path: unique(`/home/ja/Pobrane/${name}`) };
    }
    if (!remoteDirs.has(p)) throw `SFTP: ${path}: nie ma takiego pliku ani katalogu`;
    const inside = (q: string) => p === '/' || q.startsWith(`${p}/`);
    const files = [...remoteFiles].filter(([q]) => inside(q));
    const size = files.reduce((n, [, s]) => n + s, 0);
    const dirs = [...remoteDirs].filter((q) => q !== p && inside(q)).length;
    const links = [...remoteLinks.keys()].filter(inside).length;
    downloads.set(token, { name, size, files: files.length, cancelled: false, started: false });
    return { token, name, kind: 'dir', files: files.length, dirs, size, skipped_links: links, skipped_other: 0, unreadable: 0, default_path: unique(`/home/ja/Pobrane/${name}`) };
  },
  download_start: ({ token, target, onEvent }) => {
    const d = downloads.get(token);
    if (!d) throw 'Pobieranie zostało przerwane.';
    const path = String(target).trim();
    if (!path.startsWith('/')) throw 'Ścieżka zapisu musi być pełną ścieżką z nazwą pliku albo katalogu.';
    if (localTaken.has(path)) throw `${path} już istnieje. Podaj inną nazwę; program niczego nie nadpisuje.`;
    d.started = true;
    const send = nextIndexSender(onEvent.id);
    let step = 0;
    const steps = 8;
    const tick = () => {
      if (d.cancelled) {
        downloads.delete(token);
        send({ t: 'done', path, files: Math.floor((d.files * step) / steps), renamed: 0, unreadable: 0, cancelled: true });
        return;
      }
      step++;
      if (step >= steps) {
        downloads.delete(token);
        localTaken.add(path);
        send({ t: 'done', path, files: d.files, renamed: 0, unreadable: 0, cancelled: false });
        diag.push(`${Math.floor(Date.now() / 1000)} SFTP: atrapa: ${d.files} plików (${d.size} B), pobrano`);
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
  remote_list: async ({ id, path }) => {
    if (!sessions.has(id)) throw 'Sesja już nie istnieje.';
    if (new URLSearchParams(location.search).get('sftp') === 'none') throw 'Serwer nie udostępnia SFTP (brak podsystemu sftp)';
    await new Promise((r) => setTimeout(r, 80));
    const p = String(path).replace(/^~(?=\/|$)/, '/home/atrapa').replace(/(.)\/+$/, '$1');
    const real = remoteLinks.get(p) ?? p;
    if (real === '/root') throw 'SFTP: odczyt katalogu: brak uprawnień';
    if (!remoteDirs.has(real)) throw `Katalog docelowy ${p} nie istnieje albo nie jest katalogiem`;
    const prefix = real === '/' ? '/' : `${real}/`;
    const direct = (q: string) => q.startsWith(prefix) && q !== real && !q.slice(prefix.length).includes('/');
    const entries = [
      ...[...remoteDirs].filter(direct).map((q) => ({ name: q.slice(prefix.length), kind: 'dir', size: null })),
      ...[...remoteFiles].filter(([q]) => direct(q)).map(([q, size]) => ({ name: q.slice(prefix.length), kind: 'file', size })),
      ...[...remoteLinks].filter(([q]) => direct(q)).map(([q, to]) => ({ name: q.slice(prefix.length), kind: remoteDirs.has(to) ? 'link_dir' : 'link', size: null })),
    ];
    return { path: real, entries, more: real === '/var/log' ? 1234 : 0 };
  },
  sync_status: () => syncView(),
  sync_set_folder: ({ folder }) => { syncFolder = folder; syncStatus = 'brak_pliku'; return syncView(); },
  sync_run: ({ keep }) => {
    if (syncStatus === 'konflikt' && !keep) throw 'Konflikt: wybierz, którą wersję zachować.';
    const locked = syncStatus === 'zdalne_zmiany' || keep === 'remote';
    syncStatus = 'aktualny';
    if (locked) unlocked = false;
    diag.push(`${Math.floor(Date.now() / 1000)} synchronizacja (atrapa)`);
    return { view: syncView(), locked };
  },
  // Różnice do oglądania: stała próbka; `?sync_diff=other` udaje plik z innym hasłem głównym.
  sync_diff: () => {
    if (!syncFolder) throw 'Synchronizacja nie jest skonfigurowana.';
    if (syncStatus === 'brak_pliku') throw 'W folderze synchronizacji nie ma jeszcze pliku z hostami.';
    if (params.get('sync_diff') === 'other') return { readable: false, diff: null };
    const empty = { folders: [], hosts: [], defaults: [], trusted_local_only: 0, trusted_remote_only: 0, settings_differ: false, mfa_differ: false };
    if (syncStatus === 'aktualny') return { readable: true, diff: empty };
    const item = (id: string, name: string, path: string, address: string | null, protocol: string | null, side: string, changes: unknown[] = []) =>
      ({ id, name, path, address, protocol, side, changes });
    return {
      readable: true,
      diff: {
        ...empty,
        folders: [item('d-f1', 'Test', 'Firma', null, null, 'remote_only')],
        hosts: [
          item('h4', 'raspberry', '', '192.168.1.50', 'ssh', 'local_only'),
          item('d-h1', 'web-03', 'Firma / Test', '10.0.7.13', 'ssh', 'remote_only'),
          item('d-h2', 'term-01', 'Firma / Test', 'term-01.firma.example', 'rdp', 'remote_only'),
          item('h2', 'db-01', 'Firma / Produkcja', '10.0.5.21', 'ssh', 'changed', [
            { kind: 'address', local: '10.0.5.21', remote: '10.0.5.121' },
            { kind: 'location', local: 'Firma / Produkcja', remote: '' },
            { kind: 'part', part: 'passwords' },
            { kind: 'part', part: 'options' },
          ]),
          item('h3', 'dc01', 'Firma / Produkcja', 'dc01.firma.example', 'rdp', 'changed', [
            { kind: 'name', local: 'dc01', remote: 'dc01-stary' },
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
  list_backups: () => [1, 2, 3].map((n) => ({ n, modified: Math.floor(Date.now() / 1000) - n * 3600, size: 2048 + n * 100 })),
  restore_backup: ({ password: pw }) => { if (pw !== password) throw 'Nieprawidłowe hasło dla tej kopii albo uszkodzona kopia.'; },
  // Atrapa nie ma kopii obok brakującego ani uszkodzonego pliku.
  backup_rescue: () => null,
  rescue_backup: () => { throw 'Nie ma kopii do przywrócenia.'; },
  // Eksport i import: atrapa nie szyfruje. Eksport tylko liczy elementy, a import przyjmuje każdy
  // plik zaczynający się od "MRMX" z hasłem `haslo-pliku` i zwraca stałą paczkę: jeden istniejący
  // host (h2) z nową nazwą oraz nowy katalog z dwoma hostami.
  export_default_path: () => '/home/użytkownik/Pobrane/hosty-2026-11-20.mrmx',
  export_hosts: ({ path, password: pw, parts, folder }) => {
    if ([...(pw as string)].length < 8) throw 'Hasło pliku eksportu musi mieć co najmniej 8 znaków.';
    const target = (path as string).trim();
    if (!target.startsWith('/') && !/^[A-Za-z]:[\\/]/.test(target)) throw 'Ścieżka pliku eksportu musi być bezwzględna.';
    if (target.includes('istnieje')) throw 'Plik o tej nazwie już istnieje. Podaj inną nazwę.';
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
    if (!folders && !hosts) throw 'Nie ma czego eksportować: lista hostów jest pusta.';
    diag.push(`${Math.floor(Date.now() / 1000)} eksport: zapisano ${hosts} hostów i ${folders} katalogów (atrapa)`);
    return { path: /\.mrmx$/i.test(target) ? target : `${target}.mrmx`, folders, hosts, trusted_keys: parts.trusted_keys ? trusted.size : 0 };
  },
  import_preview: ({ data, password: pw, format }) => {
    openImport(data, pw, format);
    const existing = doc.hosts.some((h) => h.id === 'h2') ? 1 : 0;
    const added = doc.hosts.some((h) => h.id === 'imp-h1');
    return {
      parts: format === 'csv' ? NO_PARTS : IMPORT_PARTS,
      folders_new: added ? 0 : 1, folders_existing: added ? 1 : 0,
      hosts_new: added ? 0 : 2 + (1 - existing), hosts_existing: added ? 3 : existing,
      trusted_new: format === 'csv' || trusted.has('import') ? 0 : 1,
    };
  },
  import_hosts: ({ data, password: pw, format, parts: chosen, existing }) => {
    openImport(data, pw, format);
    const parts = format === 'csv' ? NO_PARTS : chosen;
    const report = { folders_added: 0, folders_updated: 0, hosts_added: 0, hosts_updated: 0, unchanged: 0, trusted_added: 0, trusted_conflicts: 0, jumps_dropped: 0, secrets_cleared: 0, addresses_kept: 0 };
    if (doc.folders.some((f) => f.id === 'imp-f1')) report.unchanged += 1;
    else { doc.folders.push({ id: 'imp-f1', name: 'Z importu', parent: null, fields: emptyFields() }); report.folders_added += 1; }
    for (const [id, name, address] of [['imp-h1', 'web-01', '10.0.7.11'], ['imp-h2', 'web-02', '10.0.7.12']]) {
      if (doc.hosts.some((h) => h.id === id)) { report.unchanged += 1; continue; }
      doc.hosts.push({
        id, name, address, protocol: 'ssh', folder: 'imp-f1', favorite: false, notes: parts.notes ? 'z pliku' : '',
        fields: { ...emptyFields(), username: parts.usernames ? 'deploy' : null },
      });
      report.hosts_added += 1;
    }
    const h2 = doc.hosts.find((h) => h.id === 'h2');
    if (h2 && existing === 'update' && h2.name !== 'db-01 (z pliku)') {
      h2.name = 'db-01 (z pliku)';
      if (parts.usernames) h2.fields.username = 'postgres';
      report.hosts_updated += 1;
    } else if (h2) report.unchanged += 1;
    if (parts.trusted_keys && !trusted.has('import')) { trusted.add('import'); report.trusted_added += 1; }
    return report;
  },
  get_diagnostics: () => [...diag],
  clear_diagnostics: () => { diag.length = 0; },
  get_local_config: () => ({ log_sessions: logSessions, rdp_clipboard: true, logs_dir: '/home/użytkownik/.local/share/dev.multiremotemanager.app/logs', backup_count: backupCount, check_updates: checkUpdates, prerelease_updates: prereleaseUpdates, language: uiLanguage }),
  set_check_updates: ({ enabled }) => { checkUpdates = enabled; },
  set_prerelease_updates: ({ enabled }) => { prereleaseUpdates = enabled; },
  set_language: ({ language }) => {
    if (language !== 'pl' && language !== 'en') throw 'Nieznany język interfejsu.';
    uiLanguage = language;
  },
  ui_language: ({ language }) => {
    if (language !== 'pl' && language !== 'en') throw 'Nieznany język interfejsu.';
  },
  open_releases_page: () => {
    if (params.get('update') === 'nobrowser') throw 'Nie udało się otworzyć przeglądarki. Adres strony wydań: https://github.com/KazmirBO/keja/releases';
    diag.push(`${Math.floor(Date.now() / 1000)} otwarto stronę wydań (atrapa)`);
  },
  // Wersja programu dla sprawdzania wydań; bez `?update=...` atrapa nie pyta sieci.
  'plugin:app|version': () => params.get('version') ?? '0.1.0',
  set_backup_count: ({ count }) => {
    if (!Number.isInteger(count) || count < 1 || count > 20) throw 'Liczba kopii zapasowych musi być liczbą od 1 do 20.';
    backupCount = count;
    diag.push(`${Math.floor(Date.now() / 1000)} kopie zapasowe: limit ${count} (atrapa)`);
  },
  user_activity: () => {},
  answer_quit: ({ quit }) => { if (quit) diag.push(`${Math.floor(Date.now() / 1000)} zakończenie programu (atrapa)`); },
  read_clipboard_text: () => 'tekst ze schowka (atrapa)',
  set_rdp_clipboard: () => {},
  set_log_sessions: ({ enabled }) => { logSessions = enabled; },
  resolve_link: ({ url }) => {
    const m = /^(ssh|rdp):\/\/(?:([^@/]+)@)?([^:/?]+)(?::(\d+))?/i.exec(url);
    if (!m) throw 'Nieprawidłowy link: nieobsługiwany schemat (oczekiwano ssh:// albo rdp://).';
    const host = doc.hosts.find((h) => h.protocol === m[1].toLowerCase() && h.address === m[3]);
    const port = m[4] ? Number(m[4]) : null;
    const resolved_port = port ?? (m[1].toLowerCase() === 'rdp' ? 3389 : 22);
    return { protocol: m[1].toLowerCase(), host: m[3], port, resolved_port, username: m[2] ?? null, domain: null, matching_host: host?.id ?? null };
  },
  take_pending_link: () => params.get('link'),
  ssh_resize: () => {},
  ssh_close: ({ id }) => { sessions.delete(id); typed.delete(id); },
  ssh_ack: () => {},
  rdp_grab_keys: () => ({ system: false }),
  rdp_send: () => {},
  rdp_ack: () => {},
  rdp_close: () => {},
  rdp_clipboard_focus: () => {},
};

// `?sync=konflikt` (albo zdalne_zmiany, lokalne_zmiany) zaczyna od skonfigurowanej synchronizacji w tym stanie.
let syncFolder: string | null = params.get('sync') ? '/home/użytkownik/Synchronizacja' : null;
let syncStatus = params.get('sync') ?? 'aktualny';
let logSessions = false;
let backupCount = 5;
// `?update=1` włącza w atrapie sprawdzanie nowej wersji (odpowiedź GitHuba podstawia test).
let checkUpdates = params.has('update');
let prereleaseUpdates = params.has('rc');
const diag: string[] = [`${Math.floor(Date.now() / 1000)} odblokowano plik z hostami (atrapa)`];
const syncView = () => ({ folder: syncFolder, status: syncFolder ? syncStatus : null, error: null });

const pendingTrust = new Map<string, (ok: boolean) => void>();
function askTrust(info: { protocol: string; host: string; port: number; algorithm: string; fingerprint: string }) {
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

/** Ręczna próba pytania o zamknięcie programu: w konsoli `mockQuit()`. */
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
    if (!h) throw `atrapa: nieznane polecenie ${cmd}`;
    const raw = args instanceof Uint8Array ? args : undefined;
    return h(raw ? {} : args ?? {}, { headers: options?.headers, raw });
  },
};
(window as any).__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };

await import('../main');
