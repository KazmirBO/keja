import { api, type DocView, type QuitRequest, type SyncView, type HostView, type Id, type Protocol, type Settings, type VaultState } from './api';
import { setLanguage, t } from './i18n/index.svelte';
import { loadBarPos, saveBarPos, type BarPos } from './rdpBar';
import { dropIndex, moveItem } from './tabOrder';
import { checkForUpdate } from './updateCheck';
import { forgetDirs } from './upload';

export interface Tab {
  id: string;
  hostId: Id;
  protocol: Protocol;
  title: string;
  /** Zwiększany przy ponownym łączeniu, żeby odtworzyć terminal. */
  generation: number;
  /** Sesja połączona. */
  live: boolean;
  /** Numer kolejny otwarcia karty. Widoki sesji są ułożone według niego, a nie według kolejności
   * kart, więc przestawienie karty nie rusza widoku w dokumencie (przeniesienie węzła odbierałoby
   * fokus terminalowi albo pulpitowi). */
  seq: number;
}

export interface PasswordPrompt {
  id: number;
  title: string;
  reason: string;
  /** Karta, która pyta; jej zamknięcie anuluje monit. */
  owner: string | null;
  resolve: (password: string | null) => void;
}

export interface Notice {
  time: number;
  text: string;
}

export const ui = $state({
  history: [] as Notice[],
  sync: null as SyncView | null,
  /** Numer nowszego wydania znalezionego przy starcie albo null. */
  update: null as string | null,
  /** Kolejka monitów o hasło; pokazywany jest pierwszy. */
  passwordQueue: [] as PasswordPrompt[],
  phase: 'loading' as 'loading' | VaultState,
  doc: null as DocView | null,
  tabs: [] as Tab[],
  activeTab: null as string | null,
  /** Host do pokazania i zaznaczenia w drzewie (np. po otwarciu linku); drzewo zeruje to pole. */
  reveal: null as Id | null,
  /** Licznik zmian efektywnego motywu (jasny/ciemny), na który reagują terminale. */
  themeRev: 0,
  notice: null as string | null,
  noticeError: false,
  /** Miejsce panelu z przyciskami w widoku RDP, wspólne dla wszystkich kart. */
  rdpBar: loadBarPos(),
  /** Pytanie o zamknięcie kart z połączonymi sesjami (`live` = ich liczba). */
  closeConfirm: null as { ids: string[]; live: number } | null,
  /** Pytanie o zakończenie programu (z backendu). */
  quitConfirm: null as QuitRequest | null,
});

/** Ustawia miejsce panelu sesji RDP i zapamiętuje je na tej maszynie. */
export function setRdpBar(pos: BarPos) {
  ui.rdpBar = pos;
  saveBarPos(pos);
}

let noticeTimer: ReturnType<typeof setTimeout> | undefined;
/** Powiadomienie w dymku i w historii; `error` zmienia ikonę na ostrzeżenie. */
export function notify(message: string, error = false) {
  ui.noticeError = error;
  ui.history.unshift({ time: Date.now(), text: message });
  if (ui.history.length > 50) ui.history.pop();
  ui.notice = message;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => (ui.notice = null), 6000);
}

export function applyTheme(settings: Settings | undefined) {
  const mode = settings?.theme ?? 'system';
  const light = mode === 'light' || (mode === 'system' && matchMedia('(prefers-color-scheme: light)').matches);
  const before = document.documentElement.dataset.theme;
  if (light) document.documentElement.dataset.theme = 'light';
  else delete document.documentElement.dataset.theme;
  if (document.documentElement.dataset.theme !== before) ui.themeRev++;
}

export async function refresh() {
  ui.doc = await api.getDoc();
  applyTheme(ui.doc.settings);
  void refreshSync();
}

export async function init() {
  // Język jest w konfiguracji komputera, więc znamy go przed odblokowaniem pliku. Błąd odczytu
  // zostawia język domyślny.
  try {
    setLanguage((await api.getLocalConfig()).language);
  } catch {
    // Zostaje język domyślny.
  }
  ui.phase = await api.vaultState();
  if (ui.phase === 'unlocked') await refresh();
  void checkUpdates();
}

/**
 * Raz po uruchomieniu pyta GitHuba o nowsze wydanie, jeśli ustawienie na to pozwala. Niczego nie
 * pobiera: zapamiętuje numer i pokazuje powiadomienie. Brak sieci i praca poza Tauri są ciche.
 */
async function checkUpdates() {
  try {
    const config = await api.getLocalConfig();
    if (!config.check_updates) return;
    const { getVersion } = await import('@tauri-apps/api/app');
    const current = await getVersion();
    const found = await checkForUpdate(current, fetch, 10_000, config.prerelease_updates);
    if (!found) return;
    ui.update = found;
    notify(t('shell.update.available', { version: found, current }));
  } catch {
    /* sprawdzanie wersji nie może przeszkadzać w pracy */
  }
}

export async function afterUnlock() {
  await refresh();
  ui.phase = 'unlocked';
}

/** Czy jest otwarte okno modalne. Sesja, która właśnie się połączyła, nie zabiera mu wtedy fokusu
 * (inaczej np. wpisywane hasło trafiłoby do zdalnej powłoki). */
export function modalOpen(): boolean {
  return document.querySelector('[role="dialog"][aria-modal="true"]') !== null;
}

/** Stan interfejsu po blokadzie pliku (z przycisku, skrótu, zasobnika albo po pobraniu zdalnej wersji). */
export function onLocked() {
  ui.closeConfirm = null;
  ui.quitConfirm = null;
  ui.tabs = [];
  ui.activeTab = null;
  cancelPasswordPrompts();
  clearTimeout(noticeTimer);
  ui.notice = null;
  ui.history = [];
  ui.sync = null;
  ui.doc = null;
  ui.phase = 'locked';
  forgetDirs();
}

// Akcje widoku terminala dostępne z menu karty i ze skrótów. Widok rejestruje swoje funkcje, a menu
// woła je od razu w obsłudze kliknięcia, bo systemowe okno wyboru pliku otwiera się tylko
// w odpowiedzi na gest użytkownika.
export interface TerminalActions {
  /** Otwiera wybór plików do wysłania. */
  pickUpload: () => void;
  /** Otwiera albo zamyka panel plików na serwerze. */
  toggleFiles: () => void;
}

const terminalActions = new Map<string, TerminalActions>();

/** Rejestruje akcje terminala karty; zwraca funkcję wyrejestrowania. */
export function registerTerminalActions(tabId: string, actions: TerminalActions): () => void {
  terminalActions.set(tabId, actions);
  return () => {
    if (terminalActions.get(tabId) === actions) terminalActions.delete(tabId);
  };
}

export function terminalAction(tabId: string): TerminalActions | undefined {
  return terminalActions.get(tabId);
}

export async function lockVault() {
  onLocked();
  await api.lock();
}

export function host(id: Id): HostView | undefined {
  return ui.doc?.hosts.find((h) => h.id === id);
}

let tabSeq = 0;

export function openHost(h: HostView) {
  const titles = new Set(ui.tabs.filter((t) => t.hostId === h.id).map((t) => t.title));
  let title = h.name;
  for (let n = 2; titles.has(title); n++) title = `${h.name} (${n})`;
  const id = crypto.randomUUID();
  ui.tabs.push({ id, hostId: h.id, protocol: h.protocol, title, generation: 0, live: false, seq: ++tabSeq });
  ui.activeTab = id;
}

export function closeTab(id: string) {
  const i = ui.tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  ui.tabs.splice(i, 1);
  if (ui.activeTab === id) ui.activeTab = ui.tabs[Math.min(i, ui.tabs.length - 1)]?.id ?? null;
}

/** Przesuwa kartę o jedno miejsce w lewo (`-1`) albo w prawo (`1`); na skraju nic nie robi. */
export function moveTab(id: string, delta: -1 | 1) {
  const i = ui.tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  ui.tabs = moveItem(ui.tabs, i, i + delta);
}

/** Przenosi kartę `id` przed albo za kartę `targetId` (upuszczenie przy przeciąganiu). */
export function moveTabNextTo(id: string, targetId: string, after: boolean) {
  const from = ui.tabs.findIndex((t) => t.id === id);
  const target = ui.tabs.findIndex((t) => t.id === targetId);
  if (from < 0 || target < 0) return;
  ui.tabs = moveItem(ui.tabs, from, dropIndex(from, target, after));
}

export function setTabLive(id: string, live: boolean) {
  const t = ui.tabs.find((x) => x.id === id);
  if (t) t.live = live;
}

/** Zamyka karty; przy `confirm_close_tab` i połączonych sesjach najpierw pyta (ui.closeConfirm). */
export function requestCloseTabs(ids: string[]) {
  const live = ui.tabs.filter((t) => ids.includes(t.id) && t.live).length;
  if (live > 0 && ui.doc?.settings.confirm_close_tab) {
    ui.closeConfirm = { ids: [...ids], live };
    return;
  }
  for (const id of ids) closeTab(id);
}

export function answerCloseTabs(ok: boolean) {
  const c = ui.closeConfirm;
  ui.closeConfirm = null;
  if (ok && c) for (const id of c.ids) closeTab(id);
}

const ACTIVITY_INTERVAL_MS = 15_000;
let lastActivity = -Infinity;
/** Zgłasza aktywność użytkownika backendowi najwyżej raz na 15 s, tylko przy odblokowanym pliku. */
export function reportActivity(now: number = Date.now()) {
  if (ui.phase !== 'unlocked' || now - lastActivity < ACTIVITY_INTERVAL_MS) return;
  lastActivity = now;
  void api.userActivity().catch(() => {});
}

export function reconnect(id: string) {
  const t = ui.tabs.find((x) => x.id === id);
  if (t) {
    t.generation += 1;
    t.live = false;
  }
}

/** Pyta o hasło do jednej sesji (nie jest zapisywane). Zwraca `null`, gdy użytkownik anuluje
 * albo karta `owner` zostanie zamknięta. Kolejne monity czekają w kolejce, żaden nie ginie. */
export function requestPassword(title: string, reason: string, owner: string | null = null): Promise<string | null> {
  return new Promise((resolve) => {
    const id = ++promptSeq;
    ui.passwordQueue.push({
      id,
      title,
      reason,
      owner,
      resolve: (pw) => {
        const i = ui.passwordQueue.findIndex((p) => p.id === id);
        if (i < 0) return; // już rozwiązany
        ui.passwordQueue.splice(i, 1);
        resolve(pw);
      },
    });
  });
}
let promptSeq = 0;

/** Anuluje monity danej karty (albo wszystkie, gdy `owner` nie jest podany). */
export function cancelPasswordPrompts(owner?: string) {
  for (const p of [...ui.passwordQueue]) {
    if (owner === undefined || p.owner === owner) p.resolve(null);
  }
}

/** Odpowiedź backendu "NEEDS_PASSWORD:<powód>" oznacza, że trzeba zapytać o hasło i ponowić próbę. */
export function needsPassword(error: unknown): string | null {
  const m = String(error);
  return m.startsWith('NEEDS_PASSWORD:') ? m.slice('NEEDS_PASSWORD:'.length) : null;
}

/** "NEEDS_KEY_PASSPHRASE:<powód>": klucz ze ścieżki wymaga hasła (także po złym haśle). */
export function needsKeyPassphrase(error: unknown): string | null {
  const m = String(error);
  return m.startsWith('NEEDS_KEY_PASSPHRASE:') ? m.slice('NEEDS_KEY_PASSPHRASE:'.length) : null;
}

/** Błąd importu klucza przy zapisie: `needsPassphrase` = pokaż pole hasła klucza. */
export function keyImportError(error: unknown): { message: string; needsPassphrase: boolean } | null {
  const m = String(error);
  for (const [prefix, needsPassphrase] of [['KEY_NEEDS_PASSPHRASE:', true], ['KEY_BAD_PASSPHRASE:', true], ['KEY_INVALID:', false]] as const) {
    if (m.startsWith(prefix)) return { message: m.slice(prefix.length), needsPassphrase };
  }
  return null;
}

export async function refreshSync() {
  try {
    ui.sync = await api.syncStatus();
  } catch {
    ui.sync = null;
  }
}

