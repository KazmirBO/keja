import { api, type DocView, type QuitRequest, type SyncView, type HostView, type Id, type Protocol, type Settings, type VaultState } from './api';
import { language, resolveLanguage, setLanguage, systemLanguage, t, tn } from './i18n/index.svelte';
import { loadBarPos, saveBarPos, type BarPos } from './rdpBar';
import { loadRecent, pushRecent, saveRecent } from './recent';
import { dropIndex, moveItem } from './tabOrder';
import { MAX_PANES, contains, dropResult, neighborPane, nextHiddenTab, normalize, pane, panes, removePane, replacePane, setRatio, splitPane, type Dir, type Layout, type Size, type SplitError, type SplitResult, type Zone } from './split';
import { checkForUpdate } from './updateCheck';
import { forgetDirs } from './upload';

export interface Tab {
  id: string;
  hostId: Id;
  /** Rodzaj widoku: konsola CLI hosta RDP ma `ssh` (terminal) i `cli`. */
  protocol: Protocol;
  /** Konsola CLI hosta RDP (SSH do serwera Windows), patrz `connectSsh`. */
  cli?: boolean;
  title: string;
  /** Zwiększany przy ponownym łączeniu, żeby odtworzyć terminal. */
  generation: number;
  /** Sesja połączona. */
  live: boolean;
  /** Numer kolejny otwarcia karty. Widoki sesji są ułożone według niego, a nie według kolejności
   * kart, więc przestawienie karty nie rusza widoku w dokumencie (przeniesienie węzła odbierałoby
   * fokus terminalowi albo pulpitowi). Z tego samego powodu podział ekranu nie przestawia widoków,
   * tylko nadaje im położenie i rozmiar. */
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
  /** Karta z fokusem. W podziale ekranu to zawsze karta jednego z paneli. */
  activeTab: null as string | null,
  /** Podział ekranu (`split.ts`): `null` oznacza jeden widok, jak bez podziału. Nie jest zapisywany. */
  layout: null as Layout | null,
  /** Panel z fokusem zajmuje cały obszar sesji (pozostałe są ukryte, układ zostaje). */
  zoomed: false,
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
  /** Pytanie o blokadę pliku przy połączonych sesjach (wartość to ich liczba). */
  lockConfirm: null as number | null,
  /** Ostatnio używane hosty (identyfikatory, od najnowszego), pamiętane na tej maszynie. */
  recent: loadRecent(),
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
  // Wybór języka jest w konfiguracji komputera, więc znamy go przed odblokowaniem pliku. Bez
  // wyboru (także przy błędzie odczytu) obowiązuje język systemu, a gdy nie jest nim polski,
  // angielski.
  try {
    setLanguage(resolveLanguage((await api.getLocalConfig()).language));
  } catch {
    setLanguage(systemLanguage());
  }
  // Backend dowiaduje się, w jakim języku działa interfejs, żeby jego komunikaty były w tym samym
  // (bez zapisanego wyboru sam go nie zna). Niepowodzenie zostawia komunikaty backendu po angielsku.
  void api.uiLanguage(language()).catch(() => {});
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
  ui.lockConfirm = null;
  ui.tabs = [];
  ui.activeTab = null;
  ui.layout = null;
  ui.zoomed = false;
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
  /** Otwiera albo zamyka pasek szukania w terminalu. */
  find: () => void;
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

/**
 * Blokada na życzenie użytkownika (przycisk, skrót). Blokada rozłącza sesje, więc przy opcji
 * `confirm_close_tab` i połączonych sesjach najpierw pyta (`ui.lockConfirm`). Gdy jest otwarte okno
 * (`modal`), blokuje od razu: skrót blokady działa przy każdym oknie i nie może utknąć za pytaniem,
 * a drugie naciśnięcie przy samym pytaniu je potwierdza. Blokada po bezczynności i z zasobnika idzie
 * przez backend i nie pyta.
 */
export function requestLock(modal: boolean = modalOpen()) {
  const live = ui.tabs.filter((t) => t.live).length;
  if (live > 0 && !modal && ui.doc?.settings.confirm_close_tab) {
    ui.lockConfirm = live;
    return;
  }
  void lockVault();
}

export function answerLock(ok: boolean) {
  ui.lockConfirm = null;
  if (ok) void lockVault();
}

export function host(id: Id): HostView | undefined {
  return ui.doc?.hosts.find((h) => h.id === id);
}

let tabSeq = 0;

/**
 * Otwiera nową kartę hosta. W podziale ekranu karta trafia do panelu z fokusem (jak kliknięcie karty
 * spoza układu); z `beside` (duplikat karty widocznej w panelu) próbuje najpierw nowego panelu
 * z prawej strony tamtej karty, a gdy nie ma miejsca, wraca do zwykłej drogi. `cli` otwiera konsolę
 * CLI hosta RDP (karta terminala); dla hostów SSH jest pomijane.
 */
export function openHost(h: HostView, beside?: { tab: string; stage: Size }, cli = false) {
  const asCli = cli && h.protocol === 'rdp';
  ui.recent = pushRecent(ui.recent, h.id);
  saveRecent(ui.recent);
  const titles = new Set(ui.tabs.filter((t) => t.hostId === h.id).map((t) => t.title));
  let title = h.name;
  for (let n = 2; titles.has(title); n++) title = `${h.name} (${n})`;
  const id = crypto.randomUUID();
  ui.tabs.push({
    id, hostId: h.id, protocol: asCli ? 'ssh' : h.protocol, ...(asCli ? { cli: true } : {}),
    title, generation: 0, live: false, seq: ++tabSeq,
  });
  if (beside && ui.layout && contains(ui.layout, beside.tab)) {
    const r = splitPane(ui.layout, beside.tab, id, 'row', false, beside.stage);
    if ('layout' in r) {
      applyLayout(r.layout, id);
      return;
    }
  }
  selectTab(id);
}

export function closeTab(id: string) {
  const i = ui.tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  ui.tabs.splice(i, 1);
  if (removeFromLayout(id)) return;
  if (ui.activeTab === id) ui.activeTab = ui.tabs[Math.min(i, ui.tabs.length - 1)]?.id ?? null;
}

/**
 * Ustawia układ po oczyszczeniu (karty, których już nie ma, duplikaty). Jeden panel to brak podziału,
 * a bez podziału nie ma powiększenia.
 */
function setLayout(layout: Layout | null) {
  const clean = normalize(layout, ui.tabs.map((t) => t.id));
  ui.layout = clean && clean.kind === 'split' ? clean : null;
  if (!ui.layout) ui.zoomed = false;
}

/** Nowy układ z fokusem na karcie `focus` (podział, upuszczenie, duplikat); powiększenie się kończy. */
function applyLayout(layout: Layout, focus: string) {
  setLayout(layout);
  ui.activeTab = focus;
  ui.zoomed = false;
}

/**
 * Usuwa panel karty z podziału (zamknięcie karty, "Usuń z podziału"): miejsce zajmuje sąsiad i on
 * dostaje fokus, jeśli miał go usunięty panel (powiększenie dotyczyło wtedy usuniętego panelu, więc
 * się kończy). Zwraca `false`, gdy karty nie było w układzie.
 */
function removeFromLayout(id: string): boolean {
  if (!ui.layout || !contains(ui.layout, id)) return false;
  const r = removePane(ui.layout, id);
  setLayout(r.layout);
  if (ui.activeTab === id) {
    ui.zoomed = false;
    // Karta była w układzie, więc `removePane` zawsze wskazuje następcę.
    ui.activeTab = r.next;
  }
  return true;
}

/**
 * Przełącza na kartę (pasek kart, skróty, nowa sesja). Bez podziału to zwykła zmiana aktywnej karty.
 * W podziale karta widoczna w panelu dostaje fokus, a karta spoza układu zastępuje kartę panelu
 * z fokusem (ta wraca do zwykłych, ukrytych kart).
 */
export function selectTab(id: string) {
  if (!ui.tabs.some((t) => t.id === id)) return;
  if (ui.layout && !contains(ui.layout, id)) {
    const focused = contains(ui.layout, ui.activeTab) ? ui.activeTab! : panes(ui.layout)[0];
    setLayout(replacePane(ui.layout, focused, id));
  }
  ui.activeTab = id;
}

/** Fokus na panelu karty (kliknięcie w panel); karta spoza układu nic nie zmienia. */
export function focusPane(id: string) {
  if (ui.activeTab === id || !ui.layout || !contains(ui.layout, id)) return;
  ui.activeTab = id;
}

/** Fokus na następnym (`1`) albo poprzednim (`-1`) panelu. */
export function cyclePane(delta: 1 | -1) {
  const next = neighborPane(ui.layout, ui.activeTab, delta);
  if (next) ui.activeTab = next;
}

/** Powód odmowy podziału jako tekst dla użytkownika. */
export function splitErrorText(e: SplitError | 'no_tab'): string {
  switch (e) {
    case 'limit': return tn('shell.split.limit', MAX_PANES);
    case 'small': return t('shell.split.too_small');
    case 'no_tab': return t('shell.split.no_tab');
    default: return t('shell.split.unavailable');
  }
}

/**
 * Wspólna część `splitWith` i `canSplitWith`: nowy panel z kartą `tab` (bez niej następna karta,
 * której nie widać) obok panelu z fokusem. Bez podziału jedynym panelem jest karta z fokusem.
 */
function planSplit(dir: Dir, stage: Size, tab?: string): (SplitResult & { tab?: string }) | { error: 'no_tab' } {
  const active = ui.activeTab;
  if (active === null) return { error: 'no_tab' };
  const base = ui.layout ?? pane(active);
  const target = contains(base, active) ? active : panes(base)[0];
  const id = tab ?? nextHiddenTab(ui.tabs.map((x) => x.id), base, active);
  if (!id) return { error: 'no_tab' };
  const r = splitPane(base, target, id, dir, false, stage);
  return 'error' in r ? r : { layout: r.layout, tab: id };
}

/**
 * Pokazuje kartę `tab` w nowym panelu obok panelu z fokusem (z prawej albo u dołu); bez podziału
 * tworzy pierwszy. Bez `tab` bierze następną kartę, której nie widać. Zwraca błąd albo `null`.
 */
export function splitWith(dir: Dir, stage: Size, tab?: string): SplitError | 'no_tab' | null {
  const r = planSplit(dir, stage, tab);
  if ('error' in r) return r.error;
  applyLayout(r.layout, r.tab!);
  return null;
}

/** Czy `splitWith` z tą kartą się uda (do włączenia pozycji menu). */
export function canSplitWith(dir: Dir, stage: Size, tab: string): boolean {
  return 'layout' in planSplit(dir, stage, tab);
}

/** Upuszczenie przeciąganej karty na strefę panelu (`split.ts`, `dropResult`). Zwraca błąd albo `null`. */
export function dropTab(target: string, zone: Zone, tab: string, stage: Size): SplitError | null {
  if (!ui.tabs.some((x) => x.id === tab)) return 'missing';
  const r = dropResult(ui.layout, ui.activeTab, target, zone, tab, stage);
  if ('error' in r) return r.error;
  applyLayout(r.layout, r.focus);
  return null;
}

/** Usuwa kartę z podziału (karta zostaje otwarta, ale ukryta); fokus z jej panelu idzie do sąsiada. */
export function unsplitTab(id: string) {
  removeFromLayout(id);
}

/** Zmienia proporcję granicy paneli (`split.ts`, `setRatio`: przycina do minimalnego rozmiaru panelu). */
export function resizeSplit(path: string, ratio: number, stage: Size) {
  if (ui.layout) ui.layout = setRatio(ui.layout, path, ratio, stage);
}

/** Kończy podział: zostaje jeden widok z kartą z fokusem, wszystkie karty zostają otwarte. */
export function endSplit() {
  ui.layout = null;
  ui.zoomed = false;
}

/** Powiększa panel z fokusem albo przywraca układ. */
export function toggleZoom() {
  ui.zoomed = ui.layout !== null && !ui.zoomed;
}

/**
 * Pełny ekran sesji RDP w panelu: panel najpierw zajmuje cały obszar. Zwraca `true`, gdy to wywołanie
 * włączyło powiększenie (wyjście z pełnego ekranu ma je wtedy wyłączyć).
 */
export function zoomForFullscreen(id: string): boolean {
  if (!ui.layout || !contains(ui.layout, id) || ui.zoomed) return false;
  ui.activeTab = id;
  ui.zoomed = true;
  return true;
}

/**
 * Koniec pełnego ekranu, który włączył powiększenie (`zoomForFullscreen` zwróciło `true`): wyjście
 * z pełnego ekranu albo zamknięcie widoku w nim (np. ponowne łączenie) przywraca układ.
 */
export function endFullscreenZoom() {
  ui.zoomed = false;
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

