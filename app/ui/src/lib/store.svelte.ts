import { api, type DocView, type QuitRequest, type OldCopies, type SyncView, type HostView, type Id, type Protocol, type Settings, type VaultState } from './api';
import { language, resolveLanguage, setLanguage, systemLanguage, t, tn } from './i18n/index.svelte';
import { loadBarPos, saveBarPos, type BarPos } from './rdpBar';
import { loadRecent, pushRecent, saveRecent } from './recent';
import { dropIndex, moveItem } from './tabOrder';
import { MAX_PANES, contains, dropResult, neighborPane, nextHiddenTab, normalize, pane, panes, removePane, replacePane, setRatio, splitPane, type Dir, type Layout, type Size, type SplitError, type SplitResult, type Zone } from './split';
import type { SnippetSend } from './snippets';
import { checkForUpdate, fetchUpdate } from './updateCheck';
import { forgetDirs } from './upload';
import { untrack } from 'svelte';

export interface Tab {
  id: string;
  hostId: Id;
  /** Kind of view: the CLI console of an RDP host has `ssh` (terminal) and `cli`. */
  protocol: Protocol;
  /** CLI console of an RDP host (SSH to a Windows server), see `connectSsh`. */
  cli?: boolean;
  /** Files tab of an SSH host: the SSH connection without a shell, only the files panel (SFTP). */
  files?: boolean;
  title: string;
  /** Incremented on reconnect to recreate the terminal. */
  generation: number;
  /** Session connected. */
  live: boolean;
  /** Sequence number of opening the tab. Session views are ordered by it, not by the tab order,
   * so moving a tab does not touch the view in the document (moving the node would take focus
   * away from the terminal or the desktop). For the same reason the screen split does not
   * reorder views, it only gives them a position and a size. */
  seq: number;
}

export interface PasswordPrompt {
  id: number;
  title: string;
  reason: string;
  /** The tab that asks; closing it cancels the prompt. */
  owner: string | null;
  resolve: (password: string | null) => void;
}

export interface Notice {
  /** Two notices may have the same text and time, so the list needs its own identifier. */
  id: number;
  time: number;
  text: string;
}

export const ui = $state({
  history: [] as Notice[],
  sync: null as SyncView | null,
  /** Number of a newer release found at startup, or null. */
  update: null as string | null,
  /** The update window (`UpdateDialog.svelte`): the version to install and whether another window
   *  holds changes that the restart would lose. */
  updating: null as { version: string; unsaved: boolean } | null,
  /** Hardware acceleration as it was at startup (the window takes a change only after a restart):
   *  without it the views skip WebGL, the terminal draws through the DOM and RDP on a 2D canvas. */
  gpu: true,
  /** Queue of password prompts; the first one is shown. */
  passwordQueue: [] as PasswordPrompt[],
  phase: 'loading' as 'loading' | VaultState,
  doc: null as DocView | null,
  tabs: [] as Tab[],
  /** The tab with focus. In a screen split it is always the tab of one of the panes. */
  activeTab: null as string | null,
  /** Screen split (`split.ts`): `null` means a single view, as without a split. It is not saved. */
  layout: null as Layout | null,
  /** The focused pane takes the whole session area (the others are hidden, the layout stays). */
  zoomed: false,
  /** Host to show and select in the tree (e.g. after opening a link); the tree clears this
   *  field. */
  reveal: null as Id | null,
  /** Counter of changes of the effective theme (light/dark) that terminals react to. */
  themeRev: 0,
  /** Grows when the program closed all sessions but goes on (`onSessionsEnded`). */
  sessionsEnded: 0,
  /** Grows when the active session should take focus back (a click on its tab, `leave_session`). */
  sessionFocus: 0,
  notice: null as string | null,
  noticeError: false,
  /** Position of the button panel in the RDP view, shared by all tabs. */
  rdpBar: loadBarPos(),
  /** Question about closing tabs with connected sessions (`live` = their number). */
  closeConfirm: null as { ids: string[]; live: number } | null,
  /** Question about quitting the program (from the backend). */
  quitConfirm: null as QuitRequest | null,
  /** Copies that open with an earlier password or key list, offered for removal. */
  oldCopies: null as OldCopies | null,
  /** Question about locking the file with connected sessions (the value is their number). */
  lockConfirm: null as number | null,
  /** Recently used hosts (identifiers, newest first), remembered on this machine. */
  recent: loadRecent(),
});

/** Sets the position of the RDP session panel and remembers it on this machine. */
export function setRdpBar(pos: BarPos) {
  ui.rdpBar = pos;
  saveBarPos(pos);
}

let noticeSeq = 0;
let noticeTimer: ReturnType<typeof setTimeout> | undefined;
/** Notification in a toast and in the history; `error` changes the icon to a warning. */
export function notify(message: string, error = false) {
  ui.noticeError = error;
  ui.history.unshift({ id: ++noticeSeq, time: Date.now(), text: message });
  if (ui.history.length > 50) ui.history.pop();
  ui.notice = message;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => (ui.notice = null), 6000);
}

const THEME_KEY = 'mrm.theme';

/** The theme is kept in the hosts file, which is still encrypted on the unlock screen, so the last one
 *  is remembered on this computer. Without it the system decides. */
function lastTheme(): Settings['theme'] {
  try {
    const mode = localStorage.getItem(THEME_KEY);
    return mode === 'dark' || mode === 'light' ? mode : 'system';
  } catch {
    return 'system';
  }
}

/** The theme of the settings, or the remembered one while the hosts file is locked. */
export function applyTheme(settings: Settings | undefined) {
  const mode = settings?.theme ?? lastTheme();
  if (settings) try { localStorage.setItem(THEME_KEY, mode); } catch { /* no local storage */ }
  const light = mode === 'light' || (mode === 'system' && matchMedia('(prefers-color-scheme: light)').matches);
  const before = document.documentElement.dataset.theme;
  if (light) document.documentElement.dataset.theme = 'light';
  else delete document.documentElement.dataset.theme;
  if (document.documentElement.dataset.theme !== before) ui.themeRev++;
}

/** Open tabs follow a new name of their host, like the bar and the messages of the session do. The
 *  number of a further tab ("name (2)") stays. */
function renameTabs(before: HostView[], after: HostView[]) {
  for (const tab of ui.tabs) {
    const old = before.find((h) => h.id === tab.hostId)?.name;
    const name = after.find((h) => h.id === tab.hostId)?.name;
    if (old && name && old !== name && tab.title.startsWith(old)) tab.title = name + tab.title.slice(old.length);
  }
}

/** Grows with every lock. An answer asked for before a lock may come after it, and then it must not bring
 *  the contents of the file back. */
let locks = 0;
let docAsked = 0;
let docShown = 0;

/** Reads the document again. Fails when the file was locked meanwhile, also while the lock is still on its
 *  way to the backend, so that whoever saved a change says nothing about it above the unlock screen. */
export async function refresh() {
  if (ui.phase !== 'unlocked' || !(await loadDoc())) throw t('shell.app.locked_meanwhile');
}

/** `false` when the file was locked before the answer. */
async function loadDoc(): Promise<boolean> {
  const at = locks;
  const asked = ++docAsked;
  const doc = await api.getDoc();
  if (at !== locks) return false;
  // Of two calls at once the later one brings the newer document, also when its answer comes first.
  if (asked < docShown) return true;
  docShown = asked;
  renameTabs(ui.doc?.hosts ?? [], doc.hosts);
  ui.doc = doc;
  applyTheme(ui.doc.settings);
  void refreshSync();
  return true;
}

/** The settings of this computer were damaged at the start; said once, after the unlock. */
let configReset: { kept: string | null } | null = null;

function tellConfigReset() {
  if (!configReset) return;
  const name = configReset.kept;
  configReset = null;
  notify(name ? t('shell.app.config_reset_kept', { name }) : t('shell.app.config_reset'), true);
}

export async function init() {
  // The language choice is in the computer's configuration, so we know it before the file is
  // unlocked. Without a choice (also on a read error) the system language applies, and when that is
  // not Polish, English.
  try {
    const config = await api.getLocalConfig();
    setLanguage(resolveLanguage(config.language));
    ui.gpu = config.hardware_acceleration !== false;
    configReset = config.reset ?? null;
  } catch {
    setLanguage(systemLanguage());
  }
  // The backend learns which language the interface runs in so that its messages are in the same
  // one (without a saved choice it does not know it by itself). A failure leaves the backend
  // messages in English.
  void api.uiLanguage(language()).catch(() => {});
  ui.phase = await api.vaultState();
  if (ui.phase === 'unlocked') {
    await refresh();
    tellConfigReset();
  }
  void checkUpdates();
}

/**
 * Once after startup asks GitHub for a newer release, if the setting allows it. Downloads nothing:
 * remembers the number and shows a notification. No network and running outside Tauri are silent.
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
    /* the version check must not get in the way of work */
  }
}

/**
 * The check for a newer version after a click (Settings, the unlock screen); works also with the
 * check after startup turned off. Remembers the found number and returns the text to show.
 */
export async function askForUpdate(includePre: boolean): Promise<{ text: string; newer: boolean; error: boolean }> {
  let current = '0.0.0';
  try {
    const { getVersion } = await import('@tauri-apps/api/app');
    current = await getVersion();
  } catch {
    /* outside Tauri the placeholder number stays */
  }
  const r = await fetchUpdate(current, includePre);
  if (r.status === 'error') return { text: t('settings.tools.update_error'), newer: false, error: true };
  if (r.status === 'current') {
    ui.update = null;
    return { text: t('settings.tools.update_current', { current }), newer: false, error: false };
  }
  ui.update = r.version;
  return { text: t('settings.tools.update_newer', { version: r.version, current }), newer: true, error: false };
}

/** Opens the update window, which starts at once unless there is something to ask about. */
export function startUpdate(version: string, unsaved = false) {
  ui.updating ??= { version, unsaved };
}

export async function afterUnlock() {
  if (!(await loadDoc())) return;
  ui.phase = 'unlocked';
  tellConfigReset();
}

/** Whether a modal window is open. A session that has just connected does not take focus from it
 * then (otherwise e.g. a password being typed would go to the remote shell). */
export function modalOpen(): boolean {
  return document.querySelector('[role="dialog"][aria-modal="true"]') !== null;
}

/**
 * The user may be typing right now: focus is in a field or in a connected session. A tab that is
 * still connecting does not count, because its view holds focus but keys go nowhere.
 */
export function mayBeTyping(): boolean {
  const a = document.activeElement;
  if (!a?.matches('input, textarea, select, canvas, [contenteditable]')) return false;
  if (a.matches('canvas, .xterm-helper-textarea')) return ui.tabs.find((t) => t.id === ui.activeTab)?.live ?? false;
  return true;
}

/**
 * Interface state after the file is locked (from the button, the shortcut, the tray or after pulling the
 * remote version).
 */
export function onLocked() {
  locks++;
  ui.closeConfirm = null;
  ui.quitConfirm = null;
  ui.lockConfirm = null;
  ui.oldCopies = null;
  ui.updating = null;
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

// Actions of the terminal view available from the tab menu and from shortcuts. The view registers
// its functions and the menu calls them directly in the click handler, because the system file
// picker opens only in response to a user gesture.
export interface TerminalActions {
  /** Opens the picker of files to upload. */
  pickUpload: () => void;
  /** Opens or closes the panel of files on the server. */
  /** `keyboard`: from the shortcut, which in the terminal goes to an open panel. */
  toggleFiles: (keyboard?: boolean) => void;
  /** Opens or closes the search bar in the terminal. */
  find: () => void;
  /** Sends a snippet to the shell (`snippets.ts`); false when the session is not connected. Only
   *  terminals have it (not the files tab). */
  send?: (what: SnippetSend) => boolean;
}

const terminalActions = new Map<string, TerminalActions>();

/** Registers the terminal actions of a tab; returns the unregister function. */
export function registerTerminalActions(tabId: string, actions: TerminalActions): () => void {
  terminalActions.set(tabId, actions);
  return () => {
    if (terminalActions.get(tabId) === actions) terminalActions.delete(tabId);
  };
}

export function terminalAction(tabId: string): TerminalActions | undefined {
  return terminalActions.get(tabId);
}

/** Number of connected sessions; a tab that is connecting or has ended does not count. */
export function liveCount(): number {
  return ui.tabs.filter((t) => t.live).length;
}

export async function lockVault() {
  onLocked();
  await api.lock();
}

/**
 * Lock at the user's request (button, shortcut). Locking disconnects sessions, so with the
 * `confirm_close_tab` option and connected sessions it asks first (`ui.lockConfirm`). When a window
 * is open (`modal`), it locks right away: the lock shortcut works with every window and must not get
 * stuck behind a question, and a second press at the question itself confirms it. The lock after
 * inactivity and from the tray goes through the backend and does not ask.
 */
export function requestLock(modal: boolean = modalOpen()) {
  const live = liveCount();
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

/** What a tab of the host shows. `cli` counts only for an RDP host, `files` only for an SSH one, and an
 *  FTP host has files alone. */
function tabKind(h: HostView, cli: boolean, files: boolean): Pick<Tab, 'protocol' | 'cli' | 'files'> {
  if (cli && h.protocol === 'rdp') return { protocol: 'ssh', cli: true };
  if ((files && h.protocol === 'ssh') || h.protocol === 'ftp') return { protocol: h.protocol, files: true };
  return { protocol: h.protocol };
}

/**
 * Opens a new tab of a host. In a screen split the tab goes to the focused pane (like clicking a tab
 * outside the layout); with `beside` (duplicate of a tab visible in a pane) it first tries a new
 * pane to the right of that tab, and when there is no room, falls back to the usual way. `cli` opens
 * the CLI console of an RDP host (a terminal tab); it is ignored for SSH hosts. `files` opens a files
 * tab of an SSH host; it is ignored for RDP hosts. An FTP host always opens a files tab.
 */
export function openHost(h: HostView, beside?: { tab: string; stage: Size }, cli = false, files = false) {
  ui.recent = pushRecent(ui.recent, h.id);
  saveRecent(ui.recent);
  const titles = new Set(ui.tabs.filter((t) => t.hostId === h.id).map((t) => t.title));
  let title = h.name;
  for (let n = 2; titles.has(title); n++) title = `${h.name} (${n})`;
  const id = crypto.randomUUID();
  ui.tabs.push({
    id, hostId: h.id, ...tabKind(h, cli, files),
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
 * Sets the layout after cleaning it (tabs that no longer exist, duplicates). One pane means no split,
 * and without a split there is no zoom.
 */
function setLayout(layout: Layout | null) {
  const clean = normalize(layout, ui.tabs.map((t) => t.id));
  ui.layout = clean && clean.kind === 'split' ? clean : null;
  if (!ui.layout) ui.zoomed = false;
}

/** New layout with focus on the tab `focus` (split, drop, duplicate); the zoom ends. */
function applyLayout(layout: Layout, focus: string) {
  setLayout(layout);
  ui.activeTab = focus;
  ui.zoomed = false;
}

/**
 * Removes the pane of a tab from the split (closing the tab, "Remove from split"): the neighbor
 * takes the space and gets focus if the removed pane had it (the zoom then applied to the removed
 * pane, so it ends). Returns `false` when the tab was not in the layout.
 */
function removeFromLayout(id: string): boolean {
  if (!ui.layout || !contains(ui.layout, id)) return false;
  const r = removePane(ui.layout, id);
  setLayout(r.layout);
  if (ui.activeTab === id) {
    ui.zoomed = false;
    // The tab was in the layout, so `removePane` always points at a successor.
    ui.activeTab = r.next;
  }
  return true;
}

/**
 * Switches to a tab (tab bar, shortcuts, new session). Without a split it is a plain change of the
 * active tab. In a split a tab visible in a pane gets focus, and a tab outside the layout replaces
 * the tab of the focused pane (which goes back to the ordinary, hidden tabs).
 */
export function selectTab(id: string) {
  if (!ui.tabs.some((t) => t.id === id)) return;
  if (ui.activeTab === id) ui.sessionFocus++;
  if (ui.layout && !contains(ui.layout, id)) {
    const focused = contains(ui.layout, ui.activeTab) ? ui.activeTab! : panes(ui.layout)[0];
    setLayout(replacePane(ui.layout, focused, id));
  }
  ui.activeTab = id;
}

/** Focus on the pane of a tab (a click in the pane); a tab outside the layout changes nothing. */
export function focusPane(id: string) {
  if (ui.activeTab === id || !ui.layout || !contains(ui.layout, id)) return;
  ui.activeTab = id;
}

/** Focus on the next (`1`) or previous (`-1`) pane. */
export function cyclePane(delta: 1 | -1) {
  const next = neighborPane(ui.layout, ui.activeTab, delta);
  if (next) ui.activeTab = next;
}

/** Reason for refusing a split as text for the user. */
export function splitErrorText(e: SplitError | 'no_tab'): string {
  switch (e) {
    case 'limit': return tn('shell.split.limit', MAX_PANES);
    case 'small': return t('shell.split.too_small');
    case 'no_tab': return t('shell.split.no_tab');
    default: return t('shell.split.unavailable');
  }
}

/**
 * Shared part of `splitWith` and `canSplitWith`: a new pane with the tab `tab` (without it the next
 * tab that is not visible) next to the focused pane. Without a split the only pane is the focused
 * tab.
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
 * Shows the tab `tab` in a new pane next to the focused pane (to the right or below); without a
 * split it creates the first one. Without `tab` it takes the next tab that is not visible. Returns
 * an error or `null`.
 */
export function splitWith(dir: Dir, stage: Size, tab?: string): SplitError | 'no_tab' | null {
  const r = planSplit(dir, stage, tab);
  if ('error' in r) return r.error;
  applyLayout(r.layout, r.tab!);
  return null;
}

/** Whether `splitWith` with this tab will succeed (for enabling the menu item). */
export function canSplitWith(dir: Dir, stage: Size, tab: string): boolean {
  return 'layout' in planSplit(dir, stage, tab);
}

/** Drop of a dragged tab on a pane zone (`split.ts`, `dropResult`). Returns an error or `null`. */
export function dropTab(target: string, zone: Zone, tab: string, stage: Size): SplitError | null {
  if (!ui.tabs.some((x) => x.id === tab)) return 'missing';
  const r = dropResult(ui.layout, ui.activeTab, target, zone, tab, stage);
  if ('error' in r) return r.error;
  applyLayout(r.layout, r.focus);
  return null;
}

/**
 * Removes a tab from the split (the tab stays open but hidden); focus from its pane goes to the
 * neighbor.
 */
export function unsplitTab(id: string) {
  removeFromLayout(id);
}

/** Changes the ratio of a pane boundary (`split.ts`, `setRatio`: clamps to the minimum pane size). */
export function resizeSplit(path: string, ratio: number, stage: Size) {
  if (ui.layout) ui.layout = setRatio(ui.layout, path, ratio, stage);
}

/** Ends the split: one view with the focused tab remains, all tabs stay open. */
export function endSplit() {
  ui.layout = null;
  ui.zoomed = false;
}

/** Zooms the focused pane or restores the layout. */
export function toggleZoom() {
  ui.zoomed = ui.layout !== null && !ui.zoomed;
}

/**
 * Full screen of an RDP session in a pane: the pane first takes the whole area. Returns `true` when
 * this call turned the zoom on (leaving full screen should then turn it off).
 */
export function zoomForFullscreen(id: string): boolean {
  if (!ui.layout || !contains(ui.layout, id) || ui.zoomed) return false;
  ui.activeTab = id;
  ui.zoomed = true;
  return true;
}

/**
 * End of a full screen that turned the zoom on (`zoomForFullscreen` returned `true`): leaving full
 * screen or closing the view in it (e.g. a reconnect) restores the layout.
 */
export function endFullscreenZoom() {
  ui.zoomed = false;
}

/** Moves a tab one place to the left (`-1`) or to the right (`1`); does nothing at the edge. */
export function moveTab(id: string, delta: -1 | 1) {
  const i = ui.tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  ui.tabs = moveItem(ui.tabs, i, i + delta);
}

/** Moves the tab `id` before or after the tab `targetId` (a drop while dragging). */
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

/** The program closed all sessions but goes on (an installer of an update that did not start). */
export function sessionsClosed() {
  for (const tab of ui.tabs) tab.live = false;
  ui.sessionsEnded++;
}

/** For a session view: calls `end` when the program closed the session under it. */
export function onSessionsEnded(end: () => void) {
  const seen = ui.sessionsEnded;
  $effect(() => {
    if (ui.sessionsEnded !== seen) untrack(end);
  });
}

/** Closes tabs; with `confirm_close_tab` and connected sessions it asks first (ui.closeConfirm). */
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
/** Reports user activity to the backend at most once per 15 s, only with the file unlocked. */
export function reportActivity(now: number = Date.now()) {
  const since = now - lastActivity;
  // A negative time means a clock set back: waiting until it catches up would let the file lock
  // while the program is in use.
  if (ui.phase !== 'unlocked' || (since >= 0 && since < ACTIVITY_INTERVAL_MS)) return;
  lastActivity = now;
  void api.userActivity().catch(() => {});
}

export function reconnect(id: string) {
  const t = ui.tabs.find((x) => x.id === id);
  if (t) {
    // The protocol of the host may have changed since the tab was opened.
    const h = host(t.hostId);
    if (h) {
      const kind = tabKind(h, t.cli ?? false, t.files ?? false);
      t.protocol = kind.protocol;
      t.cli = kind.cli;
      t.files = kind.files;
    }
    t.generation += 1;
    t.live = false;
  }
}

/** Asks for a password for one session (it is not saved). Returns `null` when the user cancels or
 * the tab `owner` is closed. Further prompts wait in the queue, none is lost. */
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
        if (i < 0) return; // already resolved
        ui.passwordQueue.splice(i, 1);
        resolve(pw);
      },
    });
  });
}
let promptSeq = 0;

/** Cancels the prompts of the given tab (or all of them when `owner` is not given). */
export function cancelPasswordPrompts(owner?: string) {
  for (const p of [...ui.passwordQueue]) {
    if (owner === undefined || p.owner === owner) p.resolve(null);
  }
}

/** The backend reply "NEEDS_PASSWORD:<reason>" means we have to ask for a password and retry. */
export function needsPassword(error: unknown): string | null {
  const m = String(error);
  return m.startsWith('NEEDS_PASSWORD:') ? m.slice('NEEDS_PASSWORD:'.length) : null;
}

/**
 * "NEEDS_KEY_PASSPHRASE:<reason>": the key from the path needs a passphrase (also after a wrong
 * one).
 */
export function needsKeyPassphrase(error: unknown): string | null {
  const m = String(error);
  return m.startsWith('NEEDS_KEY_PASSPHRASE:') ? m.slice('NEEDS_KEY_PASSPHRASE:'.length) : null;
}

/** Key import error on save: `needsPassphrase` = show the key passphrase field. */
export function keyImportError(error: unknown): { message: string; needsPassphrase: boolean } | null {
  const m = String(error);
  for (const [prefix, needsPassphrase] of [['KEY_NEEDS_PASSPHRASE:', true], ['KEY_BAD_PASSPHRASE:', true], ['KEY_INVALID:', false]] as const) {
    if (m.startsWith(prefix)) return { message: m.slice(prefix.length), needsPassphrase };
  }
  return null;
}

/** Offers to remove the copies of the file that still open without the current password or security
 *  keys: after one of these changed, and when the user asks for the check (`asked`). */
export async function offerOldCopies(asked = false) {
  try {
    const found = await api.oldCopies();
    // Locked meanwhile: the names of the copies stay off the unlock screen.
    if (ui.phase !== 'unlocked') return;
    if (found.copies.length) ui.oldCopies = found;
    else if (found.folder_error) notify(t('shell.old_copies.folder_error', { error: found.folder_error }), true);
    else if (asked) notify(t('shell.old_copies.none'));
  } catch (e) {
    if (ui.phase === 'unlocked') notify(String(e), true);
  }
}

let syncCheck: Promise<void> | null = null;
let nextSyncCheck: Promise<void> | null = null;

/** Reads the sync state again. During a check at most one more waits, so that its answer comes from
 *  after this call and a folder that is slow to answer does not collect them. */
export function refreshSync(): Promise<void> {
  if (!syncCheck) {
    syncCheck = checkSync().finally(() => (syncCheck = null));
    return syncCheck;
  }
  nextSyncCheck ??= syncCheck.then(() => {
    nextSyncCheck = null;
    return refreshSync();
  });
  return nextSyncCheck;
}

async function checkSync() {
  try {
    ui.sync = await api.syncStatus();
  } catch {
    ui.sync = null;
  }
}
