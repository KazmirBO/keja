import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const userActivity = vi.fn(async () => {});
const getDoc = vi.fn();
vi.mock('./api', () => ({ api: { lock: vi.fn(async () => {}), userActivity, getDoc, syncStatus: async () => null } }));

const { cancelPasswordPrompts, keyImportError, lockVault, needsKeyPassphrase, closeTab, openHost, requestCloseTabs, answerCloseTabs, requestLock, answerLock, liveCount, notify, reportActivity, setTabLive, onLocked, requestPassword, ui,
  reconnect, selectTab, focusPane, cyclePane, splitWith, canSplitWith, dropTab, unsplitTab, endSplit, toggleZoom, zoomForFullscreen, endFullscreenZoom, splitErrorText } = await import('./store.svelte');
const { panes } = await import('./split');
const { sessionsClosed } = await import('./store.svelte');
const { setLanguage } = await import('./i18n/index.svelte');
// The expected texts here are in Polish (also the Polish plural forms), and the default language is
// English.
setLanguage('pl');

function host(id: string) {
  return { id, name: id, address: id, protocol: 'ssh' as const, folder: null, favorite: false, notes: '', fields: {} as never };
}

beforeEach(() => {
  ui.tabs = [];
  ui.activeTab = null;
  ui.layout = null;
  ui.zoomed = false;
  cancelPasswordPrompts();
  ui.phase = 'unlocked';
  ui.closeConfirm = null;
  ui.quitConfirm = null;
  ui.lockConfirm = null;
  ui.recent = [];
  ui.doc = null;
  userActivity.mockClear();
});

describe('tab titles', async () => {
  const { refresh } = await import('./store.svelte');

  it('does not repeat a title after the middle tab is closed', () => {
    for (let i = 0; i < 3; i++) openHost(host('a'));
    expect(ui.tabs.map((t) => t.title)).toEqual(['a', 'a (2)', 'a (3)']);
    closeTab(ui.tabs[1].id);
    openHost(host('a'));
    expect(ui.tabs.map((t) => t.title)).toEqual(['a', 'a (3)', 'a (2)']);
  });

  it('follow a new name of the host and stay when the host is gone', async () => {
    vi.stubGlobal('document', { documentElement: { dataset: {} } });
    const settings = { theme: 'dark' };
    ui.doc = { hosts: [host('a'), host('b')], folders: [], settings } as never;
    for (const id of ['a', 'a', 'b']) openHost(host(id));
    getDoc.mockResolvedValueOnce({ hosts: [{ ...host('a'), name: 'web (2)' }, host('b')], folders: [], settings });
    await refresh();
    expect(ui.tabs.map((t) => t.title)).toEqual(['web (2)', 'web (2) (2)', 'b']);
    getDoc.mockResolvedValueOnce({ hosts: [host('b')], folders: [], settings });
    await refresh();
    expect(ui.tabs.map((t) => t.title)).toEqual(['web (2)', 'web (2) (2)', 'b']);
    vi.unstubAllGlobals();
  });
});

describe('notifications', () => {
  it('two with the same text at the same time differ by the identifier', () => {
    ui.history = [];
    vi.spyOn(Date, 'now').mockReturnValue(1);
    notify('same');
    notify('same');
    vi.mocked(Date.now).mockRestore();
    expect(ui.history.map((n) => [n.time, n.text])).toEqual([[1, 'same'], [1, 'same']]);
    expect(ui.history[0].id).not.toBe(ui.history[1].id);
    onLocked();
  });
});

describe('number of sessions', () => {
  it('counts the connected ones, without tabs that are connecting or have ended', () => {
    for (let i = 0; i < 3; i++) openHost(host('a'));
    setTabLive(ui.tabs[0].id, true);
    setTabLive(ui.tabs[1].id, true);
    setTabLive(ui.tabs[1].id, false);
    expect(liveCount()).toBe(1);
  });
});

describe('CLI console', () => {
  const rdp = (id: string) => ({ ...host(id), protocol: 'rdp' as const });

  it('an RDP host opens a terminal tab marked as CLI', () => {
    openHost(rdp('w'), undefined, true);
    openHost(rdp('w'));
    expect(ui.tabs.map((t) => [t.protocol, t.cli ?? false, t.title])).toEqual([['ssh', true, 'w'], ['rdp', false, 'w (2)']]);
    expect(ui.activeTab).toBe(ui.tabs[1].id);
  });

  it('CLI mode is ignored for an SSH host', () => {
    openHost(host('l'), undefined, true);
    expect(ui.tabs[0].protocol).toBe('ssh');
    expect(ui.tabs[0].cli).toBeUndefined();
  });
});

describe('reconnect', () => {
  const inDoc = (id: string, protocol: 'ssh' | 'rdp' | 'ftp' | 'vnc') => {
    const h = { ...host(id), protocol };
    ui.doc = { hosts: [h], folders: [] } as never;
    return h;
  };
  const kind = () => [ui.tabs[0].protocol, ui.tabs[0].cli ?? false, ui.tabs[0].files ?? false, ui.tabs[0].generation];

  it('keeps the kind of the tab', () => {
    openHost(inDoc('w', 'rdp'), undefined, true);
    reconnect(ui.tabs[0].id);
    expect(kind()).toEqual(['ssh', true, false, 1]);
  });

  it('follows a changed protocol of the host', () => {
    openHost(inDoc('w', 'ssh'));
    inDoc('w', 'rdp');
    reconnect(ui.tabs[0].id);
    expect(kind()).toEqual(['rdp', false, false, 1]);
    inDoc('w', 'ftp');
    reconnect(ui.tabs[0].id);
    expect(kind()).toEqual(['ftp', false, true, 2]);
    inDoc('w', 'vnc');
    reconnect(ui.tabs[0].id);
    expect(kind()).toEqual(['vnc', false, false, 3]);
  });

  it('a CLI console becomes a plain terminal of an SSH host', () => {
    openHost(inDoc('w', 'rdp'), undefined, true);
    inDoc('w', 'ssh');
    reconnect(ui.tabs[0].id);
    expect(kind()).toEqual(['ssh', false, false, 1]);
  });
});

describe('files tab', () => {
  it('an SSH host opens a files tab next to its terminal tab', () => {
    openHost(host('s'), undefined, false, true);
    openHost(host('s'));
    expect(ui.tabs.map((t) => [t.protocol, t.files ?? false, t.title])).toEqual([['ssh', true, 's'], ['ssh', false, 's (2)']]);
  });

  it('files mode is ignored for an RDP host', () => {
    openHost({ ...host('w'), protocol: 'rdp' as const }, undefined, false, true);
    expect(ui.tabs[0].protocol).toBe('rdp');
    expect(ui.tabs[0].files).toBeUndefined();
  });

  it('an FTP host always opens a files tab', () => {
    openHost({ ...host('f'), protocol: 'ftp' as const });
    expect(ui.tabs.map((t) => [t.protocol, t.files ?? false])).toEqual([['ftp', true]]);
  });
});

describe('lock', () => {
  it('closes all tabs, not every other one', async () => {
    for (const id of ['a', 'b', 'c', 'd']) openHost(host(id));
    expect(ui.tabs.length).toBe(4);
    await lockVault();
    expect(ui.tabs.length).toBe(0);
    expect(ui.activeTab).toBeNull();
    expect(ui.phase).toBe('locked');
  });

  it('cancels open password prompts', async () => {
    const p = requestPassword('A', 'reason', 'tab-a');
    await lockVault();
    await expect(p).resolves.toBeNull();
    expect(ui.passwordQueue.length).toBe(0);
  });
});

describe('answers that come late', async () => {
  const { afterUnlock, refresh } = await import('./store.svelte');
  const doc = (name: string) => ({ hosts: [host(name)], folders: [], settings: { theme: 'dark' } });
  /** The next read of the document, answered by the returned function. */
  function read() {
    let answer!: (name: string) => void;
    getDoc.mockReturnValueOnce(new Promise((resolve) => (answer = (name) => resolve(doc(name)))));
    return answer;
  }
  beforeEach(() => {
    vi.stubGlobal('document', { documentElement: { dataset: {} } });
    getDoc.mockReset();
  });
  afterEach(() => vi.unstubAllGlobals());

  it('the document read before a lock does not come back after it', async () => {
    const answer = read();
    const done = refresh();
    await lockVault();
    answer('a');
    await expect(done).rejects.toMatch('zablokowany');
    expect(ui.doc).toBeNull();
    // A change that was being saved when the file was locked reads nothing more.
    await expect(refresh()).rejects.toMatch('zablokowany');
    expect(getDoc).toHaveBeenCalledTimes(1);
  });

  it('a lock during the unlock stays', async () => {
    ui.phase = 'locked';
    let answer = read();
    let done = afterUnlock();
    onLocked();
    answer('a');
    await done;
    expect(ui.phase).toBe('locked');
    expect(ui.doc).toBeNull();
    answer = read();
    done = afterUnlock();
    answer('a');
    await done;
    expect(ui.phase).toBe('unlocked');
    expect(ui.doc?.hosts[0].name).toBe('a');
  });

  it('an older document does not replace a newer one', async () => {
    const older = read();
    const first = refresh();
    const newer = read();
    const second = refresh();
    newer('new');
    await second;
    older('old');
    await first;
    expect(ui.doc?.hosts[0].name).toBe('new');
  });
});

describe('password prompts', () => {
  it('a second prompt waits in the queue and none is lost', async () => {
    const a = requestPassword('A', 'r', 'tab-a');
    const b = requestPassword('B', 'r', 'tab-b');
    expect(ui.passwordQueue.map((p) => p.title)).toEqual(['A', 'B']);
    ui.passwordQueue[0].resolve('answer-a');
    await expect(a).resolves.toBe('answer-a');
    expect(ui.passwordQueue.map((p) => p.title)).toEqual(['B']);
    ui.passwordQueue[0].resolve('answer-b');
    await expect(b).resolves.toBe('answer-b');
  });

  it('closing a tab cancels only its prompt', async () => {
    const a = requestPassword('A', 'r', 'tab-a');
    const b = requestPassword('B', 'r', 'tab-b');
    cancelPasswordPrompts('tab-a');
    await expect(a).resolves.toBeNull();
    expect(ui.passwordQueue.map((p) => p.title)).toEqual(['B']);
    ui.passwordQueue[0].resolve(null);
    await expect(b).resolves.toBeNull();
  });
});

describe('SSH key errors', () => {
  it('needsKeyPassphrase cuts out the reason', () => {
    expect(needsKeyPassphrase('NEEDS_KEY_PASSPHRASE:Enter the passphrase')).toBe('Enter the passphrase');
    expect(needsKeyPassphrase('NEEDS_PASSWORD:x')).toBeNull();
    expect(needsKeyPassphrase('something else')).toBeNull();
  });
  it('keyImportError tells three prefixes apart and ignores foreign errors', () => {
    expect(keyImportError('KEY_NEEDS_PASSPHRASE:The key is encrypted.')).toEqual({ message: 'The key is encrypted.', needsPassphrase: true });
    expect(keyImportError('KEY_BAD_PASSPHRASE:Wrong.')).toEqual({ message: 'Wrong.', needsPassphrase: true });
    expect(keyImportError('KEY_INVALID:Garbage')).toEqual({ message: 'Garbage', needsPassphrase: false });
    expect(keyImportError('The name is required.')).toBeNull();
  });
});

function docWith(confirm: boolean) {
  return { settings: { confirm_close_tab: confirm } } as never;
}

describe('closing tabs with a question', () => {
  it('without the option closes right away', () => {
    openHost(host('a'));
    setTabLive(ui.tabs[0].id, true);
    ui.doc = docWith(false);
    requestCloseTabs([ui.tabs[0].id]);
    expect(ui.tabs.length).toBe(0);
    expect(ui.closeConfirm).toBeNull();
  });

  it('with the option asks only about connected sessions', () => {
    ui.doc = docWith(true);
    openHost(host('a'));
    requestCloseTabs([ui.tabs[0].id]);
    expect(ui.tabs.length).toBe(0);
    openHost(host('b'));
    openHost(host('c'));
    setTabLive(ui.tabs[0].id, true);
    setTabLive(ui.tabs[1].id, true);
    const ids = ui.tabs.map((t) => t.id);
    requestCloseTabs(ids);
    expect(ui.closeConfirm?.live).toBe(2);
    expect(ui.tabs.length).toBe(2);
  });

  it('cancelling closes nothing, confirming closes', () => {
    ui.doc = docWith(true);
    openHost(host('a'));
    setTabLive(ui.tabs[0].id, true);
    requestCloseTabs([ui.tabs[0].id]);
    answerCloseTabs(false);
    expect(ui.tabs.length).toBe(1);
    expect(ui.closeConfirm).toBeNull();
    requestCloseTabs([ui.tabs[0].id]);
    answerCloseTabs(true);
    expect(ui.tabs.length).toBe(0);
  });

  it('a lock clears the questions', () => {
    ui.closeConfirm = { ids: ['x'], live: 1 };
    ui.quitConfirm = { sessions: 2 };
    onLocked();
    expect(ui.closeConfirm).toBeNull();
    expect(ui.quitConfirm).toBeNull();
  });
});

describe('lock with a question', () => {
  it('without the option or without connected sessions locks right away', () => {
    ui.doc = docWith(false);
    openHost(host('a'));
    setTabLive(ui.tabs[0].id, true);
    requestLock(false);
    expect(ui.lockConfirm).toBeNull();
    expect(ui.phase).toBe('locked');

    ui.phase = 'unlocked';
    ui.doc = docWith(true);
    openHost(host('b'));
    requestLock(false);
    expect(ui.lockConfirm).toBeNull();
    expect(ui.phase).toBe('locked');
  });

  it('with the option and a connected session asks; cancelling keeps the sessions, confirming locks', () => {
    ui.doc = docWith(true);
    openHost(host('a'));
    openHost(host('b'));
    setTabLive(ui.tabs[0].id, true);
    requestLock(false);
    expect(ui.lockConfirm).toBe(1);
    expect(ui.phase).toBe('unlocked');
    answerLock(false);
    expect(ui.lockConfirm).toBeNull();
    expect(ui.tabs.length).toBe(2);
    expect(ui.phase).toBe('unlocked');
    requestLock(false);
    answerLock(true);
    expect(ui.lockConfirm).toBeNull();
    expect(ui.tabs.length).toBe(0);
    expect(ui.phase).toBe('locked');
  });

  it('with a window open locks right away, also at the question itself', () => {
    ui.doc = docWith(true);
    openHost(host('a'));
    setTabLive(ui.tabs[0].id, true);
    requestLock(false);
    expect(ui.lockConfirm).toBe(1);
    requestLock(true);
    expect(ui.lockConfirm).toBeNull();
    expect(ui.phase).toBe('locked');
  });
});

describe('recently used hosts', () => {
  it('opening a host puts it first on the list without repeats', () => {
    openHost(host('a'));
    openHost(host('b'));
    openHost(host('a'));
    expect(ui.recent).toEqual(['a', 'b']);
  });
});

describe('user activity', () => {
  it('reports at most once per 15 s and only with the file unlocked', () => {
    ui.phase = 'locked';
    reportActivity(1_000_000);
    expect(userActivity).not.toHaveBeenCalled();
    ui.phase = 'unlocked';
    reportActivity(1_000_000);
    reportActivity(1_010_000);
    expect(userActivity).toHaveBeenCalledTimes(1);
    reportActivity(1_015_000);
    expect(userActivity).toHaveBeenCalledTimes(2);
  });

  it('goes on after the clock is set back', () => {
    ui.phase = 'unlocked';
    reportActivity(10_000_000);
    userActivity.mockClear();
    reportActivity(6_400_000);
    expect(userActivity).toHaveBeenCalledTimes(1);
    reportActivity(6_410_000);
    expect(userActivity).toHaveBeenCalledTimes(1);
  });
});

describe('screen split', () => {
  const STAGE = { width: 1600, height: 900 };
  /** Opens tabs with the given names and returns their identifiers (the last one has focus). */
  function tabs(...names: string[]): string[] {
    for (const n of names) openHost(host(n));
    return ui.tabs.map((t) => t.id);
  }

  it('without a split switching and closing tabs works as before', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    expect(ui.activeTab).toBe(a);
    expect(ui.layout).toBeNull();
    closeTab(a);
    expect(ui.activeTab).toBe(b);
    closeTab(c);
    expect(ui.activeTab).toBe(b);
    expect(ui.layout).toBeNull();
  });

  it('a split to the right shows the next hidden tab and gives it focus', () => {
    const [a, b] = tabs('a', 'b', 'c');
    selectTab(a);
    expect(splitWith('row', STAGE)).toBeNull();
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(ui.activeTab).toBe(b);
  });

  it('a split without another tab and without room is rejected', () => {
    tabs('a');
    expect(splitWith('row', STAGE)).toBe('no_tab');
    expect(ui.layout).toBeNull();
    const [, b] = tabs('b');
    expect(splitWith('row', { width: 300, height: 900 })).toBe('small');
    expect(canSplitWith('row', { width: 300, height: 900 }, b)).toBe(false);
    expect(ui.layout).toBeNull();
  });

  it('a tab outside the layout replaces the focused pane, a tab in a pane gets focus', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    splitWith('row', STAGE, b);
    selectTab(c);
    expect(panes(ui.layout)).toEqual([a, c]);
    expect(ui.activeTab).toBe(c);
    selectTab(a);
    expect(panes(ui.layout)).toEqual([a, c]);
    expect(ui.activeTab).toBe(a);
    focusPane(c);
    expect(ui.activeTab).toBe(c);
    focusPane(b);
    expect(ui.activeTab).toBe(c);
  });

  it('a new session goes to the focused pane, a duplicate next to its tab', () => {
    const [a, b] = tabs('a', 'b');
    selectTab(a);
    splitWith('row', STAGE, b);
    openHost(host('c'));
    const c = ui.tabs[2].id;
    expect(panes(ui.layout)).toEqual([a, c]);
    openHost(host('a'), { tab: a, stage: STAGE });
    const copy = ui.tabs[3].id;
    expect(panes(ui.layout)).toEqual([a, copy, c]);
    expect(ui.activeTab).toBe(copy);
  });

  it('closing a tab in a pane gives the place to the neighbor, a single pane ends the split', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    splitWith('row', STAGE, b);
    splitWith('column', STAGE, c);
    expect(panes(ui.layout)).toEqual([a, b, c]);
    expect(ui.activeTab).toBe(c);
    closeTab(c);
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(ui.activeTab).toBe(b);
    toggleZoom();
    closeTab(b);
    expect(ui.layout).toBeNull();
    expect(ui.zoomed).toBe(false);
    expect(ui.activeTab).toBe(a);
  });

  it('closing a tab outside the layout touches neither the split nor focus', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    splitWith('row', STAGE, b);
    closeTab(c);
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(ui.activeTab).toBe(b);
  });

  it('removing from the split keeps the tab open, ending it keeps focus', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    splitWith('row', STAGE, b);
    splitWith('row', STAGE, c);
    unsplitTab(c);
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(ui.activeTab).toBe(b);
    expect(ui.tabs.length).toBe(3);
    endSplit();
    expect(ui.layout).toBeNull();
    expect(ui.activeTab).toBe(b);
    expect(ui.tabs.length).toBe(3);
  });

  it('next and previous pane, zoom only in a split', () => {
    const [a, b] = tabs('a', 'b');
    toggleZoom();
    expect(ui.zoomed).toBe(false);
    selectTab(a);
    splitWith('row', STAGE, b);
    cyclePane(1);
    expect(ui.activeTab).toBe(a);
    cyclePane(-1);
    expect(ui.activeTab).toBe(b);
    toggleZoom();
    expect(ui.zoomed).toBe(true);
    toggleZoom();
    expect(ui.zoomed).toBe(false);
  });

  it('RDP full screen zooms the pane only once', () => {
    const [a, b] = tabs('a', 'b');
    expect(zoomForFullscreen(a)).toBe(false);
    selectTab(a);
    splitWith('row', STAGE, b);
    expect(zoomForFullscreen(a)).toBe(true);
    expect(ui.activeTab).toBe(a);
    expect(zoomForFullscreen(a)).toBe(false);
  });

  it('the end of full screen restores the layout', () => {
    const [a, b] = tabs('a', 'b');
    selectTab(a);
    splitWith('row', STAGE, b);
    expect(zoomForFullscreen(a)).toBe(true);
    endFullscreenZoom();
    expect(ui.zoomed).toBe(false);
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(ui.activeTab).toBe(a);
  });

  it('when zoomed choosing a tab and the next pane change the zoomed pane', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    splitWith('row', STAGE, b);
    toggleZoom();
    cyclePane(1);
    expect(ui.activeTab).toBe(a);
    expect(ui.zoomed).toBe(true);
    selectTab(b);
    expect(ui.activeTab).toBe(b);
    expect(ui.zoomed).toBe(true);
    // A tab outside the layout takes the focused pane, the zoom stays.
    selectTab(c);
    expect(panes(ui.layout)).toEqual([a, c]);
    expect(ui.zoomed).toBe(true);
  });

  it('a duplicate without room for a new pane goes to the focused pane', () => {
    const [a, b] = tabs('a', 'b');
    selectTab(a);
    splitWith('row', { width: 600, height: 900 }, b);
    openHost(host('a'), { tab: a, stage: { width: 600, height: 900 } });
    const copy = ui.tabs[2].id;
    expect(panes(ui.layout)).toEqual([a, copy]);
    expect(ui.activeTab).toBe(copy);
  });

  it('a split without open tabs: no tab, not a tab error', () => {
    expect(splitWith('row', STAGE)).toBe('no_tab');
    expect(canSplitWith('row', STAGE, 'x')).toBe(false);
    expect(splitErrorText('no_tab')).toBe('Brak innej karty do pokazania w nowym panelu.');
    expect(splitErrorText('limit')).toBe('Najwyżej 4 panele naraz.');
  });

  it('dropping a tab: an edge splits, the center replaces, its own pane does nothing', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    expect(dropTab(a, 'right', b, STAGE)).toBeNull();
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(dropTab(a, 'center', c, STAGE)).toBeNull();
    expect(panes(ui.layout)).toEqual([c, b]);
    expect(dropTab(b, 'left', b, STAGE)).toBe('same');
    expect(dropTab(b, 'left', 'unknown', STAGE)).toBe('missing');
    expect(panes(ui.layout)).toEqual([c, b]);
  });

  it('a file lock clears the split', () => {
    const [a, b] = tabs('a', 'b');
    selectTab(a);
    splitWith('row', STAGE, b);
    toggleZoom();
    onLocked();
    expect(ui.layout).toBeNull();
    expect(ui.zoomed).toBe(false);
  });
});

it('sessions closed under the window leave tabs that are not connected', () => {
  openHost(host('a'));
  openHost(host('b'));
  setTabLive(ui.tabs[0].id, true);
  const seen = ui.sessionsEnded;
  sessionsClosed();
  expect(ui.tabs.map((t) => t.live)).toEqual([false, false]);
  expect(ui.sessionsEnded).toBeGreaterThan(seen);
});
