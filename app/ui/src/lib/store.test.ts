import { beforeEach, describe, expect, it, vi } from 'vitest';

const userActivity = vi.fn(async () => {});
vi.mock('./api', () => ({ api: { lock: vi.fn(async () => {}), userActivity } }));

const { cancelPasswordPrompts, keyImportError, lockVault, needsKeyPassphrase, closeTab, openHost, requestCloseTabs, answerCloseTabs, requestLock, answerLock, reportActivity, setTabLive, onLocked, requestPassword, ui,
  selectTab, focusPane, cyclePane, splitWith, canSplitWith, dropTab, unsplitTab, endSplit, toggleZoom, zoomForFullscreen, endFullscreenZoom, splitErrorText } = await import('./store.svelte');
const { panes } = await import('./split');
const { setLanguage } = await import('./i18n/index.svelte');
// Oczekiwane teksty są tu po polsku (także polskie formy liczby), a językiem domyślnym jest angielski.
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

describe('tytuły kart', () => {
  it('po zamknięciu środkowej karty nie powtarza tytułu', () => {
    for (let i = 0; i < 3; i++) openHost(host('a'));
    expect(ui.tabs.map((t) => t.title)).toEqual(['a', 'a (2)', 'a (3)']);
    closeTab(ui.tabs[1].id);
    openHost(host('a'));
    expect(ui.tabs.map((t) => t.title)).toEqual(['a', 'a (3)', 'a (2)']);
  });
});

describe('konsola CLI', () => {
  const rdp = (id: string) => ({ ...host(id), protocol: 'rdp' as const });

  it('host RDP otwiera kartę terminala oznaczoną jako CLI', () => {
    openHost(rdp('w'), undefined, true);
    openHost(rdp('w'));
    expect(ui.tabs.map((t) => [t.protocol, t.cli ?? false, t.title])).toEqual([['ssh', true, 'w'], ['rdp', false, 'w (2)']]);
    expect(ui.activeTab).toBe(ui.tabs[1].id);
  });

  it('dla hosta SSH tryb CLI jest pomijany', () => {
    openHost(host('l'), undefined, true);
    expect(ui.tabs[0].protocol).toBe('ssh');
    expect(ui.tabs[0].cli).toBeUndefined();
  });
});

describe('blokada', () => {
  it('zamyka wszystkie karty, nie co drugą', async () => {
    for (const id of ['a', 'b', 'c', 'd']) openHost(host(id));
    expect(ui.tabs.length).toBe(4);
    await lockVault();
    expect(ui.tabs.length).toBe(0);
    expect(ui.activeTab).toBeNull();
    expect(ui.phase).toBe('locked');
  });

  it('anuluje otwarte monity o hasło', async () => {
    const p = requestPassword('A', 'powód', 'tab-a');
    await lockVault();
    await expect(p).resolves.toBeNull();
    expect(ui.passwordQueue.length).toBe(0);
  });
});

describe('monity o hasło', () => {
  it('drugi monit czeka w kolejce i żaden nie ginie', async () => {
    const a = requestPassword('A', 'r', 'tab-a');
    const b = requestPassword('B', 'r', 'tab-b');
    expect(ui.passwordQueue.map((p) => p.title)).toEqual(['A', 'B']);
    ui.passwordQueue[0].resolve('haslo-a');
    await expect(a).resolves.toBe('haslo-a');
    expect(ui.passwordQueue.map((p) => p.title)).toEqual(['B']);
    ui.passwordQueue[0].resolve('haslo-b');
    await expect(b).resolves.toBe('haslo-b');
  });

  it('zamknięcie karty anuluje tylko jej monit', async () => {
    const a = requestPassword('A', 'r', 'tab-a');
    const b = requestPassword('B', 'r', 'tab-b');
    cancelPasswordPrompts('tab-a');
    await expect(a).resolves.toBeNull();
    expect(ui.passwordQueue.map((p) => p.title)).toEqual(['B']);
    ui.passwordQueue[0].resolve(null);
    await expect(b).resolves.toBeNull();
  });
});

describe('błędy kluczy SSH', () => {
  it('needsKeyPassphrase wycina powód', () => {
    expect(needsKeyPassphrase('NEEDS_KEY_PASSPHRASE:Podaj hasło')).toBe('Podaj hasło');
    expect(needsKeyPassphrase('NEEDS_PASSWORD:x')).toBeNull();
    expect(needsKeyPassphrase('coś innego')).toBeNull();
  });
  it('keyImportError rozróżnia trzy prefiksy i ignoruje obce błędy', () => {
    expect(keyImportError('KEY_NEEDS_PASSPHRASE:Klucz jest zaszyfrowany.')).toEqual({ message: 'Klucz jest zaszyfrowany.', needsPassphrase: true });
    expect(keyImportError('KEY_BAD_PASSPHRASE:Zle.')).toEqual({ message: 'Zle.', needsPassphrase: true });
    expect(keyImportError('KEY_INVALID:Śmieci')).toEqual({ message: 'Śmieci', needsPassphrase: false });
    expect(keyImportError('Nazwa jest wymagana.')).toBeNull();
  });
});

function docWith(confirm: boolean) {
  return { settings: { confirm_close_tab: confirm } } as never;
}

describe('zamykanie kart z pytaniem', () => {
  it('bez opcji zamyka od razu', () => {
    openHost(host('a'));
    setTabLive(ui.tabs[0].id, true);
    ui.doc = docWith(false);
    requestCloseTabs([ui.tabs[0].id]);
    expect(ui.tabs.length).toBe(0);
    expect(ui.closeConfirm).toBeNull();
  });

  it('z opcją pyta tylko o połączone sesje', () => {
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

  it('anulowanie nic nie zamyka, potwierdzenie zamyka', () => {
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

  it('blokada zeruje pytania', () => {
    ui.closeConfirm = { ids: ['x'], live: 1 };
    ui.quitConfirm = { sessions: 2 };
    onLocked();
    expect(ui.closeConfirm).toBeNull();
    expect(ui.quitConfirm).toBeNull();
  });
});

describe('blokada z pytaniem', () => {
  it('bez opcji albo bez połączonych sesji blokuje od razu', () => {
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

  it('z opcją i połączoną sesją pyta; anulowanie zostawia sesje, potwierdzenie blokuje', () => {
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

  it('przy otwartym oknie blokuje od razu, także przy samym pytaniu', () => {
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

describe('ostatnio używane hosty', () => {
  it('otwarcie hosta stawia go na początku listy bez powtórzeń', () => {
    openHost(host('a'));
    openHost(host('b'));
    openHost(host('a'));
    expect(ui.recent).toEqual(['a', 'b']);
  });
});

describe('aktywność użytkownika', () => {
  it('zgłasza najwyżej raz na 15 s i tylko przy odblokowanym pliku', () => {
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
});

describe('podział ekranu', () => {
  const STAGE = { width: 1600, height: 900 };
  /** Otwiera karty o podanych nazwach i zwraca ich identyfikatory (ostatnia ma fokus). */
  function tabs(...names: string[]): string[] {
    for (const n of names) openHost(host(n));
    return ui.tabs.map((t) => t.id);
  }

  it('bez podziału przełączanie i zamykanie kart działa jak dotąd', () => {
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

  it('podział w prawo pokazuje następną ukrytą kartę i daje jej fokus', () => {
    const [a, b] = tabs('a', 'b', 'c');
    selectTab(a);
    expect(splitWith('row', STAGE)).toBeNull();
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(ui.activeTab).toBe(b);
  });

  it('podział bez innej karty i bez miejsca jest odrzucany', () => {
    tabs('a');
    expect(splitWith('row', STAGE)).toBe('no_tab');
    expect(ui.layout).toBeNull();
    const [, b] = tabs('b');
    expect(splitWith('row', { width: 300, height: 900 })).toBe('small');
    expect(canSplitWith('row', { width: 300, height: 900 }, b)).toBe(false);
    expect(ui.layout).toBeNull();
  });

  it('karta spoza układu zastępuje panel z fokusem, karta w panelu dostaje fokus', () => {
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

  it('nowa sesja trafia do panelu z fokusem, duplikat obok swojej karty', () => {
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

  it('zamknięcie karty w panelu oddaje miejsce sąsiadowi, jeden panel kończy podział', () => {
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

  it('zamknięcie karty spoza układu nie rusza podziału ani fokusu', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    splitWith('row', STAGE, b);
    closeTab(c);
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(ui.activeTab).toBe(b);
  });

  it('usunięcie z podziału zostawia kartę otwartą, zakończenie zostawia fokus', () => {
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

  it('następny i poprzedni panel, powiększenie tylko w podziale', () => {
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

  it('pełny ekran RDP powiększa panel tylko raz', () => {
    const [a, b] = tabs('a', 'b');
    expect(zoomForFullscreen(a)).toBe(false);
    selectTab(a);
    splitWith('row', STAGE, b);
    expect(zoomForFullscreen(a)).toBe(true);
    expect(ui.activeTab).toBe(a);
    expect(zoomForFullscreen(a)).toBe(false);
  });

  it('koniec pełnego ekranu przywraca układ', () => {
    const [a, b] = tabs('a', 'b');
    selectTab(a);
    splitWith('row', STAGE, b);
    expect(zoomForFullscreen(a)).toBe(true);
    endFullscreenZoom();
    expect(ui.zoomed).toBe(false);
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(ui.activeTab).toBe(a);
  });

  it('przy powiększeniu wybór karty i następny panel zmieniają powiększony panel', () => {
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
    // Karta spoza układu zajmuje panel z fokusem, powiększenie zostaje.
    selectTab(c);
    expect(panes(ui.layout)).toEqual([a, c]);
    expect(ui.zoomed).toBe(true);
  });

  it('duplikat bez miejsca na nowy panel trafia do panelu z fokusem', () => {
    const [a, b] = tabs('a', 'b');
    selectTab(a);
    splitWith('row', { width: 600, height: 900 }, b);
    openHost(host('a'), { tab: a, stage: { width: 600, height: 900 } });
    const copy = ui.tabs[2].id;
    expect(panes(ui.layout)).toEqual([a, copy]);
    expect(ui.activeTab).toBe(copy);
  });

  it('podział bez otwartych kart: brak karty, a nie błąd karty', () => {
    expect(splitWith('row', STAGE)).toBe('no_tab');
    expect(canSplitWith('row', STAGE, 'x')).toBe(false);
    expect(splitErrorText('no_tab')).toBe('Brak innej karty do pokazania w nowym panelu.');
    expect(splitErrorText('limit')).toBe('Najwięcej 4 panele naraz.');
  });

  it('upuszczenie karty: krawędź dzieli, środek podmienia, własny panel nic nie robi', () => {
    const [a, b, c] = tabs('a', 'b', 'c');
    selectTab(a);
    expect(dropTab(a, 'right', b, STAGE)).toBeNull();
    expect(panes(ui.layout)).toEqual([a, b]);
    expect(dropTab(a, 'center', c, STAGE)).toBeNull();
    expect(panes(ui.layout)).toEqual([c, b]);
    expect(dropTab(b, 'left', b, STAGE)).toBe('same');
    expect(dropTab(b, 'left', 'nieznana', STAGE)).toBe('missing');
    expect(panes(ui.layout)).toEqual([c, b]);
  });

  it('blokada pliku czyści podział', () => {
    const [a, b] = tabs('a', 'b');
    selectTab(a);
    splitWith('row', STAGE, b);
    toggleZoom();
    onLocked();
    expect(ui.layout).toBeNull();
    expect(ui.zoomed).toBe(false);
  });
});
