<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import { WebglAddon } from '@xterm/addon-webgl';
  import { SearchAddon } from '@xterm/addon-search';
  import { WebLinksAddon } from '@xterm/addon-web-links';
  import { api, connectSsh, sshWrite, type Id } from './api';
  import { cancelPasswordPrompts, focusPane, host as hostById, modalOpen, needsKeyPassphrase, needsPassword, notify, reconnect, registerTerminalActions, requestCloseTabs, requestPassword, setTabLive, ui } from './store.svelte';
  import { matchAction, matchAppAction } from './shortcuts';
  import { terminalOptions } from './terminalOptions';
  import { terminalTheme } from './terminalThemes';
  import Icon from './Icon.svelte';
  import UploadFiles from './UploadFiles.svelte';
  import RemoteFiles from './RemoteFiles.svelte';
  import DownloadFiles from './DownloadFiles.svelte';
  import { droppedFiles, hasFiles } from './upload';
  import { decodeOsc7 } from './remoteTree';
  import { hasControl, sanitizePaste } from './paste';
  import { releaseFocusInside } from './focus';
  import { t } from './i18n/index.svelte';

  // `visible`: widok jest pokazany (bez podziału ekranu tylko karta z fokusem), `active`: ma fokus.
  // `place`: położenie w podziale ekranu (styl z `split.ts`), pusty tekst to cały obszar sesji.
  let { tabId, hostId, cli = false, visible, active, place = '' }: { tabId: string; hostId: Id; cli?: boolean; visible: boolean; active: boolean; place?: string } = $props();

  let el: HTMLDivElement;
  let wrap: HTMLDivElement;
  let status = $state<'connecting' | 'connected' | 'closed' | 'error'>('connecting');
  let message = $state('');
  let term: Terminal | undefined;
  let fit: FitAddon | undefined;
  let sessionId = $state<string | null>(null);
  let uploader = $state<ReturnType<typeof UploadFiles>>();
  /** Nad terminalem są przeciągane pliki. */
  let dropping = $state(false);
  /** Panel plików na serwerze. */
  let filesOpen = $state(false);
  let files = $state<ReturnType<typeof RemoteFiles>>();
  let downloader = $state<ReturnType<typeof DownloadFiles>>();
  /** Katalog zgłoszony przez powłokę sekwencją OSC 7 (część powłok robi to po każdej zmianie). */
  let oscCwd = $state<string | null>(null);
  /** Szerokość panelu plików (o tyle zwęża się terminal): 300 px, ale w wąskim panelu podziału ekranu
   * najwyżej szerokość widoku bez 8 px, żeby panel plików nie wychodził na sąsiedni panel. Procent
   * w `width` i `right` liczy się od tej samej szerokości `.wrap`. */
  const FILES_W = 'min(300px, calc(100% - 8px))';
  const hostName = $derived(hostById(hostId)?.name ?? '');
  /** Szukanie w buforze terminala (dodatek xterm). Trafienie pokazuje zaznaczenie, bez dekoracji:
   * te wymagają eksperymentalnego API xterm. */
  let search: SearchAddon | undefined;
  let searchOpen = $state(false);
  let searchText = $state('');
  let searchCase = $state(false);
  /** Ostatnie szukanie niczego nie znalazło. */
  let searchMiss = $state(false);
  let searchInput = $state<HTMLInputElement>();
  /** Adres odnośnika pod kursorem (pasek podpowiedzi na dole terminala). */
  let linkHint = $state<string | null>(null);
  let stopOpts = () => {};
  // Opcje zależne od ustawień, hosta i katalogów; zmiana działa też w otwartych kartach.
  const opts = $derived(terminalOptions(ui.doc?.settings, hostById(hostId), ui.doc?.folders ?? []));
  const encoder = new TextEncoder();

  function refit() {
    if (!term || !fit || !el.offsetWidth) return;
    fit.fit();
    if (sessionId) void api.sshResize(sessionId, term.cols, term.rows).catch(() => {});
  }

  // Po przełączeniu na kartę kontener ma niezerowy rozmiar, więc dopasowujemy terminal.
  $effect(() => {
    if (active) queueMicrotask(() => { refit(); if (!modalOpen()) term?.focus(); });
  });

  // Panel pokazany w podziale ekranu bez fokusu: tylko dopasowanie. Bez podziału `visible` zmienia się
  // razem z `active` i wtedy wszystko robi efekt powyżej.
  $effect(() => {
    if (visible && !untrack(() => active)) queueMicrotask(refit);
  });

  // Utrata fokusu panelu: widok oddaje fokus DOM (`focus.ts`). Bez podziału zrobiłoby to ukrycie
  // widoku, ale w podziale widok zostaje widoczny i bez tego pisanie trafiałoby do tej sesji.
  // Pole w oknie modalnym (np. wysyłka plików) zachowuje fokus.
  $effect(() => {
    if (!active) untrack(() => !modalOpen() && releaseFocusInside(wrap, document.activeElement as HTMLElement | null));
  });

  $effect(() => {
    const o = opts;
    void ui.themeRev;
    if (!term) return;
    const fontChanged = term.options.fontFamily !== o.fontFamily || term.options.fontSize !== o.fontSize;
    term.options.fontFamily = o.fontFamily;
    term.options.fontSize = o.fontSize;
    term.options.cursorStyle = o.cursorStyle;
    term.options.cursorBlink = o.cursorBlink;
    term.options.scrollback = o.scrollback;
    term.options.rightClickSelectsWord = !o.pasteRightClick;
    term.options.theme = terminalTheme(o.scheme, getComputedStyle(document.documentElement));
    if (fontChanged) {
      term.clearTextureAtlas();
      refit();
    }
  });

  // Przeciąganie plików na terminal wysyła je na serwer (SFTP). Zdarzenia z innymi danymi (karta,
  // host z drzewa) są pomijane. Upuszczenia plików zatrzymujemy zawsze, także przy rozłączonej sesji:
  // inaczej WebView otworzyłby plik zamiast interfejsu.
  function dragOver(e: DragEvent) {
    if (!hasFiles(e.dataTransfer)) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = status === 'connected' ? 'copy' : 'none';
    dropping = status === 'connected';
  }

  function dragLeave(e: DragEvent) {
    const to = e.relatedTarget;
    if (!(to instanceof Node) || !(e.currentTarget as HTMLElement).contains(to)) dropping = false;
  }

  function drop(e: DragEvent) {
    if (!hasFiles(e.dataTransfer) || !e.dataTransfer) return;
    e.preventDefault();
    dropping = false;
    if (status !== 'connected') {
      notify(t('shell.upload.not_connected'), true);
      return;
    }
    const { files, folders } = droppedFiles(e.dataTransfer);
    if (folders) notify(t('shell.upload.folders_skipped', { n: folders }), !files.length);
    uploader?.start(files);
  }

  function toggleFiles() {
    if (!filesOpen && status !== 'connected') {
      notify(t('shell.upload.not_connected'), true);
      return;
    }
    filesOpen = !filesOpen;
    if (!filesOpen && active && !modalOpen()) queueMicrotask(() => term?.focus());
  }

  // Rozłączona sesja nie ma czego pokazywać w panelu plików, a jej terminal zasłania nakładka stanu.
  $effect(() => {
    if (status !== 'connected') {
      filesOpen = false;
      searchOpen = false;
      linkHint = null;
    }
  });

  /** Szuka od bieżącego trafienia: wstecz (starsze wiersze) albo w przód. */
  function findStep(back: boolean) {
    if (!search || !searchText) {
      searchMiss = false;
      return;
    }
    const o = { caseSensitive: searchCase };
    searchMiss = !(back ? search.findPrevious(searchText, o) : search.findNext(searchText, o));
  }

  // Nowy tekst albo zmiana wielkości liter: szukanie zaczyna się od końca bufora, więc pierwsze
  // trafienie to najnowsze wystąpienie.
  function findFresh() {
    term?.clearSelection();
    findStep(true);
  }

  function openSearch() {
    if (status !== 'connected') {
      notify(t('shell.upload.not_connected'), true);
      return;
    }
    // Zaznaczony fragment jednego wiersza staje się szukanym tekstem.
    const sel = term?.getSelection() ?? '';
    if (sel && sel.length <= 200 && !hasControl(sel)) searchText = sel;
    searchOpen = true;
    queueMicrotask(() => {
      searchInput?.focus();
      searchInput?.select();
    });
  }

  function closeSearch() {
    searchOpen = false;
    searchMiss = false;
    if (active && !modalOpen()) queueMicrotask(() => term?.focus());
  }

  function searchKey(e: KeyboardEvent) {
    if (e.key === 'Enter') {
      e.preventDefault();
      findStep(!e.shiftKey);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeSearch();
    }
  }

  // Odnośnik w terminalu pochodzi z serwera, więc program go nie otwiera (żadne polecenie systemowe
  // nie dostaje adresu z sieci): Ctrl+klik kopiuje adres, a pasek podpowiedzi pokazuje go w całości,
  // także wtedy, gdy odnośnik OSC 8 ma inny tekst niż adres.
  function copyLink(e: MouseEvent, uri: string) {
    if (!e.ctrlKey && !e.metaKey) return;
    if (hasControl(uri)) {
      notify(t('shell.term.link_control'), true);
      return;
    }
    navigator.clipboard?.writeText(uri).then(() => notify(t('shell.term.link_copied')), () => {});
  }

  onMount(() => {
    let disposed = false;
    const unregisterActions = registerTerminalActions(tabId, {
      pickUpload: () => uploader?.pick(),
      toggleFiles,
      find: () => (searchOpen ? closeSearch() : openSearch()),
    });
    const css = getComputedStyle(document.documentElement);
    // Schemat: własny dla hosta, odziedziczony z katalogu albo domyślny z ustawień.
    const h = hostById(hostId);
    const o = terminalOptions(ui.doc?.settings, h, ui.doc?.folders ?? []);
    term = new Terminal({
      fontFamily: o.fontFamily,
      fontSize: o.fontSize,
      cursorStyle: o.cursorStyle,
      cursorBlink: o.cursorBlink,
      scrollback: o.scrollback,
      rightClickSelectsWord: !o.pasteRightClick,
      theme: terminalTheme(o.scheme, css),
      // Odnośniki OSC 8 (tekst inny niż adres). Bez własnej obsługi xterm pyta `confirm` i otwiera okno.
      linkHandler: {
        activate: copyLink,
        hover: (_e, uri) => (linkHint = uri),
        leave: () => (linkHint = null),
      },
    });
    fit = new FitAddon();
    term.loadAddon(fit);
    search = new SearchAddon();
    term.loadAddon(search);
    // Adresy http i https w zwykłym tekście.
    term.loadAddon(new WebLinksAddon(copyLink, { hover: (_e, uri) => (linkHint = uri), leave: () => (linkHint = null) }));
    term.open(el);
    fit.fit();

    // Renderer WebGL jest szybszy od DOM. Gdy się nie uda (brak WebGL2) albo kontekst zostanie utracony,
    // dodatek jest usuwany, a xterm wraca do renderera DOM.
    try {
      const webgl = new WebglAddon();
      webgl.onContextLoss(() => webgl.dispose());
      term.loadAddon(webgl);
    } catch {
      // zostaje renderer DOM
    }

    // xterm zatrzymuje zdarzenia klawiszy, które dają dane (np. Ctrl+PageDown), więc skróty aplikacji
    // trzeba przepuścić jawnie: `false` oznacza, że xterm nie wyśle ich do serwera. Dlatego skróty
    // domyślne omijają klawisze sterujące powłoki (patrz `ACTIONS`). Akcje kontekstowe (zwolnienie
    // klawiszy RDP) tu nic nie znaczą i idą do powłoki.
    // Kopiowanie zaznaczenia ma własny, edytowalny skrót (akcja `copy_terminal`, domyślnie
    // Ctrl+Shift+C), bo samo Ctrl+C przerywa polecenie w powłoce. Kombinacja nie idzie do serwera
    // (Ctrl+Shift+C dałoby właśnie Ctrl+C) ani do przeglądarki.
    const isCopy = (e: KeyboardEvent) => matchAction(ui.doc?.settings, e) === 'copy_terminal';
    const copySelection = () => {
      const text = term?.getSelection();
      if (!text) return;
      // Gdy schowek przeglądarki odmówi, zostaje polecenie dokumentu: xterm podaje w nim zaznaczenie.
      if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).catch(() => document.execCommand('copy'));
      else document.execCommand('copy');
    };
    term.attachCustomKeyEventHandler((e) => {
      if (matchAppAction(ui.doc?.settings, e)) return false;
      if (!isCopy(e)) return true;
      e.preventDefault();
      if (e.type === 'keydown' && !e.repeat) copySelection();
      return false;
    });
    term.parser.registerOscHandler(7, (data) => {
      const path = decodeOsc7(data);
      if (path) oscCwd = path;
      // Powłoka wysyła OSC 7 przy każdym znaku zachęty: otwarty panel plików odświeża wtedy listę.
      files?.promptSeen();
      return true;
    });
    term.onData((s) => {
      if (!sessionId) return;
      void sshWrite(sessionId, encoder.encode(s));
      // Enter zwykle kończy polecenie, które mogło zmienić pliki: panel odświeży listę po nim.
      if (s.includes('\r') || s.includes('\n')) files?.commandSent();
    });
    term.onBinary((s) => sessionId && void sshWrite(sessionId, Uint8Array.from(s, (c) => c.charCodeAt(0))));

    // Kopiowanie po zaznaczeniu: po puszczeniu przycisku myszy, gdy jest zaznaczenie.
    const onMouseUp = () => {
      if (opts.copyOnSelect && term?.hasSelection()) copySelection();
    };
    // Wklejanie prawym przyciskiem: tekst czyta backend (schowek przeglądarki bywa zablokowany).
    const onContext = (e: MouseEvent) => {
      if (!opts.pasteRightClick) return;
      e.preventDefault();
      e.stopPropagation();
      api
        .readClipboardText()
        .then((text) => {
          const clean = text ? sanitizePaste(text) : '';
          if (clean) term?.paste(clean);
        })
        .catch((err) => notify(String(err), true));
    };
    // Zwykłe wklejanie (skrót, środkowy przycisk) przejmujemy przed xterm, żeby oczyścić tekst
    // ze znaków sterujących tak samo jak przy wklejaniu prawym przyciskiem.
    const onPaste = (e: ClipboardEvent) => {
      if (!e.clipboardData) return;
      e.preventDefault();
      e.stopPropagation();
      const clean = sanitizePaste(e.clipboardData.getData('text/plain'));
      if (clean) term?.paste(clean);
    };
    el.addEventListener('mouseup', onMouseUp);
    el.addEventListener('contextmenu', onContext, true);
    el.addEventListener('paste', onPaste, true);
    stopOpts = () => {
      el.removeEventListener('mouseup', onMouseUp);
      el.removeEventListener('contextmenu', onContext, true);
      el.removeEventListener('paste', onPaste, true);
    };

    const observer = new ResizeObserver(() => refit());
    observer.observe(el);

    const attempt = (password: string | null, keyPassphrase: string | null): Promise<string> =>
      connectSsh(
        hostId,
        term!.cols,
        term!.rows,
        password,
        keyPassphrase,
        // Wywołanie zwrotne potwierdza backendowi przetworzone bajty (kontrola przepływu).
        (bytes, done) => {
          term?.write(bytes, done);
          files?.outputSeen();
        },
        (c) => {
          // Po `exit` zawsze przychodzi jeszcze `closed`; komunikat z kodem wyjścia zostaje.
          if (c.t !== 'exit' && status === 'closed') return;
          status = 'closed';
          setTabLive(tabId, false);
          message = c.t === 'exit' ? t('shell.session.exited', { code: c.code }) : t('shell.session.closed');
        },
        cli,
      ).catch(async (e) => {
        // Zaszyfrowany klucz ze ścieżki: pytamy o jego hasło (przy złym haśle backend pyta znowu).
        const keyReason = needsKeyPassphrase(e);
        if (keyReason !== null) {
          const kp = await requestPassword(t('shell.session.subject_key', { name: h?.name ?? t('shell.session.host_word') }), keyReason, tabId);
          if (kp === null || disposed) throw t('shell.session.cancelled');
          return attempt(password, kp);
        }
        // Brak agenta albo kluczy: pytamy o hasło tylko na tę sesję i próbujemy jeszcze raz.
        const reason = needsPassword(e);
        if (reason === null || password !== null) throw e;
        const pw = await requestPassword(t('shell.session.subject_host', { name: h?.name ?? '' }).trim(), reason, tabId);
        if (pw === null || disposed) throw t('shell.session.cancelled');
        return attempt(pw, keyPassphrase);
      });

    attempt(null, null)
      .then((id) => {
        if (disposed) {
          void api.sshClose(id);
          return;
        }
        sessionId = id;
        if (status === 'connecting') status = 'connected';
        // Komunikat `closed` mógł dotrzeć przed odpowiedzią, wtedy karta nie jest już żywa.
        setTabLive(tabId, status === 'connected');
        if (status !== 'connected') return;
        refit();
        // Dialog zaufania oddaje fokus wierszowi drzewa, więc po połączeniu terminal przejmuje go z powrotem,
        // chyba że użytkownik pisze akurat w innym oknie.
        if (active && !modalOpen()) term?.focus();
      })
      .catch((e) => {
        status = 'error';
        setTabLive(tabId, false);
        message = String(e);
      });

    return () => {
      disposed = true;
      unregisterActions();
      cancelPasswordPrompts(tabId);
      observer.disconnect();
      stopOpts();
      if (sessionId) void api.sshClose(sessionId);
      term?.dispose();
    };
  });
</script>

<!-- Kliknięcie albo fokus w panelu podziału przenosi na niego fokus (`focusPane` bez podziału nic nie robi). -->
<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="wrap" class:hidden={!visible} style={place} style:--files-w={FILES_W} bind:this={wrap} ondragenter={dragOver} ondragover={dragOver} ondragleave={dragLeave} ondrop={drop}
  onpointerdowncapture={() => focusPane(tabId)} onfocusin={() => visible && focusPane(tabId)}>
  <div class="term" bind:this={el} style:right={filesOpen ? 'var(--files-w)' : '0'}></div>
  <!-- Paski postępu wysyłki i pobierania, jeden nad drugim, obok panelu plików. -->
  <div class="transfers" style:right={filesOpen ? 'calc(var(--files-w) + 16px)' : '16px'}>
    <DownloadFiles bind:this={downloader} sessionId={status === 'connected' ? sessionId : null} {hostName} />
    <UploadFiles
      bind:this={uploader} sessionId={status === 'connected' ? sessionId : null} {hostId} {hostName}
      ondone={(dir) => files?.refresh(dir)}
    />
  </div>
  {#if filesOpen}
    <RemoteFiles
      bind:this={files} sessionId={status === 'connected' ? sessionId : null} cwdHint={oscCwd}
      onclose={toggleFiles} onupload={(f, dir) => uploader?.start(f, dir)} onpick={(dir) => uploader?.pick(dir)}
      ondownload={(path) => downloader?.start(path)}
    />
  {:else if status === 'connected' && !searchOpen}
    <button class="files-btn corner-btn icon-btn" type="button" aria-label={t('shell.files.open')} title={t('shell.files.open')} onclick={toggleFiles}>
      <Icon name="folder" size={14} />
    </button>
  {/if}
  {#if searchOpen}
    <div class="findbar" role="search" style:right={filesOpen ? 'calc(var(--files-w) + 18px)' : '18px'}>
      <input
        type="text" bind:this={searchInput} bind:value={searchText} class:invalid={searchMiss}
        placeholder={t('shell.term.search_placeholder')} aria-label={t('shell.term.search')}
        spellcheck="false" autocomplete="off" oninput={findFresh} onkeydown={searchKey}
      />
      {#if searchMiss}<span class="miss" role="status">{t('shell.term.search_none')}</span>{/if}
      <button class="icon-btn" type="button" aria-label={t('shell.term.search_prev')} title={t('shell.term.search_prev')} onclick={() => findStep(true)}><Icon name="chevron-left" size={14} /></button>
      <button class="icon-btn" type="button" aria-label={t('shell.term.search_next')} title={t('shell.term.search_next')} onclick={() => findStep(false)}><Icon name="chevron-right" size={14} /></button>
      <button class="icon-btn case" type="button" aria-pressed={searchCase} aria-label={t('shell.term.search_case')} title={t('shell.term.search_case')} onclick={() => { searchCase = !searchCase; findFresh(); }}>Aa</button>
      <button class="icon-btn" type="button" aria-label={t('shell.term.search_close')} title={t('shell.term.search_close')} onclick={closeSearch}><Icon name="close" size={14} /></button>
    </div>
  {:else if status === 'connected'}
    <button class="find-btn corner-btn icon-btn" type="button" style:right={filesOpen ? 'calc(var(--files-w) + 18px)' : '52px'} aria-label={t('shell.term.search')} title={t('shell.term.search')} onclick={openSearch}>
      <Icon name="search" size={14} />
    </button>
  {/if}
  {#if linkHint !== null && status === 'connected'}
    <div class="link-hint" aria-hidden="true" style:max-width={filesOpen ? 'calc(100% - var(--files-w) - 16px)' : 'calc(100% - 16px)'}>
      <span class="how">{t('shell.term.link_hint')}</span> <span class="url">{linkHint}</span>
    </div>
  {/if}
  {#if dropping}
    <div class="drop" aria-hidden="true">
      <div class="card"><Icon name="upload" size={28} /><p>{t('shell.upload.drop', { host: hostName })}</p></div>
    </div>
  {/if}
  {#if status !== 'connected'}
    <div class="overlay" role="status">
      <div class="card">
        {#if status === 'connecting'}
          <Icon name="plug" size={28} />
          <p>{t('shell.session.connecting')}</p>
        {:else}
          <Icon name={status === 'error' ? 'alert' : 'link-off'} size={28} />
          <p>{message}</p>
          <div class="actions">
            <button class="btn primary" onclick={() => reconnect(tabId)}><Icon name="refresh" /> {t('shell.reconnect')}</button>
            <button class="btn" onclick={() => requestCloseTabs([tabId])}>{t('shell.close_tab')}</button>
          </div>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  /* `overflow: hidden`: treść (panel plików, nakładka) nie wychodzi na sąsiedni panel podziału ekranu.
     Nie tworzy kontekstu warstw, więc okna modalne (`position: fixed`) nie są przez to przycinane. */
  .wrap { position: absolute; inset: 0; background: var(--terminal); overflow: hidden; }
  .wrap.hidden { visibility: hidden; pointer-events: none; }
  /* Własny kontekst warstw: xterm układa swoje warstwy przez `z-index` (kanwy renderera WebGL, pasek
     przewijania) i bez tego lądowały one nad nakładką stanu sesji, przechwytując kliknięcia w jej przyciski. */
  .term { position: absolute; inset: 8px 0 0 8px; isolation: isolate; }
  /* Nad pasem powiadomień (`.toast` w `App.svelte`, 40 px nad dołem okna), żeby go nie zasłaniały. */
  .transfers { position: absolute; bottom: 64px; display: flex; flex-direction: column; align-items: flex-end; gap: 8px; max-width: calc(100% - 32px); pointer-events: none; }
  .transfers > :global(*) { pointer-events: auto; }
  /* Przyciski w rogu terminala (panel plików, szukanie): półprzezroczyste, żeby nie zasłaniały tekstu. */
  .corner-btn { position: absolute; top: 6px; z-index: 2; opacity: 0.45; background: var(--panel); border-color: var(--border); }
  .corner-btn:hover, .corner-btn:focus-visible { opacity: 1; }
  .files-btn { right: 18px; }
  /* Pasek szukania w miejscu przycisków; w wąskim panelu podziału kurczy się pole tekstu. */
  .findbar {
    position: absolute; top: 6px; z-index: 2; display: flex; align-items: center; gap: 2px; max-width: calc(100% - 26px);
    padding: 3px; border: 1px solid var(--border-strong); border-radius: var(--radius-control); background: var(--panel);
  }
  .findbar input { height: 28px; width: 200px; min-width: 60px; flex: 1 1 auto; font-size: 13px; }
  .findbar .miss { font-size: 12px; color: var(--text-muted); white-space: nowrap; padding: 0 4px; }
  .findbar .icon-btn { flex: none; }
  .findbar .case { font-size: 12px; font-weight: 600; }
  /* Stan włączony niesie obramowanie i tło, nie kolor. */
  .findbar .case[aria-pressed='true'] { border-color: var(--text); background: var(--hover); }
  /* Adres odnośnika pod kursorem. Nie przechwytuje myszy, bo leży nad tekstem terminala. */
  .link-hint {
    position: absolute; left: 8px; bottom: 8px; z-index: 2; pointer-events: none; padding: 3px 8px; font-size: 12px;
    border: 1px solid var(--border); border-radius: var(--radius-control); background: var(--panel);
    overflow: hidden; white-space: nowrap; text-overflow: ellipsis;
  }
  .link-hint .how { color: var(--text-muted); }
  .overlay { position: absolute; inset: 0; display: grid; place-items: center; background: color-mix(in srgb, var(--terminal) 80%, transparent); }
  .card { display: flex; flex-direction: column; align-items: center; gap: 12px; max-width: min(460px, calc(100% - 66px)); text-align: center; padding: 24px; border: 1px solid var(--border-strong); border-radius: var(--radius-window); background: var(--panel); }
  .card p { margin: 0; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: center; }
  /* Nakładka przeciągania nie przechwytuje zdarzeń: zostają przy `.wrap`, więc nie miga przy
     przejściu kursora nad jej elementami. */
  .drop { position: absolute; inset: 8px; display: grid; place-items: center; pointer-events: none; z-index: 3; border: 2px dashed var(--text); border-radius: var(--radius-window); background: color-mix(in srgb, var(--terminal) 70%, transparent); }
</style>
