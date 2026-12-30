<script lang="ts">
  import { onMount, tick, untrack } from 'svelte';
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import { WebglAddon } from '@xterm/addon-webgl';
  import { SearchAddon } from '@xterm/addon-search';
  import { WebLinksAddon } from '@xterm/addon-web-links';
  import { api, connectSsh, sshWrite, type ForwardStatus, type Id } from './api';
  import { describeForward, failedCount, opensToOthers, statusText } from './forwards';
  import { cancelPasswordPrompts, focusPane, host as hostById, modalOpen, needsKeyPassphrase, needsPassword, notify, onSessionsEnded, reconnect, registerTerminalActions, requestCloseTabs, requestPassword, setTabLive, ui } from './store.svelte';
  import { matchAction, matchAppAction } from './shortcuts';
  import { loadTerminalFont, terminalOptions } from './terminalOptions';
  import { stopCursorBlink } from './webglCursor';
  import { clearAllGlyphAtlases, fontReady, measureCell, trackAtlasOwner } from './glyphAtlas';
  import { terminalTheme } from './terminalThemes';
  import Icon from './Icon.svelte';
  import UploadFiles from './UploadFiles.svelte';
  import RemoteFiles from './RemoteFiles.svelte';
  import DownloadFiles from './DownloadFiles.svelte';
  import RemoteChange from './RemoteChange.svelte';
  import { droppedFiles, hasFiles } from './upload';
  import { decodeOsc7, linkHintParts } from './remoteTree';
  import { hasControl, sanitizePaste } from './paste';
  import { watchSelection } from './selectionMouse';
  import { isMac } from './platform';
  import { busyOutside, releaseFocusInside } from './focus';
  import { t, tn } from './i18n/index.svelte';

  // `visible`: the view is shown (without a screen split only the focused tab), `active`: it has
  // focus. `place`: position in the screen split (style from `split.ts`), empty text means the
  // whole session area.
  let { tabId, hostId, cli = false, visible, active, place = '' }: { tabId: string; hostId: Id; cli?: boolean; visible: boolean; active: boolean; place?: string } = $props();

  let el: HTMLDivElement;
  let wrap: HTMLDivElement;
  let status = $state<'connecting' | 'connected' | 'closed' | 'error'>('connecting');
  let message = $state('');
  onSessionsEnded(() => {
    if (status !== 'connected') return;
    status = 'closed';
    message = t('shell.session.closed');
  });
  let term: Terminal | undefined;
  let fit: FitAddon | undefined;
  let sessionId = $state<string | null>(null);
  let uploader = $state<ReturnType<typeof UploadFiles>>();
  /** Files are being dragged over the terminal. */
  let dropping = $state(false);
  /** Panel of files on the server. */
  let filesOpen = $state(false);
  /** Port forwards of the session as started (empty without forwards) and their list's visibility. */
  let forwardStates = $state<ForwardStatus[]>([]);
  let forwardsOpen = $state(false);
  let forwardsPop = $state<HTMLDivElement>();
  let forwardsBtn = $state<HTMLButtonElement>();
  // The failed ones first: a long list scrolls.
  const forwardsSorted = $derived(forwardStates.map((state, index) => ({ state, index }))
    .sort((a, b) => Number(a.state.listening !== null) - Number(b.state.listening !== null)));
  /** Index of the forward being started again. */
  let forwardBusy = $state<number | null>(null);
  async function startForward(index: number, allow: boolean) {
    const id = sessionId;
    if (id === null || forwardBusy !== null) return;
    forwardBusy = index;
    try {
      const states = await api.sshForwardStart(id, index, allow);
      if (sessionId === id) forwardStates = states;
    } catch { /* the session has just ended */ }
    forwardBusy = null;
    // The pressed button lost the focus (disabled, or gone with the start); without it in the list
    // Escape would not close the list and the next keys would go nowhere.
    await tick();
    if (forwardsOpen && document.activeElement === document.body) forwardsBtn?.focus();
  }
  const forwardsFailed = $derived(failedCount(forwardStates));
  $effect(() => {
    if (!forwardsOpen) return;
    // A click outside the list or Escape on its button closes it, like a menu.
    const inside = (n: EventTarget | null) => n instanceof Node && (!!forwardsPop?.contains(n) || !!forwardsBtn?.contains(n));
    const away = (e: PointerEvent) => { if (!inside(e.target)) forwardsOpen = false; };
    const esc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || !inside(e.target)) return;
      e.stopPropagation();
      forwardsOpen = false;
      forwardsBtn?.focus();
    };
    document.addEventListener('pointerdown', away, true);
    document.addEventListener('keydown', esc, true);
    return () => {
      document.removeEventListener('pointerdown', away, true);
      document.removeEventListener('keydown', esc, true);
    };
  });
  let files = $state<ReturnType<typeof RemoteFiles>>();
  let downloader = $state<ReturnType<typeof DownloadFiles>>();
  let changer = $state<ReturnType<typeof RemoteChange>>();
  /** Directory reported by the shell with the OSC 7 sequence (some shells do it after every
   *  change). */
  let oscCwd = $state<string | null>(null);
  /** Width of the files panel (the terminal narrows by that much): 300 px, but in a narrow pane of
   * the screen split at most the view width minus 8 px, so that the files panel does not spill
   * onto the neighboring pane. A percentage in `width` and `right` is taken from the same `.wrap`
   * width. */
  const FILES_W = 'min(300px, calc(100% - 8px))';
  const hostName = $derived(hostById(hostId)?.name ?? '');
  /** Search in the terminal buffer (xterm addon). Every match has a frame and the current one also
   * a background (decorations, the experimental xterm API: `allowProposedApi`); the counter shows
   * which one is current. */
  let search: SearchAddon | undefined;
  let searchOpen = $state(false);
  let searchText = $state('');
  let searchCase = $state(false);
  /** The last search found nothing. */
  let searchMiss = $state(false);
  /** Current match (from 1, 0 when none is current) and the number of matches, or `null` without a
   * search. Above `SEARCH_LIMIT` the addon stops counting. */
  let searchResults = $state<{ index: number; count: number } | null>(null);
  let searchInput = $state<HTMLInputElement>();
  /** Address of the link under the cursor (hint bar at the bottom of the terminal). */
  let linkHint = $state<string | null>(null);
  let stopOpts = () => {};
  // Options that depend on the settings, the host and the folders; a change also works in open
  // tabs.
  const opts = $derived(terminalOptions(ui.doc?.settings, hostById(hostId), ui.doc?.folders ?? []));
  const encoder = new TextEncoder();

  function refit() {
    if (!term || !fit || !el.offsetWidth) return;
    fit.fit();
    if (sessionId) void api.sshResize(sessionId, term.cols, term.rows).catch(() => {});
  }

  // A bundled font loads on first use, and until then xterm measures the cell and fills its glyph
  // atlas with the fallback font (other width, empty boxes in place of icons). After loading the
  // atlas is cleared and the terminal fitted again. A font that is already loaded (the next tab)
  // needs neither, but its files for other scripts may still be missing, so loading is asked for
  // every time (nothing happens when they are there). The atlas is shared with the other tabs, so
  // it is cleared in all of them (`glyphAtlas.ts`).
  let destroyed = false;
  function redrawWhenFontLoaded(fontFamily: string, fontSize: number) {
    const ready = fontReady(fontFamily, fontSize);
    void loadTerminalFont(fontFamily, fontSize).then(() => {
      if (ready || destroyed || !term || term.options.fontFamily !== fontFamily || term.options.fontSize !== fontSize) return;
      clearAllGlyphAtlases();
      measureCell(term);
      refit();
    });
  }

  // After switching to the tab the container has a non-zero size, so we fit the terminal. A click on
  // the active tab and the `leave_session` action bring focus back here (`ui.sessionFocus`).
  $effect(() => {
    void ui.sessionFocus;
    if (active) queueMicrotask(() => { refit(); if (!modalOpen()) term?.focus(); });
  });

  // A pane shown in the screen split without focus: fitting only. Without a split `visible` changes
  // together with `active` and then the effect above does everything.
  $effect(() => {
    if (visible && !untrack(() => active)) queueMicrotask(refit);
  });

  // Pane focus lost: the view gives up DOM focus (`focus.ts`). Without a split hiding the view
  // would do that, but in a split the view stays visible and without this typing would go to this
  // session. A field in a modal window (e.g. file upload) keeps focus.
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
      clearAllGlyphAtlases();
      refit();
      redrawWhenFontLoaded(o.fontFamily, o.fontSize);
    }
  });

  // Dragging files onto the terminal uploads them to the server (SFTP). Events with other data (a
  // tab, a host from the tree) are ignored. File drops are always stopped, also with the session
  // disconnected: otherwise the WebView would open the file instead of the interface.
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

  /** A change of files on the server asked for from the files panel (windows in `RemoteChange`). */
  function manage(action: 'mkdir' | 'rename' | 'remove', path: string) {
    if (action === 'mkdir') changer?.newFolder(path);
    else if (action === 'rename') changer?.rename(path);
    else changer?.remove(path);
  }

  /** Opens the files panel with focus in its tree, or closes it. The shortcut (`keyboard`) used in the
   *  terminal goes to an open panel instead of closing it, because no other key leads there. */
  function toggleFiles(keyboard = false) {
    if (!filesOpen && status !== 'connected') {
      notify(t('shell.upload.not_connected'), true);
      return;
    }
    if (filesOpen && keyboard && el.contains(document.activeElement)) {
      files?.focusTree();
      return;
    }
    filesOpen = !filesOpen;
    if (filesOpen) void tick().then(() => files?.focusTree());
    else if (active && !modalOpen()) queueMicrotask(() => term?.focus());
  }

  // A disconnected session has nothing to show in the files panel, and its terminal is covered by
  // the state overlay.
  $effect(() => {
    if (status !== 'connected') {
      filesOpen = false;
      searchOpen = false;
      linkHint = null;
    }
  });

  /** Searches from the current match: backward (older rows) or forward. */
  function findStep(back: boolean) {
    if (!search || !searchText) {
      searchMiss = false;
      return;
    }
    const o = { caseSensitive: searchCase, decorations: searchDecorations() };
    searchMiss = !(back ? search.findPrevious(searchText, o) : search.findNext(searchText, o));
  }

  /** The addon highlights and counts at most this many matches. */
  const SEARCH_LIMIT = 1000;

  /** Counter text: "3 of 17", or "over 1000" when the addon stopped counting. */
  function searchCount(r: { index: number; count: number }): string {
    if (r.count >= SEARCH_LIMIT) return t('shell.term.search_many', { count: SEARCH_LIMIT });
    return r.index > 0 ? t('shell.term.search_count', { index: r.index, count: r.count }) : t('shell.term.search_total', { count: r.count });
  }

  /** Colors of the match frames from the interface tokens (monochrome: a muted frame for every
   * match, the accent frame and the selection background for the current one). The addon wants
   * `#RRGGBB`, so a token in another form is skipped (the frame then stays without a color). */
  function searchDecorations() {
    const css = getComputedStyle(document.documentElement);
    const hex = (n: string) => {
      const v = css.getPropertyValue(n).trim();
      return /^#[0-9a-f]{6}$/i.test(v) ? v : undefined;
    };
    const muted = hex('--text-muted') ?? '#808080';
    const accent = hex('--accent') ?? '#ffffff';
    return {
      matchBorder: muted,
      matchOverviewRuler: muted,
      activeMatchBorder: accent,
      activeMatchBackground: hex('--border-strong'),
      activeMatchColorOverviewRuler: accent,
    };
  }

  /** Pause in typing after which the search starts: a long history takes a moment to walk through. */
  const SEARCH_DELAY = 150;
  /** History length from which new output no longer refreshes the matches by itself: the addon walks
   *  through the whole buffer every time, which stops the window for a moment. */
  const SEARCH_LIVE_ROWS = 20_000;
  let searchTimer: ReturnType<typeof setTimeout> | undefined;

  function findSoon() {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(findFresh, searchText ? SEARCH_DELAY : 0);
  }

  /** Takes the frames off and stops following the output until the next Enter. */
  function pauseSearch() {
    if (!searchResults) return;
    search?.clearDecorations();
    searchResults = null;
  }

  // New text or a change of case sensitivity: the search starts from the end of the buffer, so the
  // first match is the newest occurrence.
  function findFresh() {
    clearTimeout(searchTimer);
    term?.clearSelection();
    if (!searchText) {
      search?.clearDecorations();
      searchResults = null;
    }
    findStep(true);
  }

  function openSearch() {
    if (status !== 'connected') {
      notify(t('shell.upload.not_connected'), true);
      return;
    }
    // A selected part of a single row becomes the search text.
    const sel = term?.getSelection() ?? '';
    if (sel && sel.length <= 200 && !hasControl(sel)) searchText = sel;
    searchOpen = true;
    queueMicrotask(() => {
      searchInput?.focus();
      searchInput?.select();
    });
  }

  function closeSearch() {
    clearTimeout(searchTimer);
    searchOpen = false;
    searchMiss = false;
    search?.clearDecorations();
    searchResults = null;
    if (active && !modalOpen()) queueMicrotask(() => term?.focus());
  }

  function searchKey(e: KeyboardEvent) {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    // The text typed a moment ago is searched for first.
    clearTimeout(searchTimer);
    findStep(!e.shiftKey);
  }

  /** Escape closes the search also from the buttons of the bar. */
  function searchBarKey(e: KeyboardEvent) {
    if (e.key !== 'Escape') return;
    e.preventDefault();
    e.stopPropagation();
    closeSearch();
  }

  // A link in the terminal comes from the server: Ctrl+click opens it in the system browser, and
  // only http and https after the backend checks it (`open_link`), Ctrl+Shift+click copies it. The
  // hint bar shows the address in full, also when an OSC 8 link has a text different from the
  // address, so the user sees what opens.
  function activateLink(e: MouseEvent, uri: string) {
    if (!e.ctrlKey && !e.metaKey) return;
    if (hasControl(uri)) {
      notify(t('shell.term.link_control'), true);
      return;
    }
    if (e.shiftKey) {
      navigator.clipboard?.writeText(uri).then(() => notify(t('shell.term.link_copied')), () => notify(t('shell.term.link_copy_failed'), true));
      return;
    }
    api.openLink(uri).catch((err) => notify(String(err), true));
  }

  onMount(() => {
    let disposed = false;
    // Closing the tab while it connects ends the attempt in the backend as well.
    const connecting = crypto.randomUUID();
    const unregisterActions = registerTerminalActions(tabId, {
      pickUpload: () => uploader?.pick(),
      toggleFiles,
      find: () => (searchOpen ? closeSearch() : openSearch()),
      send: (what) => {
        if (!term || !sessionId) return false;
        // `paste` adds the bracketed paste markers when the shell turned them on; `input` goes
        // through the same onData as the keyboard.
        if (what.mode === 'paste') term.paste(what.data);
        else term.input(what.data, true);
        if (what.enter) term.input('\r', true);
        return true;
      },
    });
    const css = getComputedStyle(document.documentElement);
    // Scheme: the host's own, inherited from a folder or the default from the settings.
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
      // Decorations of search matches (`registerDecoration`) are an experimental xterm API.
      allowProposedApi: true,
      // OSC 8 links (text different from the address). Without our own handler xterm asks with
      // `confirm` and opens a window.
      linkHandler: {
        activate: activateLink,
        hover: (_e, uri) => (linkHint = uri),
        leave: () => (linkHint = null),
      },
    });
    const untrackAtlas = trackAtlasOwner(term);
    fit = new FitAddon();
    term.loadAddon(fit);
    search = new SearchAddon({ highlightLimit: SEARCH_LIMIT });
    term.loadAddon(search);
    // The addon also refreshes the matches after new output, so the counter follows the buffer.
    const resultsSub = search.onDidChangeResults(({ resultIndex, resultCount }) => {
      searchResults = searchText ? { index: resultIndex + 1, count: resultCount } : null;
      // The text looked for in vain may have been printed since.
      if (resultCount > 0) searchMiss = false;
    });
    // http and https addresses in plain text.
    term.loadAddon(new WebLinksAddon(activateLink, { hover: (_e, uri) => (linkHint = uri), leave: () => (linkHint = null) }));
    term.open(el);
    fit.fit();
    redrawWhenFontLoaded(o.fontFamily, o.fontSize);

    // The WebGL renderer (on the graphics card) is faster than DOM. When it fails (no WebGL2) or
    // the context is lost, the addon is removed and xterm goes back to the DOM renderer. With
    // hardware acceleration off in the settings the DOM renderer is used from the start.
    let webgl: WebglAddon | null = null;
    if (ui.gpu) {
      try {
        const addon = (webgl = new WebglAddon());
        addon.onContextLoss(() => {
          addon.dispose();
          stopCursorBlink(addon);
          // The cells of the DOM renderer have another width (WebGL rounds it to whole pixels).
          refit();
        });
        term.loadAddon(addon);
      } catch {
        // the DOM renderer stays
      }
    }

    // xterm stops key events that produce data (e.g. Ctrl+PageDown), so application shortcuts have
    // to be let through explicitly: `false` means xterm will not send them to the server. That is
    // why the default shortcuts avoid the shell's control keys (see `ACTIONS`). Context actions
    // (releasing RDP keys) mean nothing here and go to the shell. Copying the selection has its
    // own, editable shortcut (action `copy_terminal`, Ctrl+Shift+C by default), because plain
    // Ctrl+C interrupts the command in the shell. The combination goes neither to the server
    // (Ctrl+Shift+C would give exactly Ctrl+C) nor to the browser.
    const isCopy = (e: KeyboardEvent) => matchAction(ui.doc?.settings, e) === 'copy_terminal';
    const copySelection = () => {
      const text = term?.getSelection();
      if (!text) return;
      // When the browser clipboard refuses, the document command remains: xterm supplies the
      // selection in it.
      if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).catch(() => document.execCommand('copy'));
      else document.execCommand('copy');
    };
    term.attachCustomKeyEventHandler((e) => {
      // AltGr alone types nothing, but xterm takes it for a dead key and drops the next key without a
      // character (Backspace, an arrow).
      if (e.key === 'AltGraph') return false;
      // WebKitGTK opens its window with emoji on Ctrl+. and Ctrl+; and gives it the keyboard.
      if (e.ctrlKey && !e.altKey && !e.metaKey && (e.key === '.' || e.key === ';')) e.preventDefault();
      if (matchAppAction(ui.doc?.settings, e)) return false;
      if (!isCopy(e)) return true;
      e.preventDefault();
      if (e.type === 'keydown' && !e.repeat) copySelection();
      return false;
    });
    term.parser.registerOscHandler(7, (data) => {
      const path = decodeOsc7(data);
      if (path) oscCwd = path;
      // The shell sends OSC 7 at every prompt: an open files panel then refreshes the list.
      files?.promptSeen();
      return true;
    });
    // Input dropped because the server does not receive it is reported once, not at every key; the
    // next time after some input has gone through again.
    let dropped = false;
    const write = (id: string, bytes: Uint8Array) => void sshWrite(id, bytes).then((taken) => {
      if (!taken && !dropped && !disposed) notify(t('shell.term.input_dropped', { host: hostName }), true);
      dropped = !taken;
    });
    term.onData((s) => {
      if (!sessionId) return;
      write(sessionId, encoder.encode(s));
      // Enter usually ends a command that may have changed files: the panel refreshes the list
      // after it.
      if (s.includes('\r') || s.includes('\n')) files?.commandSent();
    });
    term.onBinary((s) => sessionId && write(sessionId, Uint8Array.from(s, (c) => c.charCodeAt(0))));

    // Copy on select: after the left button is released, when there is a selection. Searching stops
    // following the output meanwhile: its refresh would replace the text selected by the user.
    const stopSelection = watchSelection(el, document, {
      drag: pauseSearch,
      done: () => {
        if (!term?.hasSelection()) return;
        pauseSearch();
        if (opts.copyOnSelect) copySelection();
      },
    });
    // Paste with the right button: the backend reads the text (the browser clipboard may be
    // blocked).
    const onContext = (e: MouseEvent) => {
      if (!opts.pasteRightClick) {
        // The button belongs to a program that uses the mouse. The menu of the window would open
        // over it, and on Linux it also takes the release, so the program would see the button
        // held down. With Shift the mouse works on the text, as in xterm, and the menu stays.
        if (term && term.modes.mouseTrackingMode !== 'none' && !e.shiftKey) {
          e.preventDefault();
          e.stopPropagation();
        }
        return;
      }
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
    // Ordinary paste (shortcut, middle button) is taken over before xterm, to clean the text of
    // control characters the same way as with a right-button paste.
    const onPaste = (e: ClipboardEvent) => {
      if (!e.clipboardData) return;
      e.preventDefault();
      e.stopPropagation();
      const clean = sanitizePaste(e.clipboardData.getData('text/plain'));
      if (clean) term?.paste(clean);
    };
    el.addEventListener('contextmenu', onContext, true);
    el.addEventListener('paste', onPaste, true);
    stopOpts = () => {
      stopSelection();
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
        connecting,
        // The callback acknowledges the processed bytes to the backend (flow control).
        (bytes, done) => {
          term?.write(bytes, done);
          files?.outputSeen();
          if (searchResults && term && term.buffer.active.length > SEARCH_LIVE_ROWS) pauseSearch();
        },
        (c) => {
          // The tab may already belong to the next connection (`reconnect`).
          if (disposed) return;
          // After `exit` a `closed` always follows; the message with the exit code stays.
          if (c.t !== 'exit' && status === 'closed') return;
          status = 'closed';
          setTabLive(tabId, false);
          message = c.t === 'exit' ? t('shell.session.exited', { code: c.code }) : t('shell.session.closed');
        },
        cli,
      ).catch(async (e) => {
        // Encrypted key from the path: we ask for its passphrase (after a wrong one the backend
        // asks again).
        // A view closed in the meantime must not ask about anything.
        if (disposed) throw e;
        const keyReason = needsKeyPassphrase(e);
        if (keyReason !== null) {
          const kp = await requestPassword(t('shell.session.subject_key', { name: h?.name ?? t('shell.session.host_word') }), keyReason, tabId);
          if (kp === null || disposed) throw t('shell.session.cancelled');
          return attempt(password, kp);
        }
        // No agent or keys: we ask for a password for this session only and try once more.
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
        // The `closed` message may have arrived before the reply, then the tab is no longer alive.
        setTabLive(tabId, status === 'connected');
        if (status !== 'connected') return;
        refit();
        void api.sshForwards(id).then((s) => {
          if (disposed || sessionId !== id) return;
          forwardStates = s;
          const failed = failedCount(s);
          if (failed) notify(tn('shell.forwards.not_started', failed, { host: hostName }), true);
        }).catch(() => {});
        // The trust dialog gives focus back to the tree row, so after connecting the terminal takes
        // it over again, unless the user is typing in another window or field right now.
        if (active && !modalOpen() && !busyOutside(wrap, document.activeElement)) term?.focus();
      })
      .catch((e) => {
        // A late error of an abandoned attempt must not mark the new connection as closed.
        if (disposed) return;
        status = 'error';
        setTabLive(tabId, false);
        message = String(e);
      });

    return () => {
      disposed = true;
      destroyed = true;
      clearTimeout(searchTimer);
      unregisterActions();
      cancelPasswordPrompts(tabId);
      observer.disconnect();
      stopOpts();
      if (sessionId) void api.sshClose(sessionId);
      else void api.cancelConnect(connecting).catch(() => {});
      untrackAtlas();
      resultsSub.dispose();
      // xterm leaves the WebGL context of a closed terminal to the garbage collector, and a page has a
      // limit of live ones (about 16): Chromium then takes the oldest, e.g. of an RDP session still open.
      const canvases = [...(term?.element?.querySelectorAll<HTMLCanvasElement>('canvas:not(.xterm-link-layer)') ?? [])];
      term?.dispose();
      if (webgl) stopCursorBlink(webgl);
      for (const c of canvases) c.getContext('webgl2')?.getExtension('WEBGL_lose_context')?.loseContext();
    };
  });
</script>

<!-- A click or focus in a split pane moves focus to it (`focusPane` does nothing without a split). -->
<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="wrap" class:hidden={!visible} style={place} style:--files-w={FILES_W} bind:this={wrap} ondragenter={dragOver} ondragover={dragOver} ondragleave={dragLeave} ondrop={drop}
  onpointerdowncapture={() => focusPane(tabId)} onfocusin={() => visible && focusPane(tabId)}>
  <div class="term" bind:this={el} style:right={filesOpen ? 'var(--files-w)' : '0'}></div>
  <!-- Progress bars of upload and download, one above the other, next to the files panel. -->
  <div class="transfers" style:right={filesOpen ? 'calc(var(--files-w) + 16px)' : '16px'}>
    <DownloadFiles bind:this={downloader} sessionId={status === 'connected' ? sessionId : null} {hostName} />
    <UploadFiles
      bind:this={uploader} sessionId={status === 'connected' ? sessionId : null} {hostId} {hostName}
      ondone={(dir) => files?.refresh(dir)}
    />
  </div>
  <RemoteChange bind:this={changer} sessionId={status === 'connected' ? sessionId : null} ondone={(dir, gone) => { if (gone) files?.forget(gone); files?.refresh(dir); }} />
  {#if filesOpen}
    <RemoteFiles
      bind:this={files} sessionId={status === 'connected' ? sessionId : null} cwdHint={oscCwd}
      onclose={() => toggleFiles()} onupload={(f, dir) => uploader?.start(f, dir)} onpick={(dir) => uploader?.pick(dir)}
      ondownload={(path) => downloader?.start(path)} onmanage={manage}
    />
  {:else if status === 'connected' && !searchOpen}
    <button class="files-btn corner-btn icon-btn" type="button" aria-label={t('shell.files.open')} title={t('shell.files.open')} onclick={() => toggleFiles()}>
      <Icon name="folder" size={14} />
    </button>
  {/if}
  {#if searchOpen}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <div class="findbar" role="search" onkeydown={searchBarKey} style:right={filesOpen ? 'calc(var(--files-w) + 18px)' : '18px'}>
      <input
        type="text" bind:this={searchInput} bind:value={searchText} class:invalid={searchMiss}
        placeholder={t('shell.term.search_placeholder')} aria-label={t('shell.term.search')}
        spellcheck="false" autocomplete="off" oninput={findSoon} onkeydown={searchKey}
      />
      {#if searchMiss}<span class="miss" role="status">{t('shell.term.search_none')}</span>
      {:else if searchResults && searchResults.count > 0}<span class="miss count" role="status">{searchCount(searchResults)}</span>{/if}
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
  {#if status === 'connected' && !searchOpen && forwardStates.length > 0}
    {@const label = forwardsFailed ? t('shell.forwards.open_failed', { n: forwardsFailed }) : t('shell.forwards.open')}
    <button
      bind:this={forwardsBtn} class="fwd-btn corner-btn icon-btn" class:failed={forwardsFailed > 0} type="button" aria-label={label} title={label}
      aria-expanded={forwardsOpen} style:right={filesOpen ? 'calc(var(--files-w) + 52px)' : '86px'}
      onclick={() => (forwardsOpen = !forwardsOpen)}
    >
      <Icon name={forwardsFailed ? 'alert' : 'route'} size={14} />
    </button>
    {#if forwardsOpen}
      <div
        bind:this={forwardsPop} class="fwd-pop" role="dialog" aria-label={t('shell.forwards.open')}
        style:right={filesOpen ? 'calc(var(--files-w) + 18px)' : '18px'}
      >
        <ul>
          {#each forwardsSorted as { state: s, index } (index)}
            <li class:failed={s.listening === null}>
              <Icon name={s.listening === null ? 'x-circle' : opensToOthers(s.forward) ? 'alert' : 'check-circle'} size={14} />
              <span class="what mono">{describeForward(s.forward)}</span>
              <span class="state">{statusText(s)}</span>
              {#if s.listening === null}
                <button class="btn compact" type="button" disabled={forwardBusy !== null} onclick={() => startForward(index, s.waiting)}>
                  {s.waiting ? t('shell.forwards.allow') : t('shell.forwards.retry')}
                </button>
              {/if}
            </li>
          {/each}
        </ul>
      </div>
    {/if}
  {/if}
  {#if linkHint !== null && status === 'connected'}
    {@const parts = linkHintParts(linkHint)}
    <div class="link-hint" aria-hidden="true" style:max-width={filesOpen ? 'calc(100% - var(--files-w) - 16px)' : 'calc(100% - 16px)'}>
      <span class="how">{t(isMac() ? 'shell.term.link_hint_mac' : 'shell.term.link_hint')}</span>
      <span class="host">{parts.head}</span><span class="rest">{parts.tail}</span>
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
  /* `overflow: hidden`: content (files panel, overlay) does not spill onto the neighboring pane of
     the screen split. It does not create a stacking context, so modal windows (`position: fixed`)
     are not clipped by it. */
  .wrap { position: absolute; inset: 0; background: var(--terminal); overflow: hidden; }
  /* Moved out of the window as well: xterm stops drawing only when an IntersectionObserver no longer
     sees it, and that looks at the position, not at the visibility. The size stays. */
  .wrap.hidden { visibility: hidden; pointer-events: none; transform: translateX(-200vw); }
  /* Own stacking context: xterm arranges its layers with `z-index` (WebGL renderer canvases, scrollbar)
     and without this they ended up above the session state overlay, capturing clicks on its buttons. */
  .term { position: absolute; inset: 8px 0 0 8px; isolation: isolate; }
  /* Above the notification strip (`.toast` in `App.svelte`, 40 px above the bottom of the window),
     so that they do not cover it. */
  .transfers { position: absolute; bottom: 64px; display: flex; flex-direction: column; align-items: flex-end; gap: 8px; max-width: calc(100% - 32px); pointer-events: none; }
  .transfers > :global(*) { pointer-events: auto; }
  /* Buttons in the terminal corner (files panel, search): semi-transparent, so that they do not cover
     text. */
  .corner-btn { position: absolute; top: 6px; z-index: 2; background: var(--panel); border-color: var(--border); }
  .corner-btn { opacity: 0.6; }
  .corner-btn:hover, .corner-btn:focus-visible, .corner-btn[aria-expanded='true'] { opacity: 1; }
  /* A forward that did not start: a full, framed sign, because nothing else stays on the screen. */
  .corner-btn.failed { opacity: 1; border-color: var(--text); }
  .files-btn { right: 18px; }
  /* List of the session's port forwards under its corner button. */
  .fwd-pop {
    position: absolute; top: 40px; z-index: 2; max-width: min(460px, calc(100% - 26px)); max-height: calc(100% - 50px); overflow-y: auto; padding: 6px 10px;
    border: 1px solid var(--border-strong); border-radius: var(--radius-control); background: var(--panel);
    animation: bar-in var(--dur) var(--ease-out); font-size: 12px;
  }
  .fwd-pop ul { list-style: none; margin: 0; padding: 0; }
  .fwd-pop li { display: grid; grid-template-columns: 14px auto; column-gap: 8px; align-items: center; padding: 4px 0; }
  .fwd-pop li + li { border-top: 1px solid var(--border); }
  .fwd-pop .what { overflow-wrap: anywhere; }
  .fwd-pop .state { grid-column: 2; color: var(--text-muted); overflow-wrap: anywhere; }
  .fwd-pop li .btn { grid-column: 2; justify-self: start; margin-top: 4px; }
  .fwd-pop li.failed .state { color: var(--text); font-weight: 600; }
  /* Search bar in place of the buttons; in a narrow split pane the text field shrinks. */
  .findbar {
    position: absolute; top: 6px; z-index: 2; display: flex; align-items: center; gap: 2px; max-width: calc(100% - 26px);
    padding: 3px; border: 1px solid var(--border-strong); border-radius: var(--radius-control); background: var(--panel);
    animation: bar-in var(--dur) var(--ease-out);
  }
  @keyframes bar-in { from { opacity: 0; transform: translateY(-4px); } }
  .findbar input { height: 28px; width: 200px; min-width: 60px; flex: 1 1 auto; font-size: 13px; }
  .findbar .miss { font-size: 12px; color: var(--text-muted); white-space: nowrap; padding: 0 4px; }
  .findbar .count { font-variant-numeric: tabular-nums; }
  .findbar .icon-btn { flex: none; }
  .findbar .case { font-size: 12px; font-weight: 600; }
  /* The on state is carried by the border and background, not by color. */
  .findbar .case[aria-pressed='true'] { border-color: var(--text); background: var(--hover); }
  /* Address of the link under the cursor. It does not capture the mouse, because it lies above
     the terminal text. */
  .link-hint {
    position: absolute; left: 8px; bottom: 8px; z-index: 2; pointer-events: none; padding: 3px 8px; font-size: 12px;
    border: 1px solid var(--border); border-radius: var(--radius-control); background: var(--panel);
    display: flex; gap: 0; white-space: nowrap; overflow: hidden;
  }
  .link-hint .how { color: var(--text-muted); margin-right: 0.5ch; flex-shrink: 0; }
  /* The host stays whole; only the rest of the address gives way. */
  .link-hint .host { flex-shrink: 0; }
  .link-hint .rest { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .overlay { position: absolute; inset: 0; display: grid; place-items: center; background: color-mix(in srgb, var(--terminal) 80%, transparent); animation: fade-in var(--dur-slow) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
  .card { animation: card-in var(--dur-slow) var(--ease-out); }
  @keyframes card-in { from { opacity: 0; transform: translateY(6px); } }
  .card { display: flex; flex-direction: column; align-items: center; gap: 12px; max-width: min(460px, calc(100% - 66px)); text-align: center; padding: 24px; border: 1px solid var(--border-strong); border-radius: var(--radius-window); background: var(--panel); }
  .card p { margin: 0; overflow-wrap: anywhere; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: center; }
  /* The drag overlay does not capture events: they stay with `.wrap`, so it does not flicker
     when the cursor passes over its elements. */
  .drop { position: absolute; inset: 8px; display: grid; place-items: center; pointer-events: none; z-index: 3; border: 2px dashed var(--text); border-radius: var(--radius-window); background: color-mix(in srgb, var(--terminal) 70%, transparent); }
</style>
