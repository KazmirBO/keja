<script lang="ts">
  import { onMount } from 'svelte';
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import { WebglAddon } from '@xterm/addon-webgl';
  import { api, connectSsh, sshWrite, type Id } from './api';
  import { cancelPasswordPrompts, host as hostById, modalOpen, needsKeyPassphrase, needsPassword, notify, reconnect, requestCloseTabs, requestPassword, setTabLive, ui } from './store.svelte';
  import { matchAction, matchAppAction } from './shortcuts';
  import { terminalOptions } from './terminalOptions';
  import { terminalTheme } from './terminalThemes';
  import Icon from './Icon.svelte';
  import { t } from './i18n/index.svelte';

  let { tabId, hostId, active }: { tabId: string; hostId: Id; active: boolean } = $props();

  let el: HTMLDivElement;
  let status = $state<'connecting' | 'connected' | 'closed' | 'error'>('connecting');
  let message = $state('');
  let term: Terminal | undefined;
  let fit: FitAddon | undefined;
  let sessionId: string | null = null;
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

  onMount(() => {
    let disposed = false;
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
    });
    fit = new FitAddon();
    term.loadAddon(fit);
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
    term.onData((s) => sessionId && void sshWrite(sessionId, encoder.encode(s)));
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
          if (text) term?.paste(text);
        })
        .catch((err) => notify(String(err), true));
    };
    el.addEventListener('mouseup', onMouseUp);
    el.addEventListener('contextmenu', onContext, true);
    stopOpts = () => {
      el.removeEventListener('mouseup', onMouseUp);
      el.removeEventListener('contextmenu', onContext, true);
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
        (bytes, done) => term?.write(bytes, done),
        (c) => {
          // Po `exit` zawsze przychodzi jeszcze `closed`; komunikat z kodem wyjścia zostaje.
          if (c.t !== 'exit' && status === 'closed') return;
          status = 'closed';
          setTabLive(tabId, false);
          message = c.t === 'exit' ? t('shell.session.exited', { code: c.code }) : t('shell.session.closed');
        },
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
      cancelPasswordPrompts(tabId);
      observer.disconnect();
      stopOpts();
      if (sessionId) void api.sshClose(sessionId);
      term?.dispose();
    };
  });
</script>

<div class="wrap" class:hidden={!active}>
  <div class="term" bind:this={el}></div>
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
  .wrap { position: absolute; inset: 0; background: var(--terminal); }
  .wrap.hidden { visibility: hidden; pointer-events: none; }
  /* Własny kontekst warstw: xterm układa swoje warstwy przez `z-index` (kanwy renderera WebGL, pasek
     przewijania) i bez tego lądowały one nad nakładką stanu sesji, przechwytując kliknięcia w jej przyciski. */
  .term { position: absolute; inset: 8px 0 0 8px; isolation: isolate; }
  .overlay { position: absolute; inset: 0; display: grid; place-items: center; background: color-mix(in srgb, var(--terminal) 80%, transparent); }
  .card { display: flex; flex-direction: column; align-items: center; gap: 12px; max-width: 460px; text-align: center; padding: 24px; border: 1px solid var(--border-strong); border-radius: var(--radius-window); background: var(--panel); }
  .card p { margin: 0; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: center; }
</style>
