<script lang="ts">
  import { tick } from 'svelte';
  import type { Settings } from '../api';
  import Icon from '../Icon.svelte';
  import { t } from '../i18n/index.svelte';
  import { ACTIONS, OFF, REQUIRED_ACTIONS, binding, comboFromEvent, findConflict, hasScancode, validCombo } from '../shortcuts';

  let { settings = $bindable() }: { settings: Settings } = $props();
  let capturing = $state<string | null>(null);
  /** Assignment error shown under the row `row`; `clash` is the action that already has this
   *  shortcut. */
  let error = $state<{ row: string; text: string; clash?: string } | null>(null);

  const label = (id: string) => ACTIONS.find((a) => a.id === id)!.label;

  function start(e: MouseEvent, id: string) {
    capturing = id;
    error = null;
    // WebKit on macOS gives no focus to a clicked button, and losing focus ends the capture.
    (e.currentTarget as HTMLElement).focus();
  }

  /**
   * Focus went outside the row (another field, another category, a window that opened above): the
   * next key is not meant as the shortcut. When the whole program loses focus, the element keeps it
   * and the capture goes on.
   */
  function left(e: FocusEvent, id: string) {
    const row = e.currentTarget as HTMLElement;
    if (capturing !== id || row.contains(e.relatedTarget as Node | null) || row.contains(document.activeElement)) return;
    capturing = null;
    error = null;
  }

  function capture(e: KeyboardEvent) {
    if (capturing === null) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key === 'Escape') {
      capturing = null;
      error = null;
      return;
    }
    const combo = comboFromEvent(e);
    if (!combo) return; // modifier only: we wait for the actual key
    if (!validCombo(combo)) {
      fail(capturing, t('settings.shortcuts.err_modifier'));
      return;
    }
    if (capturing === 'release_keys' && !hasScancode(combo)) {
      fail(capturing, t('settings.shortcuts.err_scancode'));
      return;
    }
    const clash = findConflict(settings, capturing, combo);
    if (clash) {
      fail(capturing, t('settings.shortcuts.err_conflict', { combo, action: label(clash) }), clash);
      return;
    }
    settings.shortcuts[capturing] = combo;
    error = null;
    capturing = null;
  }

  /** Shows the error under the edited row and scrolls to it (the list can be long). */
  function fail(row: string, text: string, clash?: string) {
    error = { row, text, clash };
    void tick().then(() => document.getElementById(`sc-${row}`)?.scrollIntoView({ block: 'nearest' }));
  }

  /** Scrolls to the action that already has this shortcut. */
  function showClash(id: string) {
    document.getElementById(`sc-${id}`)?.scrollIntoView({ block: 'center' });
  }

  function reset(id: string) {
    const def = ACTIONS.find((a) => a.id === id)!.default;
    const clash = def ? findConflict(settings, id, def) : null;
    if (clash) {
      fail(id, t('settings.shortcuts.err_default_taken', { combo: def, action: label(clash) }), clash);
      return;
    }
    delete settings.shortcuts[id];
    capturing = null;
    error = null;
  }

  /** Turns off the shortcut of an action. An action without a default shortcut simply goes back
   *  to "none". */
  function disable(id: string) {
    const def = ACTIONS.find((a) => a.id === id)!.default;
    if (def) settings.shortcuts[id] = OFF;
    else delete settings.shortcuts[id];
    capturing = null;
    error = null;
  }
</script>

<svelte:window onkeydowncapture={capture} />

<p class="muted note">{t('settings.shortcuts.hint')}</p>
  <ul>
    {#each ACTIONS as a (a.id)}
      <li id="sc-{a.id}" class:clash={error?.clash === a.id} onfocusout={(e) => left(e, a.id)}>
        <div class="line">
        <span>{a.label}</span>
        <span class="right">
          <kbd class:capturing={capturing === a.id} class:none={capturing !== a.id && !binding(settings, a.id)}>{capturing === a.id ? t('settings.shortcuts.capturing') : binding(settings, a.id) || t('settings.shortcuts.none')}</kbd>
          <button type="button" class="btn compact" aria-label={`${t('settings.shortcuts.change')}: ${a.label}`} onclick={(e) => start(e, a.id)}>{t('settings.shortcuts.change')}</button>
          <button type="button" class="icon-btn" aria-label={t('settings.shortcuts.disable_aria', { name: a.label })} title={t('settings.shortcuts.disable_title')} disabled={REQUIRED_ACTIONS.has(a.id) || !binding(settings, a.id)} onclick={() => disable(a.id)}>
            <Icon name="close" size={14} />
          </button>
          <button type="button" class="icon-btn" aria-label={t('settings.shortcuts.reset_aria', { name: a.label })} title={a.default ? t('settings.shortcuts.reset_title', { combo: a.default }) : t('settings.shortcuts.reset_title_none')} disabled={!settings.shortcuts[a.id]} onclick={() => reset(a.id)}>
            <Icon name="refresh" size={14} />
          </button>
        </span>
        </div>
        {#if error && error.row === a.id}
          {@const clash = error.clash}
          <div class="error" role="alert">
            <Icon name="alert" size={16} />
            <span>{error.text}</span>
            {#if clash}
              <button type="button" class="btn compact" onclick={() => showClash(clash)}>{t('settings.shortcuts.show_conflict')}</button>
            {/if}
          </div>
        {/if}
        {#if error?.clash === a.id}
          <div class="clash-note">{t('settings.shortcuts.clash_here')}</div>
        {/if}
      </li>
    {/each}
  </ul>

<style>
  .note { font-size: 12px; margin: 0 0 12px; }
  /* The list scrolls together with the category panel. */
  ul { list-style: none; margin: 0; padding: 0; border: 1px solid var(--border); border-radius: var(--radius-control); }
  li { padding: 0 12px; }
  .line { display: flex; justify-content: space-between; align-items: center; min-height: 48px; gap: 12px; }
  /* The action that already has the pressed shortcut: a clear border, not color alone. */
  li.clash { box-shadow: inset 0 0 0 2px var(--text); border-radius: var(--radius-control); }
  .clash-note { font-size: 12px; padding: 0 0 10px; }
  li + li { border-top: 1px solid var(--border); }
  .right { display: flex; align-items: center; gap: 8px; }
  kbd { font-family: var(--font-mono); font-size: 12px; border: 1px solid var(--border-strong); border-radius: var(--radius-badge); padding: 3px 8px; background: var(--surface); min-width: 70px; text-align: center; }
  kbd.capturing { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
  /* No shortcut: a dashed border and dimmed text, not color alone. */
  kbd.none { border-style: dashed; color: var(--text-muted); background: transparent; }
  /* Error under the row: a frame with an icon, so that it is visible in a scrolled list too. */
  .error { font-size: 13px; display: flex; gap: 8px; align-items: center; margin: 0 0 12px; padding: 8px 10px; border: 1px solid var(--text); border-radius: var(--radius-control); }
  .error span { flex: 1; min-width: 0; }
  .error :global(svg) { flex: none; }
  /* Recording: a soft ring settles into the border once; no endless animation. */
  kbd { transition: border-color var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease-out); }
  kbd.capturing { animation: capture-in var(--dur-slow) var(--ease-out); }
  @keyframes capture-in { from { border-color: var(--border-strong); box-shadow: 0 0 0 5px var(--border); } }
  li { transition: box-shadow var(--dur) var(--ease-out); }
  .error, .clash-note { animation: fade-in var(--dur) var(--ease-out); }
  @keyframes fade-in { from { opacity: 0; } }
</style>
