<script lang="ts">
  import { tick } from 'svelte';
  import type { Settings } from '../api';
  import Icon from '../Icon.svelte';
  import { t } from '../i18n/index.svelte';
  import { ACTIONS, OFF, REQUIRED_ACTIONS, binding, comboFromEvent, findConflict, hasScancode, validCombo } from '../shortcuts';

  let { settings = $bindable() }: { settings: Settings } = $props();
  let capturing = $state<string | null>(null);
  /** Błąd przypisania pokazywany pod wierszem `row`; `clash` to akcja, która ma już ten skrót. */
  let error = $state<{ row: string; text: string; clash?: string } | null>(null);

  const label = (id: string) => ACTIONS.find((a) => a.id === id)!.label;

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
    if (!combo) return; // sam modyfikator: czekamy na właściwy klawisz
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

  /** Pokazuje błąd pod edytowanym wierszem i przewija do niego (lista bywa długa). */
  function fail(row: string, text: string, clash?: string) {
    error = { row, text, clash };
    void tick().then(() => document.getElementById(`sc-${row}`)?.scrollIntoView({ block: 'nearest' }));
  }

  /** Przewija do akcji, która ma już ten skrót. */
  function showClash(id: string) {
    document.getElementById(`sc-${id}`)?.scrollIntoView({ block: 'center' });
  }

  function reset(id: string) {
    delete settings.shortcuts[id];
  }

  /** Wyłącza skrót akcji. Akcja bez skrótu domyślnego wraca po prostu do stanu "brak". */
  function disable(id: string) {
    const def = ACTIONS.find((a) => a.id === id)!.default;
    if (def) settings.shortcuts[id] = OFF;
    else delete settings.shortcuts[id];
    error = null;
  }
</script>

<svelte:window onkeydowncapture={capture} />

<p class="muted note">{t('settings.shortcuts.hint')}</p>
  <ul>
    {#each ACTIONS as a (a.id)}
      <li id="sc-{a.id}" class:clash={error?.clash === a.id}>
        <div class="line">
        <span>{a.label}</span>
        <span class="right">
          <kbd class:capturing={capturing === a.id} class:none={capturing !== a.id && !binding(settings, a.id)}>{capturing === a.id ? t('settings.shortcuts.capturing') : binding(settings, a.id) || t('settings.shortcuts.none')}</kbd>
          <button type="button" class="btn compact" onclick={() => { capturing = a.id; error = null; }}>{t('settings.shortcuts.change')}</button>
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
  /* Lista przewija się razem z panelem kategorii. */
  ul { list-style: none; margin: 0; padding: 0; border: 1px solid var(--border); border-radius: var(--radius-control); }
  li { padding: 0 12px; }
  .line { display: flex; justify-content: space-between; align-items: center; min-height: 48px; gap: 12px; }
  /* Akcja, która ma już naciśnięty skrót: wyraźne obramowanie, nie sam kolor. */
  li.clash { box-shadow: inset 0 0 0 2px var(--text); border-radius: var(--radius-control); }
  .clash-note { font-size: 12px; padding: 0 0 10px; }
  li + li { border-top: 1px solid var(--border); }
  .right { display: flex; align-items: center; gap: 8px; }
  kbd { font-family: var(--font-mono); font-size: 12px; border: 1px solid var(--border-strong); border-radius: var(--radius-badge); padding: 3px 8px; background: var(--surface); min-width: 70px; text-align: center; }
  kbd.capturing { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
  /* Brak skrótu: obramowanie przerywane i przygaszony tekst, nie sam kolor. */
  kbd.none { border-style: dashed; color: var(--text-muted); background: transparent; }
  /* Błąd pod wierszem: ramka z ikoną, żeby był widoczny także w przewiniętej liście. */
  .error { font-size: 13px; display: flex; gap: 8px; align-items: center; margin: 0 0 12px; padding: 8px 10px; border: 1px solid var(--text); border-radius: var(--radius-control); }
  .error span { flex: 1; min-width: 0; }
  .error :global(svg) { flex: none; }
</style>
