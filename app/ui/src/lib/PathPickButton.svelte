<script lang="ts">
  import { api, type PickKind } from './api';
  import Icon from './Icon.svelte';
  import { t } from './i18n/index.svelte';
  import { notify } from './store.svelte';

  // Przycisk obok pola ze ścieżką: otwiera systemowe okno wyboru (backend, `pick_path`) i oddaje
  // wskazaną ścieżkę. Pole zostaje zwykłym polem tekstowym; okno niczego nie czyta ani nie zapisuje.
  let { kind, title, current, onpick, disabled = false }: {
    kind: PickKind;
    /** Tytuł okna wyboru (zwykle etykieta pola). */
    title: string;
    /** Bieżąca treść pola: od niej okno zaczyna. */
    current: string;
    onpick: (path: string) => void;
    disabled?: boolean;
  } = $props();

  let busy = $state(false);
  const label = $derived(kind === 'folder' ? t('common.pick_folder') : t('common.pick_file'));

  async function pick() {
    if (busy) return;
    busy = true;
    try {
      const path = await api.pickPath(kind, title, current);
      if (path) onpick(path);
    } catch (e) {
      notify(String(e), true);
    } finally {
      busy = false;
    }
  }
</script>

<button type="button" class="icon-btn" aria-label={label} title={label} disabled={disabled || busy} onclick={pick}>
  <Icon name="folder-open" />
</button>
