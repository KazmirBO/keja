<script lang="ts">
  // Wybór języka interfejsu. Działa od razu i zapisuje wybór w konfiguracji tego komputera,
  // także przy zablokowanym pliku (jest na ekranie odblokowania i w Ustawieniach).
  import { api } from './api';
  import { LANGS, language, setLanguage, t } from './i18n/index.svelte';
  import { notify } from './store.svelte';

  let { id, labelled = false }: {
    id: string;
    /** Pole ma własną etykietę `<label for>`; bez niej nazwę podaje `aria-label`. */
    labelled?: boolean;
  } = $props();

  async function change(e: Event) {
    const value = (e.currentTarget as HTMLSelectElement).value;
    setLanguage(value);
    try {
      await api.setLanguage(value);
    } catch (err) {
      notify(String(err), true);
    }
  }
</script>

<select {id} value={language()} onchange={change} aria-label={labelled ? undefined : t('common.language')}>
  {#each LANGS as l (l.id)}<option value={l.id}>{l.name}</option>{/each}
</select>
