<script lang="ts">
  // Choice of the interface language. It works right away and saves the choice in the configuration
  // of this computer, also with the file locked (it is on the unlock screen and in Settings).
  import { api } from './api';
  import { LANGS, language, setLanguage, t } from './i18n/index.svelte';
  import { notify } from './store.svelte';

  let { id, labelled = false }: {
    id: string;
    /** The field has its own `<label for>` label; without it `aria-label` gives the name. */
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
