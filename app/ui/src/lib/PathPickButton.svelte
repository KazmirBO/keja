<script lang="ts">
  import { api, type PickKind } from './api';
  import Icon from './Icon.svelte';
  import { t } from './i18n/index.svelte';
  import { notify } from './store.svelte';

  // Button next to a path field: opens the system picker (backend, `pick_path`) and hands back the
  // picked path. The field stays an ordinary text field; the picker reads and writes nothing.
  let { kind, title, current, onpick, disabled = false }: {
    kind: PickKind;
    /** Title of the picker (usually the field label). */
    title: string;
    /** Current contents of the field: the picker starts from it. */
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

<style>
  button { transition: background var(--dur-fast) var(--ease-out), transform var(--dur-fast) var(--ease-out); }
  button:active:not(:disabled) { transform: scale(0.94); }
</style>
