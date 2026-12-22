<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from './api';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { dateLocale, t } from './i18n/index.svelte';
  import { knownNames, redact } from './redact';
  import { notify, ui } from './store.svelte';

  let { onclose }: { onclose: () => void } = $props();
  let lines = $state<string[]>([]);

  const load = () => api.getDiagnostics().then((l) => (lines = l)).catch((e) => notify(String(e), true));
  onMount(() => void load());

  /** An entry has the form "<epoch seconds> <text>". */
  function format(line: string) {
    const i = line.indexOf(' ');
    const secs = Number(line.slice(0, i));
    const text = line.slice(i + 1);
    return `${Number.isFinite(secs) ? new Date(secs * 1000).toLocaleTimeString(dateLocale()) : '--:--:--'}  ${text}`;
  }
  const text = $derived(lines.map(format).join('\n'));
  async function copy(report: boolean) {
    try {
      await navigator.clipboard.writeText(report ? redact(text, knownNames(ui.doc)) : text);
      notify(t(report ? 'shell.diag.copied_report' : 'shell.diag.copied'));
    } catch {
      notify(t('shell.diag.copy_failed'), true);
    }
  }
  async function clear() {
    try {
      await api.clearDiagnostics();
      lines = [];
    } catch (e) {
      notify(String(e), true);
    }
  }
</script>

<Modal title={t('shell.diag.title')} {onclose} width={760}>
  <p class="muted note"><Icon name="shield-check" size={14} /> {t('shell.diag.note')}</p>
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <pre class="mono log" tabindex="0" aria-label={t('shell.diag.entries')}>{text || t('shell.diag.empty')}</pre>
  {#snippet footer()}
    <button class="btn" onclick={load}><Icon name="refresh" /> {t('shell.diag.refresh')}</button>
    <button class="btn" onclick={() => copy(false)} disabled={!lines.length}><Icon name="copy" /> {t('common.copy')}</button>
    <button class="btn" onclick={() => copy(true)} disabled={!lines.length}><Icon name="copy" /> {t('shell.diag.copy_report')}</button>
    <button class="btn" onclick={clear} disabled={!lines.length}><Icon name="trash" /> {t('shell.clear')}</button>
    <button class="btn primary" onclick={onclose}>{t('common.close')}</button>
  {/snippet}
</Modal>

<style>
  .note { font-size: 12px; margin: 0 0 12px; display: flex; gap: 6px; align-items: flex-start; }
  .note :global(svg) { flex: none; margin-top: 1px; }
  .log { margin: 0; height: 320px; overflow: auto; background: var(--terminal); border: 1px solid var(--border); border-radius: var(--radius-control); padding: 10px; white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
