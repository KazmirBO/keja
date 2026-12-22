<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type TrustedKey } from './api';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { t, tn } from './i18n/index.svelte';
  import { notify, refresh } from './store.svelte';
  import { filterKeys, keepSelected, keyId } from './trustedKeys';

  // List of trusted SSH host keys and RDP certificates with removal ("Trusted keys" board). There
  // is no date added, because the hosts file does not store it.
  let { onclose }: { onclose: () => void } = $props();
  let keys = $state<TrustedKey[] | null>(null);
  let selected = $state(new Set<string>());
  let query = $state('');
  let error = $state('');
  let busy = $state(false);
  const shown = $derived(filterKeys(keys ?? [], query));
  const chosen = $derived((keys ?? []).filter((k) => selected.has(keyId(k))));
  const allShown = $derived(shown.length > 0 && shown.every((k) => selected.has(keyId(k))));

  async function load() {
    keys = await api.listTrustedKeys();
    selected = keepSelected(selected, keys);
  }

  onMount(() => {
    load().catch((e) => (error = String(e)));
  });

  function toggle(k: TrustedKey) {
    const next = new Set(selected);
    const id = keyId(k);
    if (!next.delete(id)) next.add(id);
    selected = next;
  }

  function toggleAll() {
    const next = new Set(selected);
    for (const k of shown) {
      if (allShown) next.delete(keyId(k));
      else next.add(keyId(k));
    }
    selected = next;
  }

  async function remove() {
    if (!chosen.length || busy) return;
    busy = true;
    error = '';
    try {
      const removed = await api.removeTrustedKeys($state.snapshot(chosen));
      await load();
      await refresh();
      notify(tn('shell.trusted.removed', removed));
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title={t('shell.trusted.title')} {onclose} width={720}>
  <p class="muted note">{t('shell.trusted.note')}</p>
  {#if keys === null}
    {#if !error}<p class="muted">{t('shell.trusted.loading')}</p>{/if}
  {:else if keys.length === 0}
    <div class="empty muted"><Icon name="shield" size={28} /><p>{t('shell.trusted.empty')}</p></div>
  {:else}
    <div class="bar">
      <input type="text" bind:value={query} placeholder={t('shell.trusted.search')} aria-label={t('shell.trusted.search')} spellcheck="false" autocomplete="off" />
      <button class="btn compact danger" type="button" disabled={!chosen.length || busy} onclick={remove}><Icon name="trash" size={14} /> {t('shell.trusted.remove')}</button>
    </div>
    <div class="list">
      <table>
        <thead>
          <tr>
            <th class="pick"><input type="checkbox" checked={allShown} disabled={!shown.length} onchange={toggleAll} aria-label={t('shell.trusted.select_all')} /></th>
            <th>{t('shell.trusted.host')}</th>
            <th>{t('shell.trusted.kind')}</th>
            <th>{t('shell.trusted.fingerprint')}</th>
          </tr>
        </thead>
        <tbody>
          {#each shown as k (keyId(k))}
            <tr class:on={selected.has(keyId(k))}>
              <td class="pick"><input type="checkbox" checked={selected.has(keyId(k))} onchange={() => toggle(k)} aria-label={t('shell.trusted.select', { addr: `${k.host}:${k.port}` })} /></td>
              <td class="host">{k.host}:{k.port}{#if k.via}<div class="muted">{t('shell.trusted.via', { via: k.via })}</div>{/if}</td>
              <td class="kind"><span class="badge {k.protocol}">{k.protocol.toUpperCase()}</span> {#if k.protocol !== 'vnc'}<span class="mono">{k.algorithm}</span>{/if}</td>
              {#if k.protocol === 'vnc'}<td class="muted">{t('shell.trusted.vnc_address')}</td>{:else}<td class="mono fp">{k.fingerprint}</td>{/if}
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !shown.length}<p class="muted none">{t('shell.trusted.no_match')}</p>{/if}
    </div>
  {/if}
  {#if error}<p class="error" role="alert"><Icon name="alert" size={14} /> {error}</p>{/if}
  {#snippet footer()}
    {#if keys?.length}<span class="count muted">{tn('shell.trusted.count', keys.length)}{chosen.length ? `, ${tn('shell.trusted.selected', chosen.length)}` : ''}</span>{/if}
    <button class="btn" type="button" onclick={onclose}>{t('common.close')}</button>
  {/snippet}
</Modal>

<style>
  @keyframes fade-in { from { opacity: 0; } }
  tbody tr { animation: fade-in var(--dur) var(--ease-out); }
  td { transition: background var(--dur-fast) var(--ease-out); }
  .error { animation: fade-in var(--dur) var(--ease-out); }
  .note { margin: 0 0 12px; font-size: 13px; }
  .empty { display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 24px 0; }
  .empty p { margin: 0; }
  .bar { display: flex; gap: 8px; align-items: center; margin-bottom: 8px; }
  .bar input { height: 28px; font-size: 13px; }
  .bar .btn { flex: none; display: inline-flex; align-items: center; gap: 6px; }
  .list { max-height: min(50vh, 420px); overflow: auto; border: 1px solid var(--border); border-radius: var(--radius-control); }
  /* `separate`: with `collapse` the border of the sticky header drifts apart while scrolling. */
  table { width: 100%; border-collapse: separate; border-spacing: 0; font-size: 13px; }
  th { position: sticky; top: 0; background: var(--panel); text-align: left; font-weight: 600; color: var(--text-muted); border-bottom: 1px solid var(--border); }
  th, td { padding: 6px 10px; vertical-align: top; }
  tbody tr + tr td { border-top: 1px solid var(--border); }
  /* A selected row is set apart by the background, not by color. */
  tr.on td { background: var(--hover); }
  .pick { width: 28px; padding-right: 0; }
  .host { overflow-wrap: anywhere; min-width: 210px; }
  .kind { white-space: nowrap; }
  .fp { overflow-wrap: anywhere; font-size: 12px; }
  .none { margin: 0; padding: 12px; font-size: 13px; }
  .error { display: flex; gap: 6px; align-items: center; margin: 12px 0 0; font-size: 13px; }
  .count { margin-right: auto; font-size: 13px; }
</style>
