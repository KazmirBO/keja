<script lang="ts">
  import { tick } from 'svelte';
  import type { Forward, ForwardKind } from './api';
  import Icon from './Icon.svelte';
  import { t } from './i18n/index.svelte';
  import { forwardWarning, MAX_FORWARDS, newForward } from './forwards';

  let { forwards = $bindable() }: { forwards: Forward[] } = $props();

  const KINDS: ForwardKind[] = ['local', 'remote', 'dynamic'];
  function kindLabel(k: ForwardKind): string {
    if (k === 'local') return t('hosts.forwards.kind_local');
    if (k === 'remote') return t('hosts.forwards.kind_remote');
    return t('hosts.forwards.kind_dynamic');
  }

  function add() {
    forwards = [...forwards, newForward()];
  }
  let addBtn = $state<HTMLButtonElement>();
  function remove(i: number) {
    forwards = forwards.filter((_, j) => j !== i);
    // Focus stays in the list: on the next forward's button, or on the one that adds.
    void tick().then(() => (document.getElementById(`fwd-remove-${Math.min(i, forwards.length - 1)}`) ?? addBtn)?.focus());
  }
  /** A changed kind keeps the listening side and fills in what the new kind needs. */
  function setKind(i: number, kind: ForwardKind) {
    const f = forwards[i];
    const fresh = newForward(kind);
    forwards[i] = {
      ...f, kind,
      port: f.port || fresh.port,
      host: kind === 'dynamic' ? '' : f.host || fresh.host,
      host_port: kind === 'dynamic' ? 0 : f.host_port ?? 0,
    };
  }
  /** Number inputs give `null` when empty; the backend expects 0 there and reports it. */
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
</script>

<p class="muted intro">{t('hosts.forwards.intro')}</p>
{#if forwards.length === 0}
  <p class="muted">{t('hosts.forwards.empty')}</p>
{/if}
{#each forwards as f, i (i)}
  <fieldset class="fwd" class:off={!f.enabled}>
    <legend>{t('hosts.forwards.number', { n: i + 1 })}</legend>
    <div class="row">
      <div class="field kind">
        <label for="fwd-kind-{i}">{t('hosts.forwards.kind')}</label>
        <select id="fwd-kind-{i}" value={f.kind} onchange={(e) => setKind(i, e.currentTarget.value as ForwardKind)}>
          {#each KINDS as k (k)}<option value={k}>{kindLabel(k)}</option>{/each}
        </select>
      </div>
      <div class="field grow">
        <label for="fwd-bind-{i}">{t('hosts.forwards.bind')}</label>
        <input id="fwd-bind-{i}" type="text" spellcheck="false" autocomplete="off" bind:value={f.bind}
          title={f.kind === 'remote' ? t('hosts.forwards.bind_remote') : t('hosts.forwards.bind_local')} />
      </div>
      <div class="field port">
        <label for="fwd-port-{i}">{t('hosts.forwards.port')}</label>
        <input id="fwd-port-{i}" type="number" min="1" max="65535" value={f.port || ''}
          oninput={(e) => (f.port = num(e.currentTarget.valueAsNumber))} />
      </div>
    </div>
    {#if f.kind !== 'dynamic'}
      <div class="row">
        <div class="field grow">
          <label for="fwd-host-{i}">{t('hosts.forwards.target')}</label>
          <input id="fwd-host-{i}" type="text" spellcheck="false" autocomplete="off" bind:value={f.host} />
        </div>
        <div class="field port">
          <label for="fwd-hport-{i}">{t('hosts.forwards.target_port')}</label>
          <input id="fwd-hport-{i}" type="number" min="1" max="65535" value={f.host_port || ''}
            oninput={(e) => (f.host_port = num(e.currentTarget.valueAsNumber))} />
        </div>
      </div>
    {/if}
    {#if forwardWarning(f)}<p class="open"><Icon name="alert" size={12} /> {forwardWarning(f)}</p>{/if}
    <div class="foot">
      <label class="check"><input type="checkbox" bind:checked={f.enabled} /> {t('hosts.forwards.enabled')}</label>
      <button id="fwd-remove-{i}" class="icon-btn" type="button" aria-label={t('hosts.forwards.remove', { n: i + 1 })} title={t('hosts.forwards.remove', { n: i + 1 })} onclick={() => remove(i)}>
        <Icon name="trash" size={14} />
      </button>
    </div>
  </fieldset>
{/each}
<button bind:this={addBtn} class="btn compact" type="button" onclick={add} disabled={forwards.length >= MAX_FORWARDS}>
  <Icon name="plus" size={14} /> {t('hosts.forwards.add')}
</button>
{#if forwards.length >= MAX_FORWARDS}<span class="muted limit">{t('hosts.forwards.limit', { n: MAX_FORWARDS })}</span>{/if}

<style>
  .intro { font-size: 12px; margin: 0 0 14px; }
  .open { font-size: 12px; margin: 0 0 8px; }
  .fwd { border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px 0; margin: 0 0 12px; }
  .fwd.off { border-style: dashed; }
  .fwd.off .row { opacity: 0.6; }
  legend { font-size: 12px; padding: 0 4px; color: var(--text-muted); }
  .row { display: flex; gap: 10px; }
  .row .field { margin-bottom: 10px; }
  .kind { flex: 0 0 140px; }
  .grow { flex: 1; min-width: 0; }
  .port { flex: 0 0 96px; }
  .foot { display: flex; justify-content: space-between; align-items: center; }
  .foot { padding-bottom: 8px; }
  .foot .check { margin: 0; align-items: center; }
  .foot .check input { margin: 0; }
  .limit { font-size: 12px; margin-left: 8px; }
</style>
