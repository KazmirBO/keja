<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from '../Icon.svelte';
  import { t } from '../i18n/index.svelte';
  import { changeText } from '../syncDiff';
  import { choicesFor, conflictTitle, editsText, keyId, planSummary, type MergeKey, type MergePick, type MergePlan } from '../syncMerge';

  let { plan, busy, picks = $bindable(), onapply, oncancel }: {
    plan: MergePlan;
    /** Chosen versions by `keyId`, kept by the panel. */
    picks: Record<string, MergePick>;
    busy: boolean;
    onapply: (choices: { key: MergeKey; pick: MergePick }[]) => void;
    oncancel: () => void;
  } = $props();

  // The button that opened the section is gone: without this the focus would be nowhere.
  let section: HTMLElement;
  onMount(() => section.focus());

  const conflicts = $derived(plan.plan.conflicts);
  const choices = $derived(choicesFor(conflicts, picks));
  const summary = $derived(planSummary(plan.plan));
</script>

<section class="merge" bind:this={section} tabindex="-1" aria-label={t('data.merge.label')}>
  <p class="note">{t(plan.common ? 'data.merge.intro' : 'data.merge.intro_no_common')}</p>
  {#each summary as line (line)}<p class="note">{line}</p>{/each}
  {#if conflicts.length}
    <ul class="list">
      {#each conflicts as c (keyId(c.key))}
        {@const id = keyId(c.key)}
        <li>
          <div class="row-head">
            {#if c.item && c.key.kind === 'host'}
              <span class="badge {c.item.protocol}">{c.item.protocol?.toUpperCase()}</span>
            {:else if c.item}
              <Icon name="folder" size={14} />
            {:else}
              <Icon name={c.key.kind === 'trusted' || c.key.kind === 'mfa' ? 'shield' : 'sliders'} size={14} />
            {/if}
            <span class="name">{conflictTitle(c)}</span>
            {#if c.item?.address}<span class="muted mono">{c.item.address}</span>{/if}
            {#if c.item}<span class="muted where">{c.item.path || t('data.diff.top_level')}</span>{/if}
          </div>
          <p class="edits">{editsText(c)}</p>
          {#if c.item?.changes.length}
            <ul class="changes">
              {#each c.item.changes as ch, i (i)}<li>{changeText(ch)}</li>{/each}
            </ul>
          {/if}
          <div class="picks" role="radiogroup" aria-label={conflictTitle(c)}>
            <label><input type="radio" name="pick-{id}" value="local" bind:group={picks[id]} disabled={busy} /> {t('data.merge.pick_local')}</label>
            <label><input type="radio" name="pick-{id}" value="remote" bind:group={picks[id]} disabled={busy} /> {t('data.merge.pick_remote')}</label>
          </div>
        </li>
      {/each}
    </ul>
  {/if}
  <div class="actions">
    <button type="button" class="btn primary" disabled={busy || !choices} onclick={() => choices && onapply(choices)}><Icon name="sync" /> {t('data.merge.apply')}</button>
    <button type="button" class="btn" disabled={busy} onclick={oncancel}>{t('common.cancel')}</button>
  </div>
</section>

<style>
  .merge { border: 1px solid var(--border); border-radius: var(--radius-control); padding: 12px; margin-bottom: 12px; min-width: 0; animation: fade-in var(--dur) var(--ease-out); }
  .merge:focus { outline: none; }
  .note { font-size: 12px; color: var(--text-muted); margin: 0 0 8px; }
  .list { list-style: none; margin: 0 0 12px; padding: 4px 0; max-height: 300px; overflow-y: auto; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); }
  .list > li { padding: 6px 0; font-size: 13px; min-width: 0; }
  .list > li + li { border-top: 1px solid var(--border); }
  .row-head { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; min-width: 0; }
  .row-head .name { font-weight: 600; overflow-wrap: anywhere; }
  .row-head .mono { font-size: 12px; overflow-wrap: anywhere; }
  .row-head .where { font-size: 12px; margin-left: auto; overflow-wrap: anywhere; }
  .edits { font-size: 12px; margin: 2px 0 0 22px; }
  .changes { list-style: none; margin: 2px 0 0 22px; padding: 0; }
  .changes li { font-size: 12px; color: var(--text-muted); padding: 1px 0; overflow-wrap: anywhere; }
  .changes li::before { content: '- '; }
  .picks { display: flex; gap: 16px; margin: 6px 0 0 22px; font-size: 13px; }
  .picks label { display: flex; gap: 6px; align-items: center; cursor: pointer; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; }
  @keyframes fade-in { from { opacity: 0; } }
</style>
