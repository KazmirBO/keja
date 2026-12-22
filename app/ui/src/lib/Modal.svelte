<script lang="ts" module>
  /** Open modal windows, the top one last. */
  const stack: symbol[] = [];
</script>

<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import Self from './Modal.svelte';
  import { initialFocusIndex } from './focus';
  import { t } from './i18n/index.svelte';

  let {
    title, onclose, children, footer, width = 520, dismissible = true, height, flush = false, focus = 'field', guard,
  }: {
    title: string; onclose: () => void; children: Snippet; footer?: Snippet;
    width?: number; dismissible?: boolean;
    /** Fixed height of the window (px, at most 92vh). */
    height?: number;
    /** Content without padding and without scrolling (the parent manages the layout). */
    flush?: boolean;
    /** What gets focus after opening. `window`: a window that opened by itself while the user may be
     *  typing somewhere else, so that the rest of what they type goes nowhere; Tab goes to the first
     *  field. */
    focus?: 'field' | 'window';
    /** Text of the question before the window closes without saving, or `null` when nothing would be
     *  lost. */
    guard?: () => string | null;
  } = $props();

  let dialog: HTMLDivElement;
  let previous: Element | null = null;

  $effect(() => {
    previous = document.activeElement;
    // Disabled elements (e.g. the primary button of the trust window for the first 500 ms) are
    // skipped; without an active candidate the window itself gets focus, so that Escape and Tab
    // work right away.
    const found = [...dialog.querySelectorAll<HTMLElement>('input:not([type=hidden]), select, textarea, button.primary')]
      .filter((el) => el.tabIndex >= 0 && !el.closest('[hidden]'));
    const i = focus === 'window' ? null : initialFocusIndex(found.map((el) => ({ disabled: (el as HTMLButtonElement).disabled })));
    (i === null ? dialog : found[i]).focus();
    return () => {
      // Focus returns only when nobody else took it over (e.g. the terminal after the connection is
      // made).
      const a = document.activeElement;
      if (!a || a === document.body) (previous as HTMLElement | null)?.focus?.();
    };
  });

  /** Text of the question before dropping what the window holds, or `null` when it closes at once. */
  let asking = $state<string | null>(null);

  /** Closing with Escape, the cross or the background; a window with unsaved contents asks first. */
  export function requestClose() {
    const question = guard?.() ?? null;
    if (question === null) onclose();
    else asking = question;
  }

  /** A window with fields does not close on a missed click next to it. */
  function backdrop(e: MouseEvent) {
    if (e.target !== e.currentTarget || !dismissible) return;
    if (!dialog.querySelector('input:not([type=hidden]), select, textarea')) requestClose();
  }

  // Keys are taken from the whole window, because focus may be nowhere (the focused element has just
  // been removed). Only the top modal window reacts: one opened above another stands after it here.
  const me = Symbol('modal');
  $effect(() => {
    stack.push(me);
    return () => void stack.splice(stack.indexOf(me), 1);
  });

  function keydown(e: KeyboardEvent) {
    if (stack[stack.length - 1] !== me || e.defaultPrevented) return;
    if (e.key === 'Escape' && dismissible) {
      e.preventDefault();
      requestClose();
    } else if (e.key === 'Tab') {
      // Focus trap inside the window. We skip disabled elements, hidden panels and elements outside
      // the Tab order (tabindex < 0).
      const items = [...dialog.querySelectorAll<HTMLElement>('button, input, select, textarea, [tabindex="0"]')].filter(
        (el) => !el.hasAttribute('disabled') && el.tabIndex >= 0 && !el.closest('[hidden]'),
      );
      if (!items.length) return;
      const first = items[0], last = items[items.length - 1];
      // Focus on the window itself (e.g. with the primary button disabled) or lost: Tab goes to the
      // first field, and without one to the first element, Shift+Tab to the last, instead of leaving
      // the window.
      const field = items.find((el) => el.matches('input, select, textarea'));
      const at = document.activeElement;
      if (at === dialog || !dialog.contains(at)) { e.preventDefault(); (e.shiftKey ? last : (field ?? first)).focus(); }
      else if (e.shiftKey && at === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && at === last) { e.preventDefault(); first.focus(); }
    }
  }
</script>

<svelte:window onkeydown={keydown} />

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="backdrop" onmousedown={backdrop}>
  <div class="dialog" role="dialog" aria-modal="true" aria-label={title} tabindex="-1" bind:this={dialog} style="width:min({width}px, 94vw){height ? `;height:min(${height}px, 92vh)` : ''}">
    <header>
      <h2>{title}</h2>
      {#if dismissible}
        <button class="icon-btn" aria-label={t('common.close')} onclick={requestClose}><Icon name="close" /></button>
      {/if}
    </header>
    <div class="body" class:flush>{@render children()}</div>
    {#if footer}<footer>{@render footer()}</footer>{/if}
  </div>
</div>

{#if asking !== null}
  <Self title={t('common.discard_title')} onclose={() => (asking = null)} width={440}>
    <p class="question">{asking}</p>
    {#snippet footer()}
      <button class="btn primary" type="button" onclick={() => (asking = null)}>{t('common.go_back')}</button>
      <button class="btn danger" type="button" onclick={() => { asking = null; onclose(); }}>{t('common.discard')}</button>
    {/snippet}
  </Self>
{/if}

<style>
  .backdrop { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.55); display: flex; align-items: center; justify-content: center; z-index: 50; animation: backdrop-in var(--dur) var(--ease-out); }
  /* Enter only and without a fill: a lingering transform would make the dialog the containing
     block of nested position:fixed windows and menus. */
  .dialog { background: var(--panel); border: 1px solid var(--border-strong); border-radius: var(--radius-window); box-shadow: var(--shadow-float); max-height: 92vh; display: flex; flex-direction: column; animation: dialog-in var(--dur) var(--ease-out); }
  @keyframes backdrop-in { from { opacity: 0; } }
  @keyframes dialog-in { from { opacity: 0; transform: translateY(8px) scale(0.98); } }
  .question { margin: 0; overflow-wrap: anywhere; }
  header { display: flex; align-items: center; justify-content: space-between; padding: 14px 24px; border-bottom: 1px solid var(--border); }
  h2 { margin: 0; font-size: 16px; font-weight: 600; }
  .body { padding: 20px 24px; overflow: auto; }
  .body.flush { padding: 0; overflow: hidden; display: flex; flex-direction: column; flex: 1; min-height: 0; }
  footer { padding: 14px 24px; border-top: 1px solid var(--border); display: flex; align-items: center; justify-content: flex-end; gap: 8px; }
</style>
