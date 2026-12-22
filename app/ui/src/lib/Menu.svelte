<script lang="ts">
  import { onMount, type Snippet } from 'svelte';
  import { returnFocus } from './focus';
  import { tabKeyTarget } from './tabNav';

  // Context menu at a point of the window (hosts tree, session tabs, files panel). It takes focus
  // when it opens and gives it back when it closes, so it works from the keyboard: arrows, Home and
  // End walk through the items, Enter chooses, Escape and Tab close. A click anywhere closes it too.
  let { x, y, label, onclose, children }: {
    x: number;
    y: number;
    label?: string;
    onclose: () => void;
    children: Snippet;
  } = $props();

  let menu: HTMLDivElement;
  let previous: HTMLElement | null = null;
  // svelte-ignore state_referenced_locally
  let at = $state({ x, y });

  const items = () => [...menu.querySelectorAll<HTMLButtonElement>('[role^="menuitem"]')].filter((b) => !b.disabled);

  onMount(() => {
    previous = document.activeElement as HTMLElement | null;
    // The whole menu stays inside the window; its size is known only now.
    at = {
      x: Math.max(0, Math.min(x, innerWidth - menu.offsetWidth - 8)),
      y: Math.max(0, Math.min(y, innerHeight - menu.offsetHeight - 8)),
    };
    const checked = items().find((b) => b.getAttribute('aria-checked') === 'true');
    (checked ?? items()[0] ?? menu).focus({ preventScroll: true });
    return () => {
      const a = document.activeElement;
      if (!a || a === document.body || menu.contains(a)) returnFocus(previous);
    };
  });

  function key(e: KeyboardEvent) {
    if (e.key === 'Escape' || e.key === 'Tab') {
      e.preventDefault();
      e.stopPropagation();
      onclose();
      return;
    }
    const list = items();
    const i = list.indexOf(document.activeElement as HTMLButtonElement);
    const to = tabKeyTarget(e.key, i, list.length, 'vertical');
    if (to !== null) {
      e.preventDefault();
      e.stopPropagation();
      list[i < 0 && e.key === 'ArrowUp' ? list.length - 1 : to].focus();
    } else if (e.ctrlKey || e.altKey || e.metaKey) {
      // An application shortcut: the menu gives way to what it opens.
      onclose();
    }
  }

  /** The context menu key also sends this event, to the item that already has focus. */
  function outside(e: MouseEvent) {
    if (e.target instanceof Node && menu.contains(e.target)) e.preventDefault();
    else onclose();
  }

  /** Focus goes back before the chosen item acts, so that a window it opens (or a session that takes
   *  focus) starts from the place where the menu was opened. */
  function choose(e: MouseEvent) {
    if (e.target instanceof Element && e.target.closest('[role^="menuitem"]:not(:disabled)')) returnFocus(previous);
  }
</script>

<!-- The right button anywhere closes the menu (capture phase) before another element opens its own. -->
<svelte:window onkeydowncapture={key} onclick={onclose} oncontextmenucapture={outside} onblur={onclose} />

<!-- svelte-ignore a11y_click_events_have_key_events -->
<div class="menu" role="menu" aria-label={label} tabindex="-1" bind:this={menu} style="left:{at.x}px; top:{at.y}px" onclickcapture={choose}>
  {@render children()}
</div>
