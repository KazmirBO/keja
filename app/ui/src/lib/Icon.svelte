<script lang="ts">
  import { iconPaths } from './icons.generated';
  let { name, size = 16 }: { name: string; size?: number } = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width="1.75"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
>
  {@html iconPaths[name] ?? ''}
</svg>

<style>
  /* Next to a text that wraps, a flex row would squeeze the icon to a dot. */
  svg { flex: none; }
</style>
