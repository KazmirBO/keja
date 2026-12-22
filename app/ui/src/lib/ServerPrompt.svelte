<script lang="ts">
  import { untrack } from 'svelte';
  import { api, type ServerPromptRequest } from './api';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import { notify } from './store.svelte';
  import { fieldLabel, serverLines } from './serverText';
  import { pieces, t } from './i18n/index.svelte';

  // Question from the SSH server at login (keyboard-interactive), e.g. for a one-time code. The
  // window is created anew for every question (`{#key}` in `App.svelte`), so answers do not carry
  // over from one question to the next.
  let { request, focus, ondone }: {
    request: ServerPromptRequest;
    /** Where focus goes: to the window when the user may be typing something else (`App.svelte`). */
    focus: 'field' | 'window';
    ondone: () => void;
  } = $props();
  let answers = $state(untrack(() => request.fields.map(() => '')));
  const many = $derived(request.fields.length > 1);
  const notes = $derived([...serverLines(request.name), ...serverLines(request.instructions)]);

  // The server chooses the moment of the question, so for a moment after showing the window takes no
  // answer and does not close: a key pressed for another window must not decide here.
  let ready = $state(false);
  $effect(() => {
    const timer = setTimeout(() => (ready = true), 500);
    return () => clearTimeout(timer);
  });

  // The answer goes once: a second click or Escape during the call must not take off the next
  // question.
  let answering = false;
  async function answer(values: string[] | null) {
    if (answering || !ready) return;
    answering = true;
    try {
      await api.answerSshPrompt(request.id, values);
    } catch (e) {
      if (values) notify(String(e), true);
    }
    ondone();
  }
</script>

<Modal title={t('shell.prompt.title')} onclose={() => answer(null)} width={480} {focus}>
  <form id="server-prompt" onsubmit={(e) => { e.preventDefault(); void answer($state.snapshot(answers)); }}>
    <div class="head">
      <Icon name="key" size={28} />
      <p>
        {#each pieces(t('shell.prompt.text')) as part}{#if part === '{addr}'}<b>{request.host}:{request.port}</b>{:else if part === '{user}'}<b>{request.username}</b>{:else}{part}{/if}{/each}
      </p>
    </div>
    <!-- Everything the server wrote, also its questions, stands in one signed frame: plain text that
         cannot pass for a message or a field name of the program. -->
    <section class="server" aria-labelledby="sp-from">
      <h3 id="sp-from">{t('shell.prompt.from_server')}</h3>
      {#each notes as line}<p>{line}</p>{/each}
      {#each request.fields as field, i}
        <p id="sp-q-{i}" class="ask">{#if many}{i + 1}. {/if}{fieldLabel(field.prompt, t('shell.prompt.no_text'))}</p>
      {/each}
    </section>
    {#each request.fields as field, i}
      <div class="field">
        <label for="sp-{i}">{many ? t('shell.prompt.answer_n', { n: i + 1 }) : t('shell.prompt.answer')}</label>
        <input id="sp-{i}" aria-describedby="sp-q-{i}" type={field.echo ? 'text' : 'password'} bind:value={answers[i]} autocomplete="off" spellcheck="false" />
      </div>
    {/each}
    <p class="muted note">{t('shell.prompt.note')}</p>
  </form>
  {#snippet footer()}
    <button class="btn" type="button" onclick={() => answer(null)}>{t('common.cancel')}</button>
    <button class="btn primary" type="submit" form="server-prompt" disabled={!ready}>{t('shell.prompt.send')}</button>
  {/snippet}
</Modal>

<style>
  form { animation: sp-fade var(--dur) var(--ease-out); }
  .server, .field { animation: sp-fade var(--dur-slow) var(--ease-out) backwards; }
  @keyframes sp-fade { from { opacity: 0; } }
  .head { display: flex; gap: 16px; align-items: flex-start; }
  .head p { margin: 0 0 16px; }
  .server { margin: 0 0 16px; padding: 8px 12px; border: 1px dashed var(--border-control); border-radius: var(--radius-control); font-size: 13px; overflow-wrap: anywhere; }
  .server h3 { margin: 0 0 6px; font-size: 11px; font-weight: 600; color: var(--text-muted); }
  .server p { margin: 0; }
  .server .ask { font-weight: 500; }
  .server p + p { margin-top: 4px; }
  label { overflow-wrap: anywhere; }
  .note { margin: 0; font-size: 12px; }
</style>
