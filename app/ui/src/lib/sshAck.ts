/**
 * Counter of SSH output acknowledgements (backend flow control). A visible document acknowledges bytes
 * only after the terminal has processed them (`done`), at least `threshold` at a time. A hidden
 * document throttles timers, so the xterm callback could arrive with a huge delay and the backend would
 * pause the whole connection: bytes are then acknowledged right after being received, but only up to
 * `HIDDEN_BACKLOG` still waiting in the terminal. Beyond that they wait for `done` as usual, because
 * xterm throws output away above 50 MB of backlog. Every byte is counted exactly once, also when
 * visibility changes while a chunk is being processed.
 */
export interface Acker {
  /** Registers a received chunk; returns `done` to call after it is processed. */
  receive(len: number): () => void;
  /** The document was hidden: chunks waiting to be processed count as acknowledged (up to the
   *  limit). */
  hide(): void;
  /** The session identifier is known now, so acknowledgements can be sent (before that the bytes
   *  wait). */
  ready(): void;
}

/** Bytes a hidden document may acknowledge before the terminal processes them. */
export const HIDDEN_BACKLOG = 8 * 1024 * 1024;

export function createAcker(
  send: (bytes: number) => void, hidden: () => boolean, threshold: number, backlog = HIDDEN_BACKLOG,
): Acker {
  let isReady = false;
  let counted = 0;
  /** Bytes acknowledged ahead of the terminal. */
  let ahead = 0;
  const pending = new Set<{ len: number; early: boolean }>();
  const flush = () => {
    if (!isReady || counted === 0 || (!hidden() && counted < threshold)) return;
    const bytes = counted;
    counted = 0;
    send(bytes);
  };
  const early = (chunk: { len: number; early: boolean }) => {
    if (chunk.early || ahead + chunk.len > backlog) return;
    chunk.early = true;
    ahead += chunk.len;
    counted += chunk.len;
  };
  return {
    receive(len) {
      const chunk = { len, early: false };
      pending.add(chunk);
      if (hidden()) {
        early(chunk);
        flush();
      }
      return () => {
        if (!pending.delete(chunk)) return;
        if (chunk.early) ahead -= len;
        else counted += len;
        // Room for the chunks that did not fit before.
        if (hidden()) for (const c of pending) early(c);
        flush();
      };
    },
    hide() {
      for (const c of pending) early(c);
      flush();
    },
    ready() {
      isReady = true;
      flush();
    },
  };
}
