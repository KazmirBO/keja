/**
 * Counter of SSH output acknowledgements (backend flow control). A visible document acknowledges bytes
 * only after the terminal has processed them (`done`), at least `threshold` at a time. A hidden
 * document throttles timers, so the xterm callback could arrive with a huge delay and the backend would
 * pause the whole connection: bytes are then acknowledged right after being received. Every byte is
 * counted exactly once, also when visibility changes while a chunk is being processed.
 */
export interface Acker {
  /** Registers a received chunk; returns `done` to call after it is processed. */
  receive(len: number): () => void;
  /** The document was hidden: chunks waiting to be processed count as acknowledged. */
  hide(): void;
  /** The session identifier is known now, so acknowledgements can be sent (before that the bytes
   *  wait). */
  ready(): void;
}

export function createAcker(send: (bytes: number) => void, hidden: () => boolean, threshold: number): Acker {
  let isReady = false;
  let counted = 0;
  const pending = new Set<{ len: number }>();
  const flush = () => {
    if (!isReady || counted === 0 || (!hidden() && counted < threshold)) return;
    const bytes = counted;
    counted = 0;
    send(bytes);
  };
  return {
    receive(len) {
      if (hidden()) {
        counted += len;
        flush();
        return () => {};
      }
      const chunk = { len };
      pending.add(chunk);
      return () => {
        if (!pending.delete(chunk)) return;
        counted += len;
        flush();
      };
    },
    hide() {
      for (const c of pending) counted += c.len;
      pending.clear();
      flush();
    },
    ready() {
      isReady = true;
      flush();
    },
  };
}
