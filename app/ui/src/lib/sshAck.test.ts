import { describe, expect, it } from 'vitest';
import { createAcker } from './sshAck';

function setup(threshold = 100) {
  const sent: number[] = [];
  const state = { hidden: false };
  const acker = createAcker((n) => sent.push(n), () => state.hidden, threshold);
  const total = () => sent.reduce((a, b) => a + b, 0);
  return { sent, state, acker, total };
}

describe('createAcker', () => {
  it('a visible document acknowledges after processing and only from the threshold', () => {
    const { sent, acker } = setup();
    acker.ready();
    const d1 = acker.receive(60);
    expect(sent).toEqual([]);
    d1();
    expect(sent).toEqual([]);
    const d2 = acker.receive(60);
    d2();
    expect(sent).toEqual([120]);
  });
  it('a hidden document acknowledges right away, and a late callback does not count bytes twice', () => {
    const { sent, state, acker, total } = setup();
    acker.ready();
    state.hidden = true;
    const done = acker.receive(10);
    expect(sent).toEqual([10]);
    done();
    done();
    expect(total()).toBe(10);
  });
  it('hiding during processing acknowledges the waiting chunks once', () => {
    const { sent, state, acker, total } = setup();
    acker.ready();
    const d1 = acker.receive(30);
    const d2 = acker.receive(40);
    d1();
    state.hidden = true;
    acker.hide();
    expect(total()).toBe(70);
    d2();
    d1();
    expect(total()).toBe(70);
    expect(sent.length).toBeLessThanOrEqual(2);
  });
  it('data from before the identifier is known waits for ready', () => {
    const { sent, state, acker } = setup();
    state.hidden = true;
    acker.receive(5);
    acker.receive(6);
    expect(sent).toEqual([]);
    acker.ready();
    expect(sent).toEqual([11]);
  });
  it('a hidden document acknowledges ahead only up to the backlog limit', () => {
    const sent: number[] = [];
    const acker = createAcker((n) => sent.push(n), () => true, 100, 50);
    acker.ready();
    const d1 = acker.receive(40);
    const d2 = acker.receive(20);
    expect(sent).toEqual([40]);
    d1();
    expect(sent).toEqual([40, 20]);
    d2();
    expect(sent).toEqual([40, 20]);
    acker.receive(60)();
    expect(sent).toEqual([40, 20, 60]);
  });
  it('a return to visibility goes back to counting after processing', () => {
    const { sent, state, acker } = setup(10);
    acker.ready();
    state.hidden = true;
    acker.receive(4);
    state.hidden = false;
    const d = acker.receive(12);
    expect(sent).toEqual([4]);
    d();
    expect(sent).toEqual([4, 12]);
  });
});
