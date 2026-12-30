import { describe, expect, it } from 'vitest';
import { watchSelection } from './selectionMouse';

function setup() {
  const el = new EventTarget();
  const doc = new EventTarget();
  const seen: string[] = [];
  const stop = watchSelection(el, doc, { drag: () => void seen.push('drag'), done: () => void seen.push('done') });
  const fire = (target: EventTarget, type: string, button: number, buttons = 0) => target.dispatchEvent(Object.assign(new Event(type), { button, buttons }));
  return { el, doc, seen, stop, fire };
}

describe('watchSelection', () => {
  it('reports the release of the left button once', () => {
    const { el, doc, seen, fire } = setup();
    fire(el, 'mousedown', 0, 1);
    fire(doc, 'mousemove', 0, 1);
    fire(doc, 'mouseup', 0);
    fire(doc, 'mousemove', 0, 1);
    fire(doc, 'mouseup', 0);
    expect(seen).toEqual(['drag', 'done']);
  });

  it('ignores the right and the middle button', () => {
    const { el, doc, seen, fire } = setup();
    for (const button of [1, 2]) {
      fire(el, 'mousedown', button, 2);
      fire(doc, 'mouseup', button);
    }
    expect(seen).toEqual([]);
  });

  it('keeps a side button that WebKitGTK reports as the left one away from the terminal', () => {
    const { el, doc, seen, fire } = setup();
    let reached = 0;
    el.addEventListener('mousedown', () => reached++);
    fire(el, 'mousedown', 0, 0);
    fire(doc, 'mouseup', 0);
    expect([seen, reached]).toEqual([[], 0]);
    fire(el, 'mousedown', 0, 1);
    expect(reached).toBe(1);
  });

  it('takes a quick click on macOS, whose buttons are read late', () => {
    const el = new EventTarget();
    let reached = 0;
    watchSelection(el, new EventTarget(), { drag: () => {}, done: () => {} }, true);
    el.addEventListener('mousedown', () => reached++);
    el.dispatchEvent(Object.assign(new Event('mousedown'), { button: 0, buttons: 0 }));
    expect(reached).toBe(1);
  });

  it('another button released while selecting does not end the selection', () => {
    const { el, doc, seen, fire } = setup();
    fire(el, 'mousedown', 0, 1);
    fire(doc, 'mouseup', 2, 1);
    expect(seen).toEqual([]);
    fire(doc, 'mouseup', 0);
    expect(seen).toEqual(['done']);
  });

  it('stops', () => {
    const { el, doc, seen, stop, fire } = setup();
    fire(el, 'mousedown', 0, 1);
    stop();
    fire(doc, 'mouseup', 0);
    fire(el, 'mousedown', 0, 1);
    fire(doc, 'mouseup', 0);
    expect(seen).toEqual([]);
  });
});
