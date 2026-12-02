import { describe, expect, it } from 'vitest';
import {
  MAX_PANES, MIN_PANE, contains, dropResult, edgeBand, handles, neighborPane, nextHiddenTab, normalize, pane, panes,
  placement, ratioRange, rectStyle, rects, removePane, replacePane, setRatio, splitPane, zoneAt, zonePreview,
  type Layout,
} from './split';

const BIG = { width: 1600, height: 1000 };
const row = (a: Layout, b: Layout, ratio = 0.5): Layout => ({ kind: 'split', dir: 'row', ratio, a, b });
const col = (a: Layout, b: Layout, ratio = 0.5): Layout => ({ kind: 'split', dir: 'column', ratio, a, b });
const p = pane;

/** Układ z wyniku podziału albo wyjątek (w testach oczekujemy powodzenia). */
function ok(r: { layout: Layout } | { error: string }): Layout {
  if ('error' in r) throw new Error(r.error);
  return r.layout;
}

describe('panes i contains', () => {
  it('kolejność czytania: od lewej do prawej, z góry na dół', () => {
    const l = row(p('A'), col(p('B'), p('C')));
    expect(panes(l)).toEqual(['A', 'B', 'C']);
    expect(panes(null)).toEqual([]);
    expect(contains(l, 'C')).toBe(true);
    expect(contains(l, 'X')).toBe(false);
    expect(contains(l, null)).toBe(false);
  });
});

describe('normalize', () => {
  it('usuwa karty, których nie ma, i zwija węzły', () => {
    const l = row(p('A'), col(p('B'), p('C')));
    expect(normalize(l, ['A', 'C'])).toEqual(row(p('A'), p('C')));
    expect(normalize(l, ['B'])).toEqual(p('B'));
    expect(normalize(l, [])).toBeNull();
  });

  it('usuwa powtórzone karty (zostaje pierwsza)', () => {
    expect(normalize(row(p('A'), col(p('A'), p('B'))), ['A', 'B'])).toEqual(row(p('A'), p('B')));
  });

  it('naprawia proporcję i kierunek, pomija obiekty o nieznanym kształcie', () => {
    expect(normalize({ kind: 'split', dir: 'x', ratio: NaN, a: p('A'), b: p('B') }, ['A', 'B'])).toEqual(row(p('A'), p('B')));
    expect(normalize({ kind: 'split', dir: 'column', ratio: 7, a: p('A'), b: p('B') }, ['A', 'B'])).toEqual(col(p('A'), p('B'), 0.95));
    expect(normalize({ kind: 'split', dir: 'row', ratio: -1, a: p('A'), b: p('B') }, ['A', 'B'])).toEqual(row(p('A'), p('B'), 0.05));
    expect(normalize({ kind: 'split', dir: 'row', ratio: 0.5, a: null, b: { kind: 'pane', tab: 5 } }, ['A'])).toBeNull();
    expect(normalize(null, ['A'])).toBeNull();
    expect(normalize('A', ['A'])).toBeNull();
    expect(normalize({ kind: 'split', dir: 'row', ratio: 0.5, a: p('A'), b: { kind: 'inny' } }, ['A'])).toEqual(p('A'));
  });

  it('nie zostawia więcej paneli niż MAX_PANES', () => {
    const l = row(col(p('A'), p('B')), col(p('C'), row(p('D'), p('E'))));
    expect(panes(normalize(l, ['A', 'B', 'C', 'D', 'E']))).toHaveLength(MAX_PANES);
  });
});

describe('removePane', () => {
  it('miejsce zajmuje sąsiad, fokus dostaje jego pierwszy panel', () => {
    const l = row(p('A'), col(p('B'), p('C')));
    expect(removePane(l, 'A')).toEqual({ layout: col(p('B'), p('C')), next: 'B' });
    expect(removePane(l, 'C')).toEqual({ layout: row(p('A'), p('B')), next: 'B' });
    expect(removePane(l, 'B')).toEqual({ layout: row(p('A'), p('C')), next: 'C' });
  });

  it('karta spoza układu i pusty układ niczego nie zmieniają', () => {
    const l = row(p('A'), p('B'));
    const r = removePane(l, 'X');
    expect(r.layout).toBe(l);
    expect(r.next).toBeNull();
    expect(removePane(null, 'A')).toEqual({ layout: null, next: null });
  });

  it('ostatni panel znika, a układ wejściowy zostaje nietknięty', () => {
    expect(removePane(p('A'), 'A')).toEqual({ layout: null, next: null });
    const l = row(p('A'), p('B'));
    const copy = structuredClone(l);
    removePane(l, 'A');
    expect(l).toEqual(copy);
  });

  it('powtórzona karta znika z każdego miejsca', () => {
    expect(removePane(row(p('A'), col(p('A'), p('B'))), 'A').layout).toEqual(p('B'));
  });
});

describe('replacePane', () => {
  it('podmienia kartę w panelu', () => {
    expect(replacePane(row(p('A'), p('B')), 'B', 'C')).toEqual(row(p('A'), p('C')));
  });

  it('karta z innego panelu przenosi się, a jej panel się zwija', () => {
    expect(replacePane(row(p('A'), col(p('B'), p('C'))), 'A', 'C')).toEqual(row(p('C'), p('B')));
  });

  it('brak panelu docelowego albo ta sama karta zostawia układ', () => {
    const l = row(p('A'), p('B'));
    expect(replacePane(l, 'X', 'C')).toBe(l);
    expect(replacePane(l, 'A', 'A')).toBe(l);
  });
});

describe('rects', () => {
  it('ułamki obszaru zgodne z proporcjami', () => {
    const r = rects(row(p('A'), col(p('B'), p('C'), 0.25), 0.4));
    expect(r.get('A')).toEqual({ x: 0, y: 0, w: 0.4, h: 1 });
    expect(r.get('B')!.x).toBeCloseTo(0.4);
    expect(r.get('B')!.w).toBeCloseTo(0.6);
    expect(r.get('B')!.h).toBeCloseTo(0.25);
    expect(r.get('C')!.y).toBeCloseTo(0.25);
    expect(r.get('C')!.h).toBeCloseTo(0.75);
    expect(rects(null).size).toBe(0);
    expect(rects(p('A')).get('A')).toEqual({ x: 0, y: 0, w: 1, h: 1 });
  });

  it('zła proporcja nie daje pustych ani ujemnych prostokątów', () => {
    const r = rects({ kind: 'split', dir: 'row', ratio: Infinity, a: p('A'), b: p('B') });
    expect(r.get('A')!.w).toBeCloseTo(0.5);
    expect(r.get('B')!.w).toBeCloseTo(0.5);
  });
});

describe('splitPane', () => {
  it('dzieli w prawo i w dół, nowy panel za albo przed docelowym', () => {
    expect(ok(splitPane(p('A'), 'A', 'B', 'row', false, BIG))).toEqual(row(p('A'), p('B')));
    expect(ok(splitPane(p('A'), 'A', 'B', 'column', true, BIG))).toEqual(col(p('B'), p('A')));
    expect(ok(splitPane(row(p('A'), p('B')), 'B', 'C', 'column', false, BIG))).toEqual(row(p('A'), col(p('B'), p('C'))));
  });

  it('karta z innego panelu przenosi się', () => {
    const l = row(p('A'), col(p('B'), p('C')));
    expect(ok(splitPane(l, 'A', 'C', 'column', false, BIG))).toEqual(row(col(p('A'), p('C')), p('B')));
  });

  it('najwyżej MAX_PANES paneli; przeniesienie w pełnym układzie jest dozwolone', () => {
    const full = row(col(p('A'), p('B')), col(p('C'), p('D')));
    expect(splitPane(full, 'A', 'E', 'row', false, BIG)).toEqual({ error: 'limit' });
    expect(ok(splitPane(full, 'A', 'D', 'row', false, BIG))).toEqual(row(col(row(p('A'), p('D')), p('B')), p('C')));
  });

  it('odrzuca podział, po którym panel byłby za mały', () => {
    // 479 px szerokości: dwa panele po 239,5 px to mniej niż 240.
    expect(splitPane(p('A'), 'A', 'B', 'row', false, { width: 479, height: 800 })).toEqual({ error: 'small' });
    expect('layout' in splitPane(p('A'), 'A', 'B', 'row', false, { width: 480, height: 800 })).toBe(true);
    expect(splitPane(p('A'), 'A', 'B', 'column', false, { width: 800, height: 300 })).toEqual({ error: 'small' });
    // Panel już węższy niż minimum (okno zmniejszone) nie daje się dzielić także w drugą stronę.
    expect(splitPane(row(p('A'), p('B'), 0.1), 'A', 'C', 'column', false, { width: 1000, height: 1000 })).toEqual({ error: 'small' });
    // Okno bez wymiarów (zwinięte) niczego nie dzieli.
    expect(splitPane(p('A'), 'A', 'B', 'row', false, { width: 0, height: 0 })).toEqual({ error: 'small' });
  });

  it('karta nie dzieli własnego panelu, a panel docelowy musi istnieć', () => {
    expect(splitPane(p('A'), 'A', 'A', 'row', false, BIG)).toEqual({ error: 'same' });
    expect(splitPane(p('A'), 'X', 'B', 'row', false, BIG)).toEqual({ error: 'missing' });
  });

  it('nie zmienia układu wejściowego', () => {
    const l = row(p('A'), p('B'));
    const copy = structuredClone(l);
    splitPane(l, 'A', 'C', 'column', false, BIG);
    expect(l).toEqual(copy);
  });
});

describe('ratioRange i setRatio', () => {
  it('zakres wynika z minimów paneli po obu stronach', () => {
    const r = ratioRange(row(p('A'), p('B')), '', { width: 1000, height: 600 })!;
    expect(r.lo).toBeCloseTo(0.24);
    expect(r.hi).toBeCloseTo(0.76);
    // Po prawej dwa panele obok siebie: minimum 480 px.
    const r2 = ratioRange(row(p('A'), row(p('B'), p('C'))), '', { width: 1000, height: 600 })!;
    expect(r2.hi).toBeCloseTo(0.52);
    // Panele jeden nad drugim nie zwiększają minimum szerokości.
    const r3 = ratioRange(row(p('A'), col(p('B'), p('C'))), '', { width: 1000, height: 600 })!;
    expect(r3.hi).toBeCloseTo(0.76);
  });

  it('za mały obszar daje jeden punkt: proporcję minimów', () => {
    const r = ratioRange(row(p('A'), row(p('B'), p('C'))), '', { width: 500, height: 600 })!;
    expect(r.lo).toBeCloseTo(1 / 3);
    expect(r.hi).toBeCloseTo(1 / 3);
    expect(ratioRange(row(p('A'), p('B')), '', { width: 0, height: 0 })).toEqual({ lo: 0.5, hi: 0.5 });
  });

  it('przycina proporcję i trafia we właściwy węzeł', () => {
    const l = row(p('A'), col(p('B'), p('C')));
    expect(setRatio(l, '', 0.01, { width: 1000, height: 600 })).toEqual(row(p('A'), col(p('B'), p('C')), 0.24));
    const inner = setRatio(l, 'b', 0.9, { width: 1000, height: 600 });
    expect(inner.kind === 'split' && inner.b.kind === 'split' && inner.b.ratio).toBeCloseTo(1 - 160 / 600);
  });

  it('zła ścieżka albo wartość zostawia układ', () => {
    const l = row(p('A'), p('B'));
    expect(setRatio(l, 'a', 0.3, BIG)).toBe(l);
    expect(setRatio(l, 'x', 0.3, BIG)).toBe(l);
    expect(setRatio(l, '', NaN, BIG)).toBe(l);
    expect(ratioRange(p('A'), '', BIG)).toBeNull();
  });
});

describe('handles', () => {
  it('jeden uchwyt na węzeł, ze ścieżką i obszarem', () => {
    const h = handles(row(p('A'), col(p('B'), p('C'), 0.3), 0.4));
    expect(h.map((x) => [x.path, x.dir, x.ratio])).toEqual([['', 'row', 0.4], ['b', 'column', 0.3]]);
    expect(h[1].rect.x).toBeCloseTo(0.4);
    expect(h[1].rect.w).toBeCloseTo(0.6);
    expect(handles(null)).toEqual([]);
    expect(handles(p('A'))).toEqual([]);
  });
});

describe('neighborPane', () => {
  const l = row(p('A'), col(p('B'), p('C')));
  it('następny i poprzedni z zawinięciem', () => {
    expect(neighborPane(l, 'A', 1)).toBe('B');
    expect(neighborPane(l, 'C', 1)).toBe('A');
    expect(neighborPane(l, 'A', -1)).toBe('C');
  });
  it('bez podziału nic, karta spoza układu daje pierwszy panel', () => {
    expect(neighborPane(null, 'A', 1)).toBeNull();
    expect(neighborPane(p('A'), 'A', 1)).toBeNull();
    expect(neighborPane(l, 'X', 1)).toBe('A');
    expect(neighborPane(l, null, -1)).toBe('A');
  });
});

describe('placement', () => {
  const l = row(p('A'), p('B'));
  it('bez podziału widoczna tylko karta z fokusem, na całym obszarze', () => {
    expect(placement(null, false, 'A', 'A')).toEqual({ rect: null, visible: true });
    expect(placement(null, false, 'A', 'B')).toEqual({ rect: null, visible: false });
  });
  it('w podziale panele mają swoje prostokąty, karty spoza układu są ukryte', () => {
    expect(placement(l, false, 'A', 'B')).toEqual({ rect: { x: 0.5, y: 0, w: 0.5, h: 1 }, visible: true });
    expect(placement(l, false, 'A', 'C')).toEqual({ rect: null, visible: false });
  });
  it('powiększenie: panel z fokusem na całym obszarze, reszta ukryta z zachowanym rozmiarem', () => {
    expect(placement(l, true, 'A', 'A')).toEqual({ rect: null, visible: true });
    expect(placement(l, true, 'A', 'B')).toEqual({ rect: { x: 0.5, y: 0, w: 0.5, h: 1 }, visible: false });
  });
  it('fokus poza układem (niespójny stan) działa jak bez podziału', () => {
    expect(placement(l, false, 'C', 'C')).toEqual({ rect: null, visible: true });
    expect(placement(l, false, 'C', 'A')).toEqual({ rect: null, visible: false });
  });
});

describe('rectStyle', () => {
  it('procenty bez długich ułamków; brak prostokąta to pusty styl', () => {
    expect(rectStyle({ x: 0, y: 0.5, w: 1 / 3, h: 0.5 })).toBe('left: 0%; top: 50%; width: 33.3333%; height: 50%;');
    expect(rectStyle(null)).toBe('');
  });
});

describe('zoneAt i zonePreview', () => {
  const r = { left: 100, top: 50, width: 800, height: 400 };
  it('pasy przy krawędziach i środek', () => {
    expect(edgeBand(800)).toBe(160);
    expect(edgeBand(400)).toBe(100);
    expect(zoneAt(110, 250, r)).toBe('left');
    expect(zoneAt(890, 250, r)).toBe('right');
    expect(zoneAt(500, 60, r)).toBe('top');
    expect(zoneAt(500, 440, r)).toBe('bottom');
    expect(zoneAt(500, 250, r)).toBe('center');
    // Granica pasa: lewy pas ma 160 px.
    expect(zoneAt(259, 250, r)).toBe('left');
    expect(zoneAt(261, 250, r)).toBe('center');
  });
  it('w rogu wygrywa krawędź bliższa względem swojego pasa', () => {
    expect(zoneAt(102, 90, r)).toBe('left');
    expect(zoneAt(150, 52, r)).toBe('top');
  });
  it('panel bez wymiarów to sam środek', () => {
    expect(zoneAt(0, 0, { left: 0, top: 0, width: 0, height: 0 })).toBe('center');
  });
  it('podgląd to połowa panelu po stronie strefy albo cały panel', () => {
    const q = { x: 0.5, y: 0, w: 0.5, h: 1 };
    expect(zonePreview(q, 'left')).toEqual({ x: 0.5, y: 0, w: 0.25, h: 1 });
    expect(zonePreview(q, 'right')).toEqual({ x: 0.75, y: 0, w: 0.25, h: 1 });
    expect(zonePreview(q, 'top')).toEqual({ x: 0.5, y: 0, w: 0.5, h: 0.5 });
    expect(zonePreview(q, 'bottom')).toEqual({ x: 0.5, y: 0.5, w: 0.5, h: 0.5 });
    expect(zonePreview(q, 'center')).toEqual(q);
  });
});

describe('dropResult', () => {
  it('bez podziału krawędź tworzy pierwszy podział z kartą z fokusem', () => {
    expect(dropResult(null, 'A', 'A', 'right', 'B', BIG)).toEqual({ layout: row(p('A'), p('B')), focus: 'B' });
    expect(dropResult(null, 'A', 'A', 'top', 'B', BIG)).toEqual({ layout: col(p('B'), p('A')), focus: 'B' });
  });

  it('środek wstawia kartę do panelu; bez podziału to zwykłe przełączenie', () => {
    expect(dropResult(row(p('A'), p('B')), 'A', 'B', 'center', 'C', BIG)).toEqual({ layout: row(p('A'), p('C')), focus: 'C' });
    expect(dropResult(null, 'A', 'A', 'center', 'B', BIG)).toEqual({ layout: p('B'), focus: 'B' });
  });

  it('karta z innego panelu przenosi się, a upuszczenie na własny panel nic nie robi', () => {
    const l = row(p('A'), col(p('B'), p('C')));
    expect(dropResult(l, 'A', 'A', 'center', 'C', BIG)).toEqual({ layout: row(p('C'), p('B')), focus: 'C' });
    expect(dropResult(l, 'A', 'A', 'left', 'B', BIG)).toEqual({ layout: row(row(p('B'), p('A')), p('C')), focus: 'B' });
    for (const zone of ['left', 'right', 'top', 'bottom', 'center'] as const) {
      expect(dropResult(l, 'A', 'B', zone, 'B', BIG)).toEqual({ error: 'same' });
    }
  });

  it('pełny układ i za mały panel dają błąd', () => {
    const full = row(col(p('A'), p('B')), col(p('C'), p('D')));
    expect(dropResult(full, 'A', 'A', 'right', 'E', BIG)).toEqual({ error: 'limit' });
    expect(dropResult(full, 'A', 'A', 'center', 'E', BIG)).toEqual({ layout: row(col(p('E'), p('B')), col(p('C'), p('D'))), focus: 'E' });
    expect(dropResult(null, 'A', 'A', 'right', 'B', { width: 400, height: 400 })).toEqual({ error: 'small' });
  });

  it('panel docelowy spoza układu albo brak kart', () => {
    expect(dropResult(row(p('A'), p('B')), 'A', 'X', 'left', 'C', BIG)).toEqual({ error: 'missing' });
    expect(dropResult(null, null, 'A', 'left', 'B', BIG)).toEqual({ error: 'missing' });
  });
});

describe('nextHiddenTab', () => {
  it('pierwsza karta po bieżącej, której nie widać', () => {
    expect(nextHiddenTab(['A', 'B', 'C', 'D'], row(p('A'), p('B')), 'A')).toBe('C');
    expect(nextHiddenTab(['A', 'B', 'C', 'D'], row(p('D'), p('B')), 'D')).toBe('A');
    expect(nextHiddenTab(['A', 'B', 'C'], null, 'B')).toBe('C');
  });
  it('wszystko widoczne albo brak kart', () => {
    expect(nextHiddenTab(['A', 'B'], row(p('A'), p('B')), 'A')).toBeNull();
    expect(nextHiddenTab([], null, null)).toBeNull();
    expect(nextHiddenTab(['A'], null, null)).toBe('A');
  });
  it('MIN_PANE ma rozsądne wartości', () => {
    expect(MIN_PANE.width).toBeGreaterThan(0);
    expect(MIN_PANE.height).toBeGreaterThan(0);
  });
});
