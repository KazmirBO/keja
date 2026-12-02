// Podział ekranu sesji: drzewo paneli i strefy upuszczania karty, bez stanu i bez DOM.
//
// Układ to drzewo binarne: liść (`pane`) pokazuje jedną kartę, węzeł (`split`) dzieli swój obszar
// na dwie części w poziomie (`row`, panele obok siebie) albo w pionie (`column`, jeden nad drugim).
// `ratio` to udział pierwszej części (`a`, lewej albo górnej). Funkcje nie zmieniają danych
// wejściowych i są odporne na niespójne drzewo (karta, której nie ma, duplikaty, zła proporcja).

/** `row`: panele obok siebie (podział w prawo), `column`: jeden nad drugim (podział w dół). */
export type Dir = 'row' | 'column';

export type Layout =
  | { kind: 'pane'; tab: string }
  | { kind: 'split'; dir: Dir; ratio: number; a: Layout; b: Layout };

/** Prostokąt w ułamkach obszaru sesji (0..1). */
export interface Rect { x: number; y: number; w: number; h: number }

export interface Size { width: number; height: number }

/** Najwięcej paneli naraz. */
export const MAX_PANES = 4;

/**
 * Najmniejszy panel w pikselach: ok. 30 kolumn i 9 wierszy terminala przy domyślnej czcionce.
 * Przy oknie 640 x 480 (minimum) z paskiem bocznym zwiniętym do ikon mieszczą się jeszcze dwa panele
 * obok siebie albo jeden nad drugim. Podział, po którym panel byłby mniejszy, jest odrzucany.
 */
export const MIN_PANE: Size = { width: 240, height: 160 };

/** Krok zmiany proporcji strzałką na uchwycie granicy. */
export const RATIO_STEP = 0.02;

/**
 * Odstęp między sąsiednimi panelami w pikselach. Mieści pas uchwytu granicy (`dividerStyle`), więc
 * uchwyt nie zasłania brzegu terminala ani pulpitu RDP. Sprawdzenie `MIN_PANE` liczy rozmiar bez niego.
 */
export const PANE_GAP = 8;

const FULL: Rect = { x: 0, y: 0, w: 1, h: 1 };

/** Ułamek obszaru sesji jako procent do stylu. */
function pct(v: number): string {
  return `${+(v * 100).toFixed(4)}%`;
}

export function pane(tab: string): Layout {
  return { kind: 'pane', tab };
}

/** Proporcja bez wartości nieskończonych i skrajnych: zawsze w przedziale (0, 1). */
function saneRatio(r: unknown): number {
  return typeof r === 'number' && Number.isFinite(r) ? Math.min(0.95, Math.max(0.05, r)) : 0.5;
}

/** Karty paneli w kolejności czytania (od lewej do prawej, z góry na dół). */
export function panes(layout: Layout | null): string[] {
  const out: string[] = [];
  const walk = (n: Layout) => {
    if (n.kind === 'pane') out.push(n.tab);
    else {
      walk(n.a);
      walk(n.b);
    }
  };
  if (layout) walk(layout);
  return out;
}

export function contains(layout: Layout | null, tab: string | null): boolean {
  return tab !== null && panes(layout).includes(tab);
}

/**
 * Drzewo oczyszczone z niespójności: liście z kartą spoza `tabs` i powtórzone liście znikają (węzeł
 * z jednym dzieckiem zwija się do niego), proporcja wraca do zakresu, a obiekty o nieznanym kształcie
 * są pomijane. Liści ponad `MAX_PANES` też nie zostawia. Zwraca `null`, gdy nie zostaje żaden panel.
 */
export function normalize(layout: unknown, tabs: Iterable<string>): Layout | null {
  const known = new Set(tabs);
  const seen = new Set<string>();
  const walk = (n: unknown, depth: number): Layout | null => {
    if (!n || typeof n !== 'object' || depth > MAX_PANES) return null;
    const o = n as Record<string, unknown>;
    if (o.kind === 'pane') {
      const tab = o.tab;
      if (typeof tab !== 'string' || !known.has(tab) || seen.has(tab) || seen.size >= MAX_PANES) return null;
      seen.add(tab);
      return pane(tab);
    }
    if (o.kind !== 'split') return null;
    const a = walk(o.a, depth + 1);
    const b = walk(o.b, depth + 1);
    if (!a || !b) return a ?? b;
    const dir: Dir = o.dir === 'column' ? 'column' : 'row';
    return { kind: 'split', dir, ratio: saneRatio(o.ratio), a, b };
  };
  return walk(layout, 0);
}

/**
 * Usuwa panel karty; jego miejsce zajmuje sąsiednia część drzewa. `next` to karta, która przejmuje
 * fokus (pierwszy panel części, która zajęła miejsce), albo `null`, gdy karty nie było w układzie.
 */
export function removePane(layout: Layout | null, tab: string): { layout: Layout | null; next: string | null } {
  if (!layout) return { layout: null, next: null };
  let next: string | null = null;
  const walk = (n: Layout): Layout | null => {
    if (n.kind === 'pane') return n.tab === tab ? null : n;
    const a = walk(n.a);
    const b = walk(n.b);
    if (a && b) return a === n.a && b === n.b ? n : { ...n, a, b };
    const rest = a ?? b;
    if (rest && next === null && (a !== n.a || b !== n.b)) next = panes(rest)[0] ?? null;
    return rest;
  };
  const out = walk(layout);
  if (out === layout) return { layout, next: null };
  return { layout: out, next };
}

/** Podmienia kartę w panelu. Karta widoczna już w innym panelu przenosi się (stary panel się zwija). */
export function replacePane(layout: Layout, target: string, tab: string): Layout {
  if (target === tab || !contains(layout, target)) return layout;
  const base = contains(layout, tab) ? removePane(layout, tab).layout : layout;
  // Nieosiągalne: `removePane` zabiera tylko liście `tab`, a liść `target` (inny niż `tab`) zostaje.
  // Sprawdzenie zostaje dla typu (`removePane` zwraca `null` dla pustego wyniku).
  if (!base) return layout;
  const walk = (n: Layout): Layout =>
    n.kind === 'pane' ? (n.tab === target ? pane(tab) : n) : { ...n, a: walk(n.a), b: walk(n.b) };
  return walk(base);
}

/** Prostokąty paneli w ułamkach obszaru sesji, w kolejności `panes`. */
export function rects(layout: Layout | null): Map<string, Rect> {
  const out = new Map<string, Rect>();
  const walk = (n: Layout, r: Rect) => {
    if (n.kind === 'pane') {
      if (!out.has(n.tab)) out.set(n.tab, r);
      return;
    }
    const [ra, rb] = cut(r, n.dir, saneRatio(n.ratio));
    walk(n.a, ra);
    walk(n.b, rb);
  };
  if (layout) walk(layout, FULL);
  return out;
}

function cut(r: Rect, dir: Dir, ratio: number): [Rect, Rect] {
  if (dir === 'row') {
    const w = r.w * ratio;
    return [{ ...r, w }, { ...r, x: r.x + w, w: r.w - w }];
  }
  const h = r.h * ratio;
  return [{ ...r, h }, { ...r, y: r.y + h, h: r.h - h }];
}

export type SplitError = 'missing' | 'same' | 'limit' | 'small';
export type SplitResult = { layout: Layout } | { error: SplitError };

/**
 * Dzieli panel karty `target` i pokazuje w nowym panelu kartę `tab`: przed nim (`before`: z lewej albo
 * u góry) albo za nim. Karta widoczna w innym panelu przenosi się. Błędy: `missing` (nie ma panelu
 * `target`), `same` (karta dzieliłaby własny panel), `limit` (więcej niż `MAX_PANES` paneli), `small`
 * (któryś z dwóch nowych paneli byłby mniejszy niż `min` przy obszarze `stage`).
 */
export function splitPane(
  layout: Layout, target: string, tab: string, dir: Dir, before: boolean, stage: Size, min: Size = MIN_PANE,
): SplitResult {
  if (!contains(layout, target)) return { error: 'missing' };
  if (target === tab) return { error: 'same' };
  const base = contains(layout, tab) ? removePane(layout, tab).layout : layout;
  // Nieosiągalne, jak w `replacePane`: liść `target` zostaje po usunięciu `tab`. Sprawdzenie dla typu.
  if (!base) return { error: 'missing' };
  if (panes(base).length >= MAX_PANES) return { error: 'limit' };
  const walk = (n: Layout): Layout => {
    if (n.kind === 'pane') {
      if (n.tab !== target) return n;
      const fresh = pane(tab);
      return { kind: 'split', dir, ratio: 0.5, a: before ? fresh : n, b: before ? n : fresh };
    }
    return { ...n, a: walk(n.a), b: walk(n.b) };
  };
  const out = walk(base);
  const r = rects(out);
  for (const id of [target, tab]) {
    const p = r.get(id);
    if (!p || p.w * stage.width + 1e-6 < min.width || p.h * stage.height + 1e-6 < min.height) return { error: 'small' };
  }
  return { layout: out };
}

/** Najmniejszy rozmiar poddrzewa w pikselach, przy którym każdy jego panel ma co najmniej `min`. */
function minSize(n: Layout, min: Size): Size {
  if (n.kind === 'pane') return min;
  const a = minSize(n.a, min);
  const b = minSize(n.b, min);
  return n.dir === 'row'
    ? { width: a.width + b.width, height: Math.max(a.height, b.height) }
    : { width: Math.max(a.width, b.width), height: a.height + b.height };
}

/** Węzeł pod ścieżką (`a`/`b` od korzenia) i jego prostokąt; `null`, gdy ścieżka nie prowadzi do węzła podziału. */
function nodeAt(layout: Layout, path: string): { node: Extract<Layout, { kind: 'split' }>; rect: Rect } | null {
  let n = layout;
  let r = FULL;
  for (const step of path) {
    if (n.kind !== 'split' || (step !== 'a' && step !== 'b')) return null;
    const [ra, rb] = cut(r, n.dir, saneRatio(n.ratio));
    n = step === 'a' ? n.a : n.b;
    r = step === 'a' ? ra : rb;
  }
  return n.kind === 'split' ? { node: n, rect: r } : null;
}

/**
 * Zakres proporcji węzła pod `path`, przy którym panele po obu stronach mają co najmniej `min`.
 * Gdy obszar jest za mały na oba minima (np. po zmniejszeniu okna), zakres to jeden punkt: proporcja
 * minimów obu stron.
 */
export function ratioRange(layout: Layout, path: string, stage: Size, min: Size = MIN_PANE): { lo: number; hi: number } | null {
  const at = nodeAt(layout, path);
  if (!at) return null;
  const { node, rect } = at;
  const total = node.dir === 'row' ? rect.w * stage.width : rect.h * stage.height;
  const key = node.dir === 'row' ? 'width' : 'height';
  const ma = minSize(node.a, min)[key];
  const mb = minSize(node.b, min)[key];
  if (!(total > 0) || ma + mb > total) {
    const mid = ma / (ma + mb);
    return { lo: mid, hi: mid };
  }
  return { lo: ma / total, hi: 1 - mb / total };
}

/** Ustawia proporcję węzła pod `path`, przyciętą do `ratioRange`. Zła ścieżka zostawia układ bez zmian. */
export function setRatio(layout: Layout, path: string, ratio: number, stage: Size, min: Size = MIN_PANE): Layout {
  const range = ratioRange(layout, path, stage, min);
  if (!range || !Number.isFinite(ratio)) return layout;
  const value = saneRatio(Math.min(range.hi, Math.max(range.lo, ratio)));
  const walk = (n: Layout, rest: string): Layout => {
    if (n.kind !== 'split') return n;
    if (rest === '') return n.ratio === value ? n : { ...n, ratio: value };
    return rest[0] === 'a' ? { ...n, a: walk(n.a, rest.slice(1)) } : { ...n, b: walk(n.b, rest.slice(1)) };
  };
  return walk(layout, path);
}

export interface Handle {
  /** Ścieżka węzła (`a`/`b` od korzenia), do `setRatio`. */
  path: string;
  dir: Dir;
  ratio: number;
  /** Obszar dzielony przez węzeł; granica leży w `ratio` jego szerokości (`row`) albo wysokości. */
  rect: Rect;
}

/** Uchwyty granic: jeden na każdy węzeł podziału. */
export function handles(layout: Layout | null): Handle[] {
  const out: Handle[] = [];
  const walk = (n: Layout, r: Rect, path: string) => {
    if (n.kind !== 'split') return;
    const ratio = saneRatio(n.ratio);
    out.push({ path, dir: n.dir, ratio, rect: r });
    const [ra, rb] = cut(r, n.dir, ratio);
    walk(n.a, ra, path + 'a');
    walk(n.b, rb, path + 'b');
  };
  if (layout) walk(layout, FULL, '');
  return out;
}

/** Następny (`1`) albo poprzedni (`-1`) panel w kolejności czytania, z zawinięciem; `null` bez podziału. */
export function neighborPane(layout: Layout | null, tab: string | null, delta: 1 | -1): string | null {
  const list = panes(layout);
  if (list.length < 2) return null;
  const i = tab === null ? -1 : list.indexOf(tab);
  if (i < 0) return list[0];
  return list[(i + delta + list.length) % list.length];
}

/** Gdzie widok karty leży i czy jest widoczny: `rect` `null` oznacza cały obszar sesji. */
export interface Placement { rect: Rect | null; visible: boolean }

/**
 * Położenie widoku karty. Bez podziału widoczna jest tylko karta z fokusem. Przy powiększeniu panel
 * z fokusem zajmuje cały obszar, a pozostałe panele są ukryte, ale zachowują swój rozmiar (pulpit RDP
 * nie zmienia wtedy rozdzielczości). Karty spoza układu są ukryte i zajmują cały obszar, jak dziś.
 */
export function placement(layout: Layout | null, zoomed: boolean, active: string | null, tab: string, all = rects(layout)): Placement {
  if (!layout || !all.has(active ?? '')) return { rect: null, visible: tab === active };
  const rect = all.get(tab) ?? null;
  if (zoomed) return { rect: tab === active ? null : rect, visible: tab === active };
  return { rect, visible: rect !== null };
}

/** Styl położenia (procenty obszaru sesji) dla `rect`; pusty tekst oznacza cały obszar. */
export function rectStyle(rect: Rect | null): string {
  if (!rect) return '';
  return `left: ${pct(rect.x)}; top: ${pct(rect.y)}; width: ${pct(rect.w)}; height: ${pct(rect.h)};`;
}

const EDGE = 1e-6;

/**
 * Styl panelu w podziale: jak `rectStyle`, ale krawędzie leżące wewnątrz obszaru sesji są cofnięte
 * o połowę `gap`, więc między panelami zostaje szczelina na uchwyt granicy. Krawędzie przy brzegu
 * obszaru zostają na miejscu. Pusty tekst oznacza cały obszar.
 */
export function paneStyle(rect: Rect | null, gap = PANE_GAP): string {
  if (!rect) return '';
  const half = gap / 2;
  const l = rect.x > EDGE ? half : 0;
  const r = rect.x + rect.w < 1 - EDGE ? half : 0;
  const t = rect.y > EDGE ? half : 0;
  const b = rect.y + rect.h < 1 - EDGE ? half : 0;
  const at = (v: number, px: number) => (px ? `calc(${pct(v)} + ${px}px)` : pct(v));
  const size = (v: number, px: number) => (px ? `calc(${pct(v)} - ${px}px)` : pct(v));
  return `left: ${at(rect.x, l)}; top: ${at(rect.y, t)}; width: ${size(rect.w, l + r)}; height: ${size(rect.h, t + b)};`;
}

/** Uchwyt granicy: pas szerokości `gap` wyśrodkowany na linii podziału, czyli dokładnie w szczelinie między panelami. */
export function dividerStyle(h: Handle, ratio: number, gap = PANE_GAP): string {
  const half = gap / 2;
  return h.dir === 'row'
    ? `left: calc(${pct(h.rect.x + h.rect.w * ratio)} - ${half}px); top: ${pct(h.rect.y)}; width: ${gap}px; height: ${pct(h.rect.h)};`
    : `top: calc(${pct(h.rect.y + h.rect.h * ratio)} - ${half}px); left: ${pct(h.rect.x)}; height: ${gap}px; width: ${pct(h.rect.w)};`;
}

/**
 * Proporcja granicy `h` dla wskaźnika w punkcie `(x, y)` (ułamki obszaru sesji), przycięta do
 * `ratioRange`. `null`, gdy uchwytu nie ma w układzie albo dzielony obszar nie ma rozmiaru.
 */
export function pointerRatio(layout: Layout, h: Handle, x: number, y: number, stage: Size, min: Size = MIN_PANE): number | null {
  const raw = h.dir === 'row' ? (x - h.rect.x) / h.rect.w : (y - h.rect.y) / h.rect.h;
  const range = ratioRange(layout, h.path, stage, min);
  if (!range || !Number.isFinite(raw)) return null;
  return Math.min(range.hi, Math.max(range.lo, raw));
}

/**
 * Numery paneli (od 1, w kolejności `panes`) po obu stronach granicy `h`, np. `1` i `2-3`.
 * Panele poddrzewa leżą w tej kolejności obok siebie, więc wystarcza zakres. Do opisu uchwytu.
 */
export function handleSides(layout: Layout, h: Handle): { a: string; b: string } | null {
  const at = nodeAt(layout, h.path);
  if (!at) return null;
  const all = panes(layout);
  const side = (n: Layout) => {
    const list = panes(n).map((tab) => all.indexOf(tab) + 1);
    const lo = Math.min(...list);
    const hi = Math.max(...list);
    return lo === hi ? `${lo}` : `${lo}-${hi}`;
  };
  return { a: side(at.node.a), b: side(at.node.b) };
}

/**
 * Panel pod punktem `(x, y)` (ułamki obszaru sesji) i jego prostokąt. Bez podziału, przy powiększeniu
 * i przy karcie z fokusem spoza układu (tak jak w `placement`) jedynym panelem jest karta z fokusem
 * na całym obszarze. Punkt na granicy należy do pierwszego panelu w kolejności czytania.
 */
export function paneAt(
  layout: Layout | null, zoomed: boolean, active: string | null, x: number, y: number, all = rects(layout),
): { tab: string; rect: Rect } | null {
  if (active === null) return null;
  if (!layout || zoomed || !all.has(active)) return { tab: active, rect: FULL };
  for (const [tab, r] of all) {
    if (x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h) return { tab, rect: r };
  }
  return null;
}

/** Strefa upuszczenia w panelu: krawędź dzieli panel w tę stronę, środek wstawia kartę do panelu. */
export type Zone = 'left' | 'right' | 'top' | 'bottom' | 'center';

/** Szerokość pasa krawędzi: ćwierć boku panelu, najwyżej 160 px. */
export function edgeBand(side: number): number {
  return Math.min(side * 0.25, 160);
}

/**
 * Strefa dla punktu `(x, y)` w panelu o prostokącie `r` (w pikselach). W rogu, gdzie pasy się
 * nakładają, wygrywa krawędź bliższa względem szerokości swojego pasa.
 */
export function zoneAt(x: number, y: number, r: { left: number; top: number; width: number; height: number }): Zone {
  const bw = edgeBand(r.width);
  const bh = edgeBand(r.height);
  const candidates: [Zone, number][] = [
    ['left', (x - r.left) / bw],
    ['right', (r.left + r.width - x) / bw],
    ['top', (y - r.top) / bh],
    ['bottom', (r.top + r.height - y) / bh],
  ];
  let best: Zone = 'center';
  let score = 1;
  for (const [zone, s] of candidates) {
    if (Number.isFinite(s) && s < score) {
      best = zone;
      score = s;
    }
  }
  return best;
}

/** Podgląd w ułamkach: część prostokąta panelu `r`, którą zajmie karta po upuszczeniu w strefie. */
export function zonePreview(r: Rect, zone: Zone): Rect {
  switch (zone) {
    case 'left': return { ...r, w: r.w / 2 };
    case 'right': return { ...r, x: r.x + r.w / 2, w: r.w / 2 };
    case 'top': return { ...r, h: r.h / 2 };
    case 'bottom': return { ...r, y: r.y + r.h / 2, h: r.h / 2 };
    default: return r;
  }
}

export type DropResult = { layout: Layout; focus: string } | { error: SplitError };

/**
 * Wynik upuszczenia karty `tab` na strefę `zone` panelu `target`. Bez podziału (`layout` `null`)
 * jedynym panelem jest karta z fokusem `active`. Środek wstawia kartę do panelu (karta z innego panelu
 * się przenosi), krawędź dzieli panel. Upuszczenie karty na jej własny panel daje błąd `same`.
 */
export function dropResult(
  layout: Layout | null, active: string | null, target: string, zone: Zone, tab: string, stage: Size, min: Size = MIN_PANE,
): DropResult {
  const base = layout ?? (active !== null ? pane(active) : null);
  if (!base || !contains(base, target)) return { error: 'missing' };
  if (target === tab) return { error: 'same' };
  if (zone === 'center') return { layout: replacePane(base, target, tab), focus: tab };
  const dir: Dir = zone === 'left' || zone === 'right' ? 'row' : 'column';
  const r = splitPane(base, target, tab, dir, zone === 'left' || zone === 'top', stage, min);
  return 'error' in r ? r : { layout: r.layout, focus: tab };
}

/** Pierwsza karta po `active` (w kolejności `tabs`, z zawinięciem), której nie ma w układzie. */
export function nextHiddenTab(tabs: readonly string[], layout: Layout | null, active: string | null): string | null {
  const shown = new Set(layout ? panes(layout) : active !== null ? [active] : []);
  const start = active === null ? -1 : tabs.indexOf(active);
  for (let k = 1; k <= tabs.length; k++) {
    const id = tabs[(start + k + tabs.length) % tabs.length];
    if (!shown.has(id)) return id;
  }
  return null;
}
