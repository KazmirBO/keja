// Screen split of sessions: the pane tree and the drop zones of a tab, without state and without
// DOM.
//
// The layout is a binary tree: a leaf (`pane`) shows one tab, a node (`split`) divides its area
// into two parts horizontally (`row`, panes side by side) or vertically (`column`, one above the
// other). `ratio` is the share of the first part (`a`, left or top). The functions do not modify
// their input and tolerate an inconsistent tree (a tab that does not exist, duplicates, a bad
// ratio).

/** `row`: panes side by side (split to the right), `column`: one above the other (split down). */
export type Dir = 'row' | 'column';

export type Layout =
  | { kind: 'pane'; tab: string }
  | { kind: 'split'; dir: Dir; ratio: number; a: Layout; b: Layout };

/** Rectangle in fractions of the session area (0..1). */
export interface Rect { x: number; y: number; w: number; h: number }

export interface Size { width: number; height: number }

/** Most panes at once. */
export const MAX_PANES = 4;

/**
 * Smallest pane in pixels: about 30 columns and 9 rows of the terminal with the default font. With a
 * 640 x 480 window (the minimum) and the sidebar collapsed to icons two panes still fit side by side
 * or one above the other. A split after which a pane would be smaller is rejected.
 */
export const MIN_PANE: Size = { width: 240, height: 160 };

/** Step of the ratio change with an arrow key on the boundary handle. */
export const RATIO_STEP = 0.02;

/**
 * Gap between neighboring panes in pixels. It holds the strip of the boundary handle (`dividerStyle`),
 * so the handle does not cover the edge of the terminal or the RDP desktop. The `MIN_PANE` check
 * measures the size without it.
 */
export const PANE_GAP = 8;

const FULL: Rect = { x: 0, y: 0, w: 1, h: 1 };

/** Fraction of the session area as a percentage for the style. */
function pct(v: number): string {
  return `${+(v * 100).toFixed(4)}%`;
}

export function pane(tab: string): Layout {
  return { kind: 'pane', tab };
}

/** Ratio without infinite and extreme values: always in the range (0, 1). */
function saneRatio(r: unknown): number {
  return typeof r === 'number' && Number.isFinite(r) ? Math.min(0.95, Math.max(0.05, r)) : 0.5;
}

/** Tabs of the panes in reading order (left to right, top to bottom). */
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
 * Tree cleaned of inconsistencies: leaves with a tab outside `tabs` and repeated leaves disappear (a
 * node with one child collapses to it), the ratio returns to the range, and objects of unknown shape
 * are skipped. It does not keep leaves beyond `MAX_PANES` either. Returns `null` when no pane
 * remains.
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
 * Removes the pane of a tab; the neighboring part of the tree takes its place. `next` is the tab
 * that takes over focus (the first pane of the part that took the place), or `null` when the tab
 * was not in the layout.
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

/** Replaces the tab in a pane. A tab already visible in another pane moves (the old pane collapses). */
export function replacePane(layout: Layout, target: string, tab: string): Layout {
  if (target === tab || !contains(layout, target)) return layout;
  const base = contains(layout, tab) ? removePane(layout, tab).layout : layout;
  // Unreachable: `removePane` takes only `tab` leaves, and the `target` leaf (other than `tab`)
  // stays. The check stays for the type (`removePane` returns `null` for an empty result).
  if (!base) return layout;
  const walk = (n: Layout): Layout =>
    n.kind === 'pane' ? (n.tab === target ? pane(tab) : n) : { ...n, a: walk(n.a), b: walk(n.b) };
  return walk(base);
}

/** Rectangles of the panes in fractions of the session area, in the order of `panes`. */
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
 * Splits the pane of the tab `target` and shows the tab `tab` in the new pane: before it (`before`: to
 * the left or above) or after it. A tab visible in another pane moves. Errors: `missing` (there is no
 * `target` pane), `same` (the tab would split its own pane), `limit` (more than `MAX_PANES` panes),
 * `small` (one of the two new panes would be smaller than `min` with the area `stage`).
 */
export function splitPane(
  layout: Layout, target: string, tab: string, dir: Dir, before: boolean, stage: Size, min: Size = MIN_PANE,
): SplitResult {
  if (!contains(layout, target)) return { error: 'missing' };
  if (target === tab) return { error: 'same' };
  const base = contains(layout, tab) ? removePane(layout, tab).layout : layout;
  // Unreachable, as in `replacePane`: the `target` leaf stays after `tab` is removed. A check for
  // the type.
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

/** Smallest size of a subtree in pixels at which each of its panes has at least `min`. */
function minSize(n: Layout, min: Size): Size {
  if (n.kind === 'pane') return min;
  const a = minSize(n.a, min);
  const b = minSize(n.b, min);
  return n.dir === 'row'
    ? { width: a.width + b.width, height: Math.max(a.height, b.height) }
    : { width: Math.max(a.width, b.width), height: a.height + b.height };
}

/**
 * Node under the path (`a`/`b` from the root) and its rectangle; `null` when the path does not lead to a
 * split node.
 */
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
 * Range of the ratio of the node under `path` at which the panes on both sides have at least `min`.
 * When the area is too small for both minimums (e.g. after shrinking the window), the range is a
 * single point: the ratio of the minimums of both sides.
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

/**
 * Sets the ratio of the node under `path`, clamped to `ratioRange`. A bad path leaves the layout
 * unchanged.
 */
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
  /** Path of the node (`a`/`b` from the root), for `setRatio`. */
  path: string;
  dir: Dir;
  ratio: number;
  /** Area divided by the node; the boundary lies at `ratio` of its width (`row`) or height. */
  rect: Rect;
}

/** Boundary handles: one per split node. */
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

/** Next (`1`) or previous (`-1`) pane in reading order, wrapping around; `null` without a split. */
export function neighborPane(layout: Layout | null, tab: string | null, delta: 1 | -1): string | null {
  const list = panes(layout);
  if (list.length < 2) return null;
  const i = tab === null ? -1 : list.indexOf(tab);
  if (i < 0) return list[0];
  return list[(i + delta + list.length) % list.length];
}

/**
 * Where the view of a tab lies and whether it is visible: `rect` `null` means the whole session
 * area.
 */
export interface Placement { rect: Rect | null; visible: boolean }

/**
 * Position of the view of a tab. Without a split only the focused tab is visible. When zoomed the
 * focused pane takes the whole area and the other panes are hidden but keep their size (the RDP
 * desktop does not change resolution then). Tabs outside the layout are hidden and take the whole
 * area, as before.
 */
export function placement(layout: Layout | null, zoomed: boolean, active: string | null, tab: string, all = rects(layout)): Placement {
  if (!layout || !all.has(active ?? '')) return { rect: null, visible: tab === active };
  const rect = all.get(tab) ?? null;
  if (zoomed) return { rect: tab === active ? null : rect, visible: tab === active };
  return { rect, visible: rect !== null };
}

/** Position style (percentages of the session area) for `rect`; empty text means the whole area. */
export function rectStyle(rect: Rect | null): string {
  if (!rect) return '';
  return `left: ${pct(rect.x)}; top: ${pct(rect.y)}; width: ${pct(rect.w)}; height: ${pct(rect.h)};`;
}

const EDGE = 1e-6;

/**
 * Style of a pane in a split: like `rectStyle`, but edges lying inside the session area are pulled
 * back by half of `gap`, so a gap for the boundary handle remains between panes. Edges at the
 * border of the area stay in place. Empty text means the whole area.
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

/** Boundary handle: a strip of width `gap` centered on the split line, that is exactly in the gap between panes. */
export function dividerStyle(h: Handle, ratio: number, gap = PANE_GAP): string {
  const half = gap / 2;
  return h.dir === 'row'
    ? `left: calc(${pct(h.rect.x + h.rect.w * ratio)} - ${half}px); top: ${pct(h.rect.y)}; width: ${gap}px; height: ${pct(h.rect.h)};`
    : `top: calc(${pct(h.rect.y + h.rect.h * ratio)} - ${half}px); left: ${pct(h.rect.x)}; height: ${gap}px; width: ${pct(h.rect.w)};`;
}

/**
 * Ratio of the boundary `h` for a pointer at the point `(x, y)` (fractions of the session area),
 * clamped to `ratioRange`. `null` when the handle is not in the layout or the divided area has no
 * size.
 */
export function pointerRatio(layout: Layout, h: Handle, x: number, y: number, stage: Size, min: Size = MIN_PANE): number | null {
  const raw = h.dir === 'row' ? (x - h.rect.x) / h.rect.w : (y - h.rect.y) / h.rect.h;
  const range = ratioRange(layout, h.path, stage, min);
  if (!range || !Number.isFinite(raw)) return null;
  return Math.min(range.hi, Math.max(range.lo, raw));
}

/**
 * Pane numbers (from 1, in the order of `panes`) on both sides of the boundary `h`, e.g. `1` and
 * `2-3`. The panes of a subtree lie next to each other in that order, so a range is enough. For the
 * handle description.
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
 * Pane under the point `(x, y)` (fractions of the session area) and its rectangle. Without a split,
 * when zoomed and with the focused tab outside the layout (as in `placement`) the only pane is the
 * focused tab over the whole area. A point on a boundary belongs to the first pane in reading order.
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

/**
 * Drop zone in a pane: an edge splits the pane in that direction, the center puts the tab into the
 * pane.
 */
export type Zone = 'left' | 'right' | 'top' | 'bottom' | 'center';

/** Width of the edge strip: a quarter of the pane side, at most 160 px. */
export function edgeBand(side: number): number {
  return Math.min(side * 0.25, 160);
}

/**
 * Zone for the point `(x, y)` in a pane with the rectangle `r` (in pixels). In a corner, where the
 * strips overlap, the edge that is closer relative to the width of its strip wins.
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

/**
 * Preview in fractions: the part of the pane rectangle `r` that the tab will take after a drop in
 * the zone.
 */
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
 * Result of dropping the tab `tab` on the zone `zone` of the pane `target`. Without a split (`layout`
 * `null`) the only pane is the focused tab `active`. The center puts the tab into the pane (a tab from
 * another pane moves), an edge splits the pane. Dropping a tab on its own pane gives the error `same`.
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

/** First tab after `active` (in the order of `tabs`, wrapping around) that is not in the layout. */
export function nextHiddenTab(tabs: readonly string[], layout: Layout | null, active: string | null): string | null {
  const shown = new Set(layout ? panes(layout) : active !== null ? [active] : []);
  const start = active === null ? -1 : tabs.indexOf(active);
  for (let k = 1; k <= tabs.length; k++) {
    const id = tabs[(start + k + tabs.length) % tabs.length];
    if (!shown.has(id)) return id;
  }
  return null;
}
