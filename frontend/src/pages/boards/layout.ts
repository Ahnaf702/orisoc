import type { Widget } from "../../console";

export const COLUMNS = 12;
const clamp = (n: number, low: number, high: number) => Math.min(high, Math.max(low, n));
const share = (a: Widget, b: Widget) => a.x < b.x + b.w && b.x < a.x + a.w;
const byPlace = (a: Widget, b: Widget) => a.y - b.y || a.x - b.x;

/** Lays the widgets out from the top without holes. The one that somebody moved goes before those whose middle it has not passed. */
export function settle(widgets: Widget[], moved?: Widget): Widget[] {
  const others = widgets.filter((w) => w.id !== moved?.id).sort(byPlace);
  const order = moved ? [...others.filter((w) => w.y + w.h / 2 < moved.y), moved, ...others.filter((w) => w.y + w.h / 2 >= moved.y)] : others;
  const placed: Widget[] = [];
  for (const w of order) placed.push({ ...w, y: Math.max(0, ...placed.filter((p) => share(p, w)).map((p) => p.y + p.h)) });
  return placed.sort(byPlace);
}

/** To a column and a row, as when somebody drags it there. */
export function moveTo(widgets: Widget[], id: string, x: number, y: number): Widget[] {
  const w = widgets.find((v) => v.id === id);
  return w ? settle(widgets, { ...w, x: clamp(x, 0, COLUMNS - w.w), y: Math.max(0, y) }) : widgets;
}

/** One step with the keyboard. Up and down pass the next widget, because a single row would change nothing. */
export function step(widgets: Widget[], id: string, way: "left" | "right" | "up" | "down"): Widget[] {
  const w = widgets.find((v) => v.id === id);
  if (!w) return widgets;
  if (way === "left") return moveTo(widgets, id, w.x - 1, w.y);
  if (way === "right") return moveTo(widgets, id, w.x + 1, w.y);
  const near = widgets.filter((v) => v.id !== id && share(v, w)).sort(byPlace);
  const next = way === "down" ? near.find((v) => v.y >= w.y + w.h) : near.filter((v) => v.y + v.h <= w.y).at(-1);
  if (!next) return widgets;
  return moveTo(widgets, id, w.x, way === "down" ? next.y + next.h / 2 + 0.5 : next.y);
}

export function resize(widgets: Widget[], id: string, width: number, height: number): Widget[] {
  const w = widgets.find((v) => v.id === id);
  return w ? settle(widgets, { ...w, w: clamp(width, 1, COLUMNS - w.x), h: clamp(height, 1, 20) }) : widgets;
}

const newId = () => crypto.randomUUID().replaceAll("-", "").slice(0, 12);
const below = (widgets: Widget[]) => Math.max(0, ...widgets.map((w) => w.y + w.h));

export const add = (widgets: Widget[], w: Omit<Widget, "id" | "x" | "y">): Widget[] => settle([...widgets, { ...w, id: newId(), x: 0, y: below(widgets) }]);

/** The copy stands right after the original. */
export function duplicate(widgets: Widget[], id: string): Widget[] {
  const w = widgets.find((v) => v.id === id);
  if (!w) return widgets;
  const beside = w.x + 2 * w.w <= COLUMNS && !widgets.some((v) => v.id !== id && v.y < w.y + w.h && w.y < v.y + v.h && v.x < w.x + 2 * w.w && v.x + v.w > w.x + w.w);
  const copy = { ...w, id: newId(), title: `${w.title} (copy)`.slice(0, 120), x: beside ? w.x + w.w : w.x };
  return settle([...widgets, copy], { ...copy, y: beside ? w.y : w.y + w.h / 2 + 0.5 });
}

// --- undo ---------------------------------------------------------------------------------------

export interface Edits<T> { past: T[]; now: T; next: T[]; key: string }
export const begin = <T,>(now: T): Edits<T> => ({ past: [], now, next: [], key: "" });
/** Changes with the same key, such as the letters of one title, are undone together. */
export const change = <T,>(e: Edits<T>, now: T, key = ""): Edits<T> =>
  key && key === e.key ? { ...e, now, next: [] } : { past: [...e.past.slice(-99), e.now], now, next: [], key };
export const undo = <T,>(e: Edits<T>): Edits<T> => {
  const before = e.past.at(-1);
  return before === undefined ? e : { past: e.past.slice(0, -1), now: before, next: [e.now, ...e.next], key: "" };
};
export const redo = <T,>(e: Edits<T>): Edits<T> => {
  const [after, ...next] = e.next;
  return after === undefined ? e : { past: [...e.past, e.now], now: after, next, key: "" };
};
