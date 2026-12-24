/**
 * Series colors. The eight slots are ordered so that neighbours stay distinct for people
 * with color vision deficiency; the hex values are in styles.css.
 *
 * A value keeps its slot while it stays on screen, so filtering never repaints the others.
 */
const SLOTS = 8;
const assigned = new Map<string, Map<string, number>>();

export function seriesColors(scope: string, names: string[]): Record<string, string> {
  const slots = assigned.get(scope) ?? new Map<string, number>();
  assigned.set(scope, slots);
  for (const name of slots.keys()) if (!names.includes(name)) slots.delete(name);
  const colors: Record<string, string> = {};
  for (const name of names) {
    if (name === "Other") {
      colors[name] = "var(--series-other)";
      continue;
    }
    let slot = slots.get(name);
    if (slot === undefined) {
      const used = new Set(slots.values());
      slot = Array.from({ length: SLOTS }, (_, i) => i).find((i) => !used.has(i)) ?? 0;
      slots.set(name, slot);
    }
    colors[name] = `var(--series-${slot + 1})`;
  }
  return colors;
}
