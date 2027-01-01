import type { Playbook, PlaybookCondition, PlaybookStep } from "../../governance";

export const TYPES: Record<string, string> = {
  action: "Ask for an action", question: "Ask a person", branch: "Decide by a value", wait: "Wait", note: "Write a note", callback: "Wait for another system",
  parallel: "Several ways at once", loop: "Do it again", subflow: "Another playbook", window: "Wait for the maintenance window", check: "Look into the logs",
};
export const OPS = ["is", "is_not", "in", "at_least", "contains", "exists"];

export interface Way { label: string; to: string; kind: "next" | "other" | "inside" }

/** Every way out of a step. A way without a step ends the run. */
export function ways(s: PlaybookStep): Way[] {
  const found: Way[] = [];
  const add = (label: string, to: unknown, kind: Way["kind"] = "other") => typeof to === "string" && to && found.push({ label, to, kind });
  for (const [answer, to] of Object.entries(s.answers ?? {})) add(answer, to);
  for (const c of (s.cases ?? []) as PlaybookCondition[]) add(`${c.field} ${c.op.replaceAll("_", " ")} ${c.value}`, c.next);
  add("when found", s.found);
  for (const [name, to] of Object.entries((s.branches ?? {}) as Record<string, string>)) add(name, to, "inside");
  add("each time", s.body, "inside");
  add(s.type === "branch" || s.type === "check" ? "otherwise" : "then", s.next, "next");
  add("if it fails", s.on_failure);
  add("without an answer", s.on_timeout);
  return found;
}

/** The steps in the order in which they can be reached. What nothing leads to comes last. */
export function inOrder(playbook: Playbook): { name: string; step: PlaybookStep; isLost: boolean }[] {
  const order: string[] = [];
  const open = [playbook.start];
  while (open.length) {
    const name = open.shift() ?? "";
    const step = playbook.steps[name];
    if (!step || order.includes(name)) continue;
    order.push(name);
    open.push(...ways(step).map((w) => w.to));
  }
  const lost = Object.keys(playbook.steps).filter((n) => !order.includes(n));
  return [...order, ...lost].flatMap((name) => {
    const step = playbook.steps[name];
    return step ? [{ name, step, isLost: lost.includes(name) }] : [];
  });
}

export interface Place { name: string; step: PlaybookStep; x: number; y: number; isLost: boolean }
/** Rows from the top to the bottom: each step stands below the one that first leads to it. */
export function layout(playbook: Playbook): { places: Place[]; rows: number; columns: number } {
  const order = inOrder(playbook);
  // Ways that lead back to a step on the same path are no reason to stand lower.
  const back = new Set<string>(), seen = new Set<string>();
  const follow = (name: string, path: string[]) => {
    seen.add(name);
    for (const { to } of ways(playbook.steps[name] ?? { type: "", title: "" })) {
      if (path.includes(to) || to === name) back.add(`${name}>${to}`);
      else if (!seen.has(to)) follow(to, [...path, name]);
    }
  };
  follow(playbook.start, []);
  const row = new Map([[playbook.start, 0]]);
  for (let pass = 0; pass <= order.length; pass++) {
    let moved = false;
    for (const { name, step } of order) for (const { to } of ways(step)) {
      const want = (row.get(name) ?? -1) + 1;
      if (want > 0 && to !== playbook.start && !back.has(`${name}>${to}`) && want > (row.get(to) ?? 0)) {
        row.set(to, want);
        moved = true;
      }
    }
    if (!moved) break;
  }
  const last = Math.max(0, ...row.values());
  const used = new Map<number, number>();
  const places = order.map(({ name, step, isLost }) => {
    const y = isLost ? last + 1 : row.get(name) ?? 0;
    const x = used.get(y) ?? 0;
    used.set(y, x + 1);
    return { name, step, x, y, isLost };
  });
  return { places, rows: Math.max(0, ...places.map((p) => p.y)) + 1, columns: Math.max(1, ...used.values()) };
}

const BLANK: Record<string, Partial<PlaybookStep>> = {
  action: { action: "create_ticket", target: "{title}", adapter: "simulation", on_failure: "" }, question: { text: "What did you find?", answers: { Yes: "", No: "" }, needs_approver: false, timeout_minutes: 0, on_timeout: "" },
  branch: { cases: [{ field: "severity", op: "is", value: "critical", next: "" }] }, wait: { minutes: 30 }, note: { text: "Write something here.", as_task: false }, callback: { timeout_minutes: 60, on_failure: "" },
  parallel: { branches: {}, join: "all", timeout_minutes: 0, on_failure: "" }, loop: { body: "", times: 3, until: null, pause_minutes: 0, on_failure: "" }, subflow: { playbook: "", on_failure: "" },
  window: { timezone: "UTC", days: [0, 1, 2, 3, 4, 5, 6], opens: 22, closes: 4, unless: null }, check: { query: "user:{user}", minutes: 60, after: true, at_least: 1, found: "" },
};

/** A new step right after another one. What came next comes after the new one. */
export function addAfter(playbook: Playbook, after: string, type: string): [Playbook, string] {
  let n = 1;
  while (`step_${n}` in playbook.steps) n++;
  const name = `step_${n}`;
  const before = playbook.steps[after];
  const step = { ...BLANK[type], type, title: TYPES[type] ?? type, next: typeof before?.next === "string" ? before.next : "" } as PlaybookStep;
  const steps = { ...playbook.steps, [name]: step };
  if (type === "parallel" || type === "loop") {
    // Both need something to do from the beginning.
    const inner = (title: string): PlaybookStep => ({ type: "note", title, text: "Write something here.", next: "" });
    if (type === "loop") {
      steps[`${name}_each`] = inner("Each time");
      step.body = `${name}_each`;
    } else {
      steps[`${name}_one`] = inner("First way");
      steps[`${name}_two`] = inner("Second way");
      step.branches = { first: `${name}_one`, second: `${name}_two` };
    }
  }
  if (before) steps[after] = { ...before, next: name };
  return [{ ...playbook, steps }, name];
}

/** Takes a step away. What led to it leads to what came next. */
export function removeStep(playbook: Playbook, name: string): Playbook {
  const gone = playbook.steps[name];
  const next = typeof gone?.next === "string" && gone.next !== name ? gone.next : "";
  const to = (v: unknown) => (v === name ? next : v);
  const steps = Object.fromEntries(Object.entries(playbook.steps).filter(([n]) => n !== name).map(([n, s]) => {
    const step = { ...s, next: to(s.next) } as PlaybookStep;
    for (const key of ["on_failure", "on_timeout", "found", "body"]) if (key in step) step[key] = to(step[key]);
    if (s.answers) step.answers = Object.fromEntries(Object.entries(s.answers).map(([a, t]) => [a, to(t) as string]));
    if (s.cases) step.cases = (s.cases as PlaybookCondition[]).map((c) => ({ ...c, next: to(c.next) as string }));
    if (s.branches) step.branches = Object.fromEntries(Object.entries(s.branches as Record<string, string>).filter(([, t]) => t !== name));
    return [n, step];
  }));
  return { ...playbook, steps, start: playbook.start === name ? next || Object.keys(steps)[0] || "" : playbook.start };
}
