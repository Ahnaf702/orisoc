import { useQuery } from "@tanstack/react-query";

import { api } from "../../api";
import { Field } from "../../components/ui";
import type { Playbook, PlaybookCondition, PlaybookStep } from "../../governance";
import type { ActionCatalog } from "../../soc";
import { OPS, TYPES } from "./flow";

const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

/** One step, with a field for each thing that it can hold. */
export function StepForm({ playbook, name, onChange }: { playbook: Playbook; name: string; onChange: (step: PlaybookStep) => void }) {
  const catalog = useQuery({ queryKey: ["response", "catalog"], staleTime: Infinity, queryFn: () => api.get<ActionCatalog>("/response/catalog") });
  const step = playbook.steps[name];
  if (!step) return null;
  const set = (change: Record<string, unknown>) => onChange({ ...step, ...change });
  const target = (label: string, value: unknown, save: (to: string) => void, mustBe = false) => (
    <Field label={label}>{(id) => <select id={id} value={String(value ?? "")} onChange={(e) => save(e.target.value)}>{!mustBe && <option value="">the run ends</option>}{Object.entries(playbook.steps).filter(([n]) => n !== name).map(([n, s]) => <option key={n} value={n}>{s.title}</option>)}</select>}</Field>
  );
  const text = (label: string, key: string, hint?: string, rows = 0) => (
    <Field label={label} hint={hint}>{(id) => rows ? <textarea id={id} className="text" rows={rows} value={String(step[key] ?? "")} onChange={(e) => set({ [key]: e.target.value })} /> : <input id={id} value={String(step[key] ?? "")} onChange={(e) => set({ [key]: e.target.value })} />}</Field>
  );
  const number = (label: string, key: string, min: number, max: number, hint?: string) => <Field label={label} hint={hint}>{(id) => <input id={id} type="number" min={min} max={max} value={Number(step[key] ?? min)} onChange={(e) => set({ [key]: Number(e.target.value) })} />}</Field>;
  const check = (label: string, key: string) => <label className="check"><input type="checkbox" checked={Boolean(step[key])} onChange={(e) => set({ [key]: e.target.checked })} />{label}</label>;
  const condition = (label: string, value: PlaybookCondition | null | undefined, save: (c: PlaybookCondition | null) => void) => (
    <fieldset><legend>{label}</legend>
      <label className="check"><input type="checkbox" checked={Boolean(value)} onChange={(e) => save(e.target.checked ? { field: "severity", op: "is", value: "" } : null)} />With a condition</label>
      {value && <div className="form-row"><Field label="Value of">{(id) => <input id={id} value={value.field} onChange={(e) => save({ ...value, field: e.target.value })} />}</Field><Field label="Compared">{(id) => <select id={id} value={value.op} onChange={(e) => save({ ...value, op: e.target.value })}>{OPS.map((o) => <option key={o} value={o}>{o.replaceAll("_", " ")}</option>)}</select>}</Field><Field label="With">{(id) => <input id={id} value={value.value} onChange={(e) => save({ ...value, value: e.target.value })} />}</Field></div>}
    </fieldset>
  );
  const answers = Object.entries(step.answers ?? {}), cases = (step.cases ?? []) as PlaybookCondition[], branches = Object.entries((step.branches ?? {}) as Record<string, string>);
  const swap = <T,>(list: T[], i: number, item: T) => list.map((v, j) => (i === j ? item : v));
  return (
    <div className="stack">
      <p className="hint">{TYPES[step.type] ?? step.type}, <code>{name}</code></p>
      {text("Title", "title")}
      {step.type === "action" && <>
        <Field label="Action">{(id) => <select id={id} value={String(step.action)} onChange={(e) => set({ action: e.target.value })}>{!catalog.data && <option>{String(step.action)}</option>}{catalog.data?.kinds.map((k) => <option key={k.kind} value={k.kind}>{k.title}</option>)}</select>}</Field>
        {text("On", "target", "{user}, {host}, {src_ip} or a fixed value")}
        <Field label="Carried out by" hint="Everything but a simulation waits for a second person, and for the settings of the server.">{(id) => <select id={id} value={String(step.adapter ?? "simulation")} onChange={(e) => set({ adapter: e.target.value })}>{["simulation", "platform", "webhook"].map((a) => <option key={a}>{a}</option>)}</select>}</Field>
        {check("Undo it when somebody stops the run", "undo_on_stop")}
      </>}
      {(step.type === "question" || step.type === "note") && text("Text", "text", "{user} and other values of the run are put in.", 4)}
      {step.type === "note" && check("Make a task of it", "as_task")}
      {step.type === "question" && <>
        {answers.map(([answer, to], i) => <div key={i} className="form-row"><Field label={`Answer ${i + 1}`}>{(id) => <input id={id} value={answer} onChange={(e) => set({ answers: Object.fromEntries(swap(answers, i, [e.target.value, to])) })} />}</Field>{target("leads to", to, (v) => set({ answers: Object.fromEntries(swap(answers, i, [answer, v])) }))}<button type="button" className="link" disabled={answers.length < 2} aria-label={`Remove the answer ${answer}`} onClick={() => set({ answers: Object.fromEntries(answers.filter((_, j) => j !== i)) })}>Remove</button></div>)}
        <div className="actions"><button type="button" disabled={answers.length >= 8} onClick={() => set({ answers: { ...step.answers, [`Answer ${answers.length + 1}`]: "" } })}>Add an answer</button></div>
        {check("Only a person who may approve actions can answer", "needs_approver")}
        {number("Minutes to wait for an answer", "timeout_minutes", 0, 20160, "0: as long as it takes")}{Boolean(step.timeout_minutes) && target("Without an answer", step.on_timeout, (v) => set({ on_timeout: v }))}
      </>}
      {step.type === "branch" && <>
        {cases.map((c, i) => <fieldset key={i}><legend>Condition {i + 1}</legend><div className="form-row"><Field label="Value of">{(id) => <input id={id} value={c.field} onChange={(e) => set({ cases: swap(cases, i, { ...c, field: e.target.value }) })} />}</Field><Field label="Compared">{(id) => <select id={id} value={c.op} onChange={(e) => set({ cases: swap(cases, i, { ...c, op: e.target.value }) })}>{OPS.map((o) => <option key={o} value={o}>{o.replaceAll("_", " ")}</option>)}</select>}</Field><Field label="With">{(id) => <input id={id} value={c.value} onChange={(e) => set({ cases: swap(cases, i, { ...c, value: e.target.value }) })} />}</Field></div>
          {target("leads to", c.next, (v) => set({ cases: swap(cases, i, { ...c, next: v }) }))}<button type="button" className="link" disabled={cases.length < 2} onClick={() => set({ cases: cases.filter((_, j) => j !== i) })}>Remove the condition</button></fieldset>)}
        <div className="actions"><button type="button" onClick={() => set({ cases: [...cases, { field: "severity", op: "is", value: "", next: "" }] })}>Add a condition</button></div>
      </>}
      {step.type === "wait" && number("Minutes", "minutes", 1, 20160)}
      {step.type === "callback" && number("Minutes to wait for the other system", "timeout_minutes", 1, 20160)}
      {step.type === "parallel" && <>
        {branches.map(([label, to], i) => <div key={i} className="form-row"><Field label={`Way ${i + 1}`}>{(id) => <input id={id} value={label} pattern="[a-z][a-z0-9_]*" onChange={(e) => set({ branches: Object.fromEntries(swap(branches, i, [e.target.value, to])) })} />}</Field>{target("begins with", to, (v) => set({ branches: Object.fromEntries(swap(branches, i, [label, v])) }), true)}<button type="button" className="link" disabled={branches.length < 3} onClick={() => set({ branches: Object.fromEntries(branches.filter((_, j) => j !== i)) })}>Remove</button></div>)}
        <div className="actions"><button type="button" disabled={branches.length >= 8} onClick={() => set({ branches: { ...Object.fromEntries(branches), [`way_${branches.length + 1}`]: Object.keys(playbook.steps).find((n) => n !== name) ?? "" } })}>Add a way</button></div>
        <Field label="It goes on when">{(id) => <select id={id} value={String(step.join)} onChange={(e) => set({ join: e.target.value })}><option value="all">all ways are done</option><option value="any">the first way is done</option></select>}</Field>{number("Minutes at most", "timeout_minutes", 0, 20160, "0: no limit")}
      </>}
      {step.type === "loop" && <>{target("Begin each time with", step.body, (v) => set({ body: v }), true)}<div className="form-row">{number("Times at most", "times", 1, 20)}{number("Minutes between", "pause_minutes", 0, 1440)}</div>{condition("Until", step.until as PlaybookCondition | null, (c) => set({ until: c }))}</>}
      {step.type === "subflow" && text("Name of the playbook that is in use", "playbook")}
      {step.type === "window" && <>{text("Time zone", "timezone")}<div className="form-row">{number("Opens at", "opens", 0, 23)}{number("Closes at", "closes", 1, 24)}</div>
        <fieldset><legend>Days</legend><div className="checks">{DAYS.map((d, i) => <label key={d} className="check"><input type="checkbox" checked={((step.days ?? []) as number[]).includes(i)} onChange={(e) => set({ days: e.target.checked ? [...(step.days as number[]), i].sort() : (step.days as number[]).filter((v) => v !== i) })} />{d}</label>)}</div></fieldset>{condition("Does not wait when", step.unless as PlaybookCondition | null, (c) => set({ unless: c }))}</>}
      {step.type === "check" && <>{text("Search", "query", "It only reads. {user} and other values are put in as quoted text.")}<div className="form-row">{number("Minutes back", "minutes", 1, 43200)}{number("From this number on", "at_least", 1, 1000000)}</div>{check("Only events after the run began", "after")}{target("When found", step.found, (v) => set({ found: v }))}</>}
      {step.type !== "question" && target(step.type === "branch" || step.type === "check" ? "Otherwise" : "Then", step.next, (v) => set({ next: v }))}
      {"on_failure" in step && target("If it fails", step.on_failure, (v) => set({ on_failure: v }))}
    </div>
  );
}
