import { useState } from "react";

import { api } from "../../api";
import { useChange } from "../../components/forms";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Status, Tabs } from "../../components/ui";
import type { DryRun, Playbook, PlaybookExample, Stored } from "../../governance";
import { useCan, useSession } from "../../session";
import { addAfter, inOrder, removeStep, TYPES, ways } from "./flow";
import { Flow } from "./Flow";
import { StepForm } from "./StepForm";

const EMPTY: PlaybookExample = { name: "By hand", context: { user: "anna", host: "ws-1", src_ip: "203.0.113.9", severity: "high", title: "Example" }, answers: {}, actions: {}, found: {}, callbacks: {} };
const ENDS = { done: { kind: "good", label: "It comes to its end" }, failed: { kind: "bad", label: "It fails" }, not_started: { kind: "idle", label: "It does not start" } } as const;

/** Goes through the steps with invented answers. Nothing is asked for, and nothing is written. */
export function DryRunPanel({ playbook, examples = [], onPath }: { playbook: () => Playbook; examples?: PlaybookExample[]; onPath?: (steps: string[]) => void }) {
  const [text, setText] = useState(() => JSON.stringify(examples[0] ?? EMPTY, null, 2));
  const run = useChange(async () => {
    let example: PlaybookExample;
    try {
      example = JSON.parse(text) as PlaybookExample;
    } catch {
      throw new Error("The example is not valid JSON.");
    }
    return api.post<DryRun>("/playbooks/dry-run", { playbook: playbook(), example });
  }, [], (r) => onPath?.(r.path.map((p) => p.step)));
  const r = run.data;
  return (
    <section className="stack">
      <p className="hint">A dry run follows the steps with invented answers. It asks for no action and touches no case.</p>
      {examples.length > 0 && <Field label="Example">{(id) => <select id={id} onChange={(e) => setText(JSON.stringify(examples[Number(e.target.value)], null, 2))}>{examples.map((x, i) => <option key={x.name} value={i}>{x.name}</option>)}</select>}</Field>}
      <Field label="What the world answers" hint="answers: by question. actions: done, rejected or failed, by step. found: how many records, by check.">{(id) => <textarea id={id} className="code" rows={9} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
      <div className="actions"><button type="button" disabled={run.isPending} onClick={() => run.mutate(undefined)}>Try it</button></div>
      <ErrorNote error={run.error} />
      {r && <><p><Status kind={ENDS[r.status].kind}>{ENDS[r.status].label}</Status> {r.why}</p>
        <Rows head={["Step", "Kind", "Result"]} empty="No step." rows={r.path.map((p, i) => ({ key: String(i), cells: [<>{p.title}{p.inside && <span className="sub">inside {p.inside}</span>}</>, TYPES[p.type] ?? p.type, p.result] }))} />
        {r.actions.length > 0 && <p className="hint">It would ask for: {r.actions.map((a) => `${a.action.replaceAll("_", " ")} on ${a.target} (${a.adapter})`).join(", ")}</p>}</>}
    </section>
  );
}

export function Editor({ record, example, onClose }: { record: Stored<Playbook> | null; example: Playbook; onClose: () => void }) {
  const canWrite = useCan("response:request"), canPublish = useCan("response:approve");
  const { user } = useSession();
  const [playbook, setPlaybook] = useState<Playbook>(record?.data ?? example);
  const [name, setName] = useState(record?.name ?? "");
  const [view, setView] = useState<"picture" | "list" | "text" | "start" | "try">("picture");
  const [chosen, setChosen] = useState(playbook.start);
  const [text, setText] = useState<string | null>(null);
  const [done, setDone] = useState<string[]>([]);
  const [adding, setAdding] = useState("note");
  const read = (): Playbook => {
    if (text === null) return playbook;
    try {
      return JSON.parse(text) as Playbook;
    } catch (error) {
      throw new Error(`The definition is not valid JSON: ${error instanceof Error ? error.message : ""}`, { cause: error });
    }
  };
  const save = useChange(async () => {
    const body = { name, playbook: read(), version: record?.version ?? 0 };
    return record ? api.put(`/playbooks/${record.id}`, body) : api.post("/playbooks", body);
  }, ["playbooks"], onClose);
  const check = useChange(async () => api.post<{ step: string; action: string; problem: string }[]>("/playbooks/check", { name: name || "draft", playbook: read() }), []);
  const publish = useChange(() => api.post(`/playbooks/${record?.id ?? ""}/publish`, { version: record?.version }), ["playbooks"], onClose);
  const show = (next: typeof view) => {
    if (view === "text" && text !== null) {
      try {
        const now = read();
        if (!now.steps?.[now.start]) throw new Error("The definition has no first step.");
        setPlaybook(now);
        setText(null);
      } catch {
        return check.mutate(undefined); // says what is wrong, and the text stays
      }
    }
    setView(next);
  };
  const change = (next: Playbook) => {
    setPlaybook(next);
    setDone([]);
  };
  const t = playbook.trigger;
  const setTrigger = (part: Partial<typeof t>) => change({ ...playbook, trigger: { ...t, ...part } });
  const lines = (value: string) => value.split("\n").map((l) => l.trim()).filter(Boolean);
  const order = inOrder(playbook);
  const step = (
    <section className="stack step-side" aria-label="The chosen step">
      <StepForm playbook={playbook} name={chosen} onChange={(s) => change({ ...playbook, steps: { ...playbook.steps, [chosen]: s } })} />
      {canWrite && <><div className="actions"><select aria-label="Kind of the new step" value={adding} onChange={(e) => setAdding(e.target.value)}>{Object.entries(TYPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <button type="button" onClick={() => {
          const [next, made] = addAfter(playbook, chosen, adding);
          change(next);
          setChosen(made);
        }}>Add it after this step</button></div>
        <div className="actions">{playbook.start !== chosen && <button type="button" onClick={() => change({ ...playbook, start: chosen })}>Begin with this step</button>}
          {order.length > 1 && <ConfirmButton label="Remove this step" confirm="Remove it" onConfirm={() => {
            const next = removeStep(playbook, chosen);
            change(next);
            setChosen(next.start);
          }} />}</div></>}
    </section>
  );
  return (
    <Dialog wide title={record ? record.name : "New playbook"} onClose={onClose}>
      <div className="form-row"><Field label="Name">{(id) => <input id={id} required value={name} readOnly={!canWrite} onChange={(e) => setName(e.target.value)} />}</Field><Field label="What it is for">{(id) => <input id={id} value={playbook.description} readOnly={!canWrite} onChange={(e) => change({ ...playbook, description: e.target.value })} />}</Field></div>
      <Tabs label="View" value={view} onChange={show} options={[{ value: "picture", label: "Picture" }, { value: "list", label: "List" }, { value: "start", label: "Start and recovery" }, { value: "try", label: "Dry run" }, { value: "text", label: "Definition" }]} />
      {view === "picture" && <div className="flow-side"><Flow playbook={playbook} chosen={chosen} done={done} onChoose={setChosen} />{step}</div>}
      {view === "list" && <div className="flow-side"><ol className="steps">{order.map(({ name: n, step: s, isLost }) => <li key={n}><button type="button" className="link" aria-pressed={n === chosen} onClick={() => setChosen(n)}>{s.title}</button> <span className="quiet-text">{TYPES[s.type] ?? s.type}</span>{isLost && <Status kind="bad">nothing leads to it</Status>}{ways(s).map((w) => <span key={w.label + w.to} className="sub">{w.label}: {playbook.steps[w.to]?.title ?? "a step that is not there"}</span>)}{ways(s).length === 0 && <span className="sub">the run ends</span>}</li>)}</ol>{step}</div>}
      {view === "start" && <div className="columns">
        <section className="stack"><h3>What starts it</h3><p className="hint">Without anything here, only people start it.</p>
          <Field label="Alerts of these rules">{(id) => <textarea id={id} className="text" rows={3} value={t.rules.join("\n")} onChange={(e) => setTrigger({ rules: lines(e.target.value) })} />}</Field>
          <div className="form-row"><Field label="Alerts from this severity on">{(id) => <select id={id} value={t.min_severity} onChange={(e) => setTrigger({ min_severity: e.target.value })}>{["", "low", "medium", "high", "critical"].map((s) => <option key={s} value={s}>{s || "no alert"}</option>)}</select>}</Field>
            <Field label="New cases from this severity on">{(id) => <select id={id} value={t.cases_from ?? ""} onChange={(e) => setTrigger({ cases_from: e.target.value })}>{["", "low", "medium", "high", "critical"].map((s) => <option key={s} value={s}>{s || "no case"}</option>)}</select>}</Field></div>
          <div className="form-row"><Field label="Once per" hint="A value such as user. Empty: each alert">{(id) => <input id={id} value={t.once_per ?? ""} onChange={(e) => setTrigger({ once_per: e.target.value })} />}</Field><Field label="in minutes">{(id) => <input id={id} type="number" min={0} max={43200} value={t.once_minutes ?? 0} onChange={(e) => setTrigger({ once_minutes: Number(e.target.value) })} />}</Field></div>
          <label className="check"><input type="checkbox" checked={t.open_case} onChange={(e) => setTrigger({ open_case: e.target.checked })} />Open a case for an alert that is in none</label>
          <label className="check"><input type="checkbox" checked={Boolean(t.timetable)} onChange={(e) => setTrigger({ timetable: e.target.checked ? { every: "day", hour: 6, day: 0, timezone: "UTC" } : null })} />At fixed times</label>
          {t.timetable && <div className="form-row"><Field label="Each">{(id) => <select id={id} value={t.timetable?.every} onChange={(e) => t.timetable && setTrigger({ timetable: { ...t.timetable, every: e.target.value } })}>{["hour", "day", "week"].map((v) => <option key={v}>{v}</option>)}</select>}</Field><Field label="Hour">{(id) => <input id={id} type="number" min={0} max={23} value={t.timetable?.hour} onChange={(e) => t.timetable && setTrigger({ timetable: { ...t.timetable, hour: Number(e.target.value) } })} />}</Field><Field label="Time zone">{(id) => <input id={id} value={t.timetable?.timezone} onChange={(e) => t.timetable && setTrigger({ timetable: { ...t.timetable, timezone: e.target.value } })} />}</Field></div>}
          <Field label="Values that another system may send" hint="One on each line, such as user. Empty: no other system starts it.">{(id) => <textarea id={id} className="text" rows={2} value={(t.webhook ?? []).join("\n")} onChange={(e) => setTrigger({ webhook: lines(e.target.value) })} />}</Field></section>
        <section className="stack"><h3>What people have to know</h3>
          <Field label="Owner">{(id) => <input id={id} value={playbook.owner ?? ""} onChange={(e) => change({ ...playbook, owner: e.target.value })} />}</Field>
          <Field label="Values without which it does not start">{(id) => <textarea id={id} className="text" rows={2} value={(playbook.evidence ?? []).join("\n")} onChange={(e) => change({ ...playbook, evidence: lines(e.target.value) })} />}</Field>
          <Field label="Who decides about what">{(id) => <textarea id={id} className="text" rows={2} value={playbook.approval ?? ""} onChange={(e) => change({ ...playbook, approval: e.target.value })} />}</Field>
          <Field label="Connections that a live run needs">{(id) => <textarea id={id} className="text" rows={2} value={(playbook.connectors ?? []).join("\n")} onChange={(e) => change({ ...playbook, connectors: lines(e.target.value) })} />}</Field>
          <Field label="What people do when a step cannot be undone">{(id) => <textarea id={id} className="text" rows={3} value={playbook.manual_recovery ?? ""} onChange={(e) => change({ ...playbook, manual_recovery: e.target.value })} />}</Field>
          <Field label="Hours at most" hint="0: no limit">{(id) => <input id={id} type="number" min={0} max={2160} value={playbook.max_hours ?? 0} onChange={(e) => change({ ...playbook, max_hours: Number(e.target.value) })} />}</Field></section>
      </div>}
      {view === "try" && <DryRunPanel playbook={() => playbook} onPath={setDone} />}
      {view === "text" && <Field label="Definition" hint="The same playbook as text, to copy it or to change much at once.">{(id) => <textarea id={id} className="code" rows={22} spellCheck={false} readOnly={!canWrite} value={text ?? JSON.stringify(playbook, null, 2)} onChange={(e) => setText(e.target.value)} />}</Field>}
      <ErrorNote error={save.error ?? check.error ?? publish.error} />
      {check.data && <Rows head={["Action", "Can be carried out here"]} empty="No step of this playbook acts on anything." rows={check.data.map((c) => ({ key: c.step, cells: [`${c.step}: ${c.action}`, c.problem ? <Status key="b" kind="bad">{c.problem}</Status> : <Status key="g" kind="good">Yes</Status>] }))} />}
      <div className="actions">
        {canWrite && <button type="button" className="primary" disabled={!name || save.isPending} onClick={() => save.mutate(undefined)}>Save as a draft</button>}
        {canWrite && <button type="button" disabled={check.isPending} onClick={() => check.mutate(undefined)}>Check the actions</button>}
        {record?.status === "draft" && canPublish && record.updated_by !== user.email && <button type="button" disabled={publish.isPending} onClick={() => publish.mutate(undefined)}>Put it into use</button>}
      </div>
      {record?.status === "draft" && record.updated_by === user.email && <p className="hint">Another person puts it into use.</p>}
    </Dialog>
  );
}
