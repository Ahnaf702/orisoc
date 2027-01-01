import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { FormDialog, StepButton, useChange, type Values } from "../../components/forms";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime } from "../../format";
import type { Playbook, PlaybookStep, Run, RunStep, Stored } from "../../governance";
import { useCan } from "../../session";
import { Editor } from "../playbooks/Editor";
import { inOrder, ways } from "../playbooks/flow";
import { Library } from "../playbooks/Library";

const RUN = { running: { kind: "new", label: "Running" }, waiting: { kind: "warn", label: "Waits" }, done: { kind: "good", label: "Done" }, failed: { kind: "bad", label: "Failed" }, stopped: { kind: "idle", label: "Stopped" }, compensated: { kind: "idle", label: "Undone" } } as const;
export const EXAMPLE: Playbook = {
  description: "Asks a person before an account is locked.", trigger: { rules: [], min_severity: "", open_case: true }, start: "ask",
  steps: {
    ask: { type: "question", title: "Did the person do this?", text: "Call {user} on a number that you know.", answers: { Yes: "note", No: "lock" }, needs_approver: false, timeout_minutes: 60, on_timeout: "lock" },
    lock: { type: "action", title: "Lock the account", action: "lock_user", target: "{user}", adapter: "simulation", on_failure: "note", next: "note" },
    note: { type: "note", title: "Write it down", text: "The playbook for {user} is over.", as_task: false },
  },
};

/** The steps in the order in which they can be reached. */
export function Steps({ playbook, at = "", done = [] }: { playbook: Playbook; at?: string; done?: string[] }) {
  const order = inOrder(playbook).map((o) => o.name);
  const nexts = (step: PlaybookStep): [string, string][] => ways(step).map((w) => [w.label, w.to]);
  return (
    <ol className="steps">
      {order.map((name) => {
        const step = playbook.steps[name];
        return step && (
          <li key={name} aria-current={name === at ? "step" : undefined} className={name === at ? "at-step" : done.includes(name) ? "past" : undefined}>
            <strong>{step.title}</strong> <span className="quiet-text">{step.type}</span>
            {step.type === "action" && <span className="sub"><code>{String(step.action)}</code> on <code>{String(step.target)}</code> by {String(step.adapter ?? "simulation")}</span>}
            {step.text && <span className="sub">{step.text}</span>}
            {nexts(step).map(([label, to]) => <span key={label + to} className="sub">{label}: {playbook.steps[to]?.title ?? "end"}</span>)}
          </li>
        );
      })}
    </ol>
  );
}

function RunDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const canAnswer = useCan("response:request");
  const found = useQuery({ queryKey: ["playbooks", "run", id], refetchInterval: 5000, queryFn: () => api.get<{ run: Run; definition: Playbook; steps: RunStep[]; text?: string; callback?: string }>(`/playbooks/runs/${id}`) });
  const stop = useChange((compensate: boolean) => api.post(`/playbooks/runs/${id}/stop`, { compensate }), ["playbooks"]);
  const d = found.data;
  const step = d?.definition.steps[d.run.step];
  const isOver = d && !["running", "waiting"].includes(d.run.status);
  return (
    <Dialog side title={d ? `${d.run.name}, version ${d.run.version}` : "Run"} onClose={onClose}>
      <ErrorNote error={found.error ?? stop.error} />
      {found.isPending && <Loading />}
      {d && <>
        <p><Status kind={RUN[d.run.status].kind}>{RUN[d.run.status].label}</Status> {d.run.result}</p>
        {d.run.case_id && <p><Link to={`/cases/${d.run.case_id}`}>Open the case</Link></p>}
        {!isOver && step?.type === "question" && canAnswer && <section>
          <h3>{step.title}</h3><p>{d.text ?? step.text}</p>
          <div className="actions">{Object.keys(step.answers ?? {}).map((answer) => <StepButton key={answer} label={answer} keys={["playbooks"]} work={() => api.post(`/playbooks/runs/${id}/answer`, { step: d.run.step, answer })} />)}</div>
          {Boolean(step.needs_approver) && <p className="hint">Only a person who may approve actions can answer this.</p>}
        </section>}
        {d.callback && <p className="hint">The other system reports here, one time: <code className="wrap-text">{d.callback}</code></p>}
        <Steps playbook={d.definition} at={isOver ? "" : d.run.step} done={d.steps.map((s) => s.step)} />
        <h3>What happened</h3>
        <Rows head={["Time (UTC)", "Step", "Result", "Who"]} empty="Nothing yet." rows={d.steps.map((s, i) => ({ key: String(i), cells: [formatDateTime(s.ts), d.definition.steps[s.step]?.title ?? s.step, s.outcome, s.actor] }))} />
        {!isOver && canAnswer && <div className="actions"><ConfirmButton label="Stop" confirm="Stop this run" busy={stop.isPending} onConfirm={() => stop.mutate(false)} /><ConfirmButton label="Stop and undo" confirm="Stop, and ask to undo its actions" busy={stop.isPending} onConfirm={() => stop.mutate(true)} /></div>}
      </>}
    </Dialog>
  );
}

export default function Playbooks() {
  const canWrite = useCan("response:request");
  const canApprove = useCan("response:approve");
  const found = useQuery({ queryKey: ["playbooks"], refetchInterval: 15_000, queryFn: () => api.get<{ paused: boolean; playbooks: Stored<Playbook>[]; runs: Run[] }>("/playbooks") });
  const [edit, setEdit] = useState<Stored<Playbook> | "new" | null>(null);
  const [run, setRun] = useState("");
  const [start, setStart] = useState<Stored<Playbook> | null>(null);
  const remove = useChange((id: string) => api.delete(`/playbooks/${id}`), ["playbooks"]);
  const d = found.data;
  return (
    <>
      <header className="page-head"><h1>Playbooks</h1></header>
      <ErrorNote error={found.error ?? remove.error} />
      {found.isPending && <Loading />}
      {d && <>
        {d.paused && <p className="note note-warn" role="status">All playbooks are stopped. Nothing goes on until somebody turns them on again.</p>}
        <Panel title="Playbooks" className="flush" actions={<>{canWrite && <button type="button" onClick={() => setEdit("new")}>New playbook</button>}{canApprove && <StepButton label={d.paused ? "Turn playbooks on" : "Stop all playbooks"} keys={["playbooks"]} work={() => api.post("/playbooks/switch", { paused: !d.paused })} />}</>}>
          <p className="hint inset">A playbook asks for actions, and the rules for actions stay: simulation unless somebody set up more, and a second person for a real one.</p>
          <Rows head={["Name", "Starts", "State", ""]} empty="No playbook yet." rows={d.playbooks.map((p) => ({ key: p.id, cells: [
            <><button type="button" className="link" onClick={() => setEdit(p)}>{p.name}</button><span className="sub">{p.data.description}</span></>, p.data.trigger.rules.length || p.data.trigger.min_severity ? [p.data.trigger.rules.join(", "), p.data.trigger.min_severity && `from ${p.data.trigger.min_severity} on`].filter(Boolean).join(", ") : "by hand",
            p.status === "active" ? <Status kind="good">In use, version {p.version}</Status> : <Status kind="warn">Draft</Status>,
            <div key="a" className="actions">{canWrite && p.status === "active" && <button type="button" onClick={() => setStart(p)}>Start</button>}{canApprove && <ConfirmButton label="Delete" confirm="Delete playbook" onConfirm={() => remove.mutate(p.id)} />}</div>,
          ] }))} />
        </Panel>
        <Library />
        <Panel title="Runs" className="flush">
          <Rows head={["Playbook", "Started (UTC)", "By", "State"]} empty="No playbook has run yet." rows={d.runs.map((r) => ({ key: r.id, cells: [<button key="o" type="button" className="link" onClick={() => setRun(r.id)}>{r.name}</button>, formatDateTime(r.started_at), r.started_by, <><Status kind={RUN[r.status].kind}>{RUN[r.status].label}</Status>{r.result && <span className="sub">{r.result}</span>}</>] }))} />
        </Panel>
      </>}
      {edit && <Editor example={EXAMPLE} record={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
      {run && <RunDialog id={run} onClose={() => setRun("")} />}
      {start && <FormDialog title={`Start ${start.name}`} onClose={() => setStart(null)} submit="Start" keys={["playbooks"]} initial={{ values: {} }} fields={[{ name: "case_id", label: "Case", hint: "The last part of its address. Empty for none." }, { name: "values", label: "Values", kind: "json", hint: 'For example {"user": "lena", "host": "pc-17"}' }]} save={(v: Values) => api.post(`/playbooks/${start.id}/start`, { ...v, case_id: v.case_id || null })} />}
    </>
  );
}
