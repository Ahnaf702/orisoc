import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { FormDialog, StepButton, type FieldSpec } from "../../components/forms";
import { Rows } from "../../components/soc";
import { Empty, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime } from "../../format";
import type { Draft, DraftItem } from "../../governance";

interface Workflow { name: string; title: string; task: string; allowed: boolean }
const ALERT: FieldSpec = { name: "alert", label: "Alert", required: true, hint: "The last part of its address" };
const CASE: FieldSpec = { name: "case", label: "Number of the case", kind: "number", required: true };
const HOURS: FieldSpec = { name: "hours", label: "Look back, hours", kind: "number", min: 1, max: 2160 };
const ASKS: Record<string, FieldSpec[]> = {
  triage: [ALERT],
  investigation: [{ ...ALERT, required: false }, { ...CASE, required: false }, { name: "user", label: "User" }, { name: "host", label: "Computer" }, { name: "address", label: "Address" }, HOURS],
  hunt_plan: [{ name: "technique", label: "Technique", hint: "Such as T1078" }, { name: "topic", label: "Topic" }, { name: "query", label: "A search to begin with" }, HOURS],
  detection: [{ name: "technique", label: "Technique", hint: "Such as T1078" }, { name: "rule", label: "An existing rule" }, { name: "topic", label: "Topic" }, { name: "query", label: "A search that finds it" }, HOURS],
  case: [CASE], response: [CASE],
  intelligence: [{ name: "indicators", label: "Addresses, domains or hashes", kind: "area", rows: 5 }, HOURS],
  report: [HOURS],
};
const STATE = { open: { kind: "new", label: "Waits for you" }, accepted: { kind: "good", label: "Accepted" }, edited: { kind: "good", label: "Accepted with changes" }, rejected: { kind: "bad", label: "Rejected" } } as const;

const Refs = ({ refs, of }: { refs: string[]; of: string }) => <>{refs.map((r) => <a key={r} className="ref" href={`#${of}-${r}`}>{r}</a>)}</>;
function Items({ title, items, of, hint }: { title: string; items: DraftItem[]; of: string; hint?: string }) {
  if (!items.length) return null;
  return <><h3>{title}</h3>{hint && <p className="hint">{hint}</p>}<ul>{items.map((i) => <li key={i.text}>{i.text} <Refs refs={i.refs} of={of} /></li>)}</ul></>;
}

export function DraftView({ draft, title }: { draft: Draft; title: string }) {
  const c = draft.content;
  const of = `d${draft.id.slice(0, 6)}`;
  const [edit, setEdit] = useState<"edited" | "rejected" | null>(null);
  const decide = (body: object) => api.post(`/assistant/drafts/${draft.id}/decision`, body);
  return (
    <Panel title={title}>
      <p><Status kind={STATE[draft.status].kind}>{STATE[draft.status].label}</Status></p>
      <p className="prose">{c.summary}</p>
      {c.abstained && <p className="note note-warn">There was not enough evidence, so this draft makes no claim.</p>}
      <Items title="Facts" items={c.facts} of={of} hint="Each one names its evidence." />
      <Items title="What could explain it" items={c.hypotheses} of={of} hint="Not proven. Check them." />
      {c.missing.length > 0 && <><h3>What is missing</h3><ul>{c.missing.map((m) => <li key={m}>{m}</li>)}</ul></>}
      <Items title="What to check next" items={c.checks} of={of} />
      {c.searches.length > 0 && <><h3>Searches</h3><ul>{c.searches.map((s) => <li key={s}><Link to={`/logs?q=${encodeURIComponent(s)}`}><code>{s}</code></Link></li>)}</ul></>}
      {c.evidence.length > 0 && <><h3>Evidence</h3><ol className="plain">{c.evidence.map((e) => <li key={e.ref} id={`${of}-${e.ref}`}><strong>{e.ref}</strong> {e.link ? <Link to={e.link}>{e.title}</Link> : e.title}<span className="sub">{e.text}</span></li>)}</ol></>}
      {c.limits.length > 0 && <p className="hint">{c.limits.join(" ")}</p>}
      <p className="hint">{c.written_by === "rules" ? "Written by fixed rules." : `Written by ${c.model} at ${c.provider}, instructions ${c.prompt_version}.`}{c.removed > 0 && ` ${c.removed} statements without evidence were taken out.`} {c.note}</p>
      {draft.status === "open" && <div className="actions">
        <StepButton primary label="Accept" keys={["drafts"]} work={() => decide({ status: "accepted" })} />
        <button type="button" onClick={() => setEdit("edited")}>Accept with changes</button>
        <button type="button" onClick={() => setEdit("rejected")}>Reject</button>
      </div>}
      {edit && <FormDialog title={edit === "edited" ? "Write what is right" : "Reject the draft"} onClose={() => setEdit(null)} submit="Save" keys={["drafts"]} initial={{ correction: c.summary }}
        fields={edit === "edited" ? [{ name: "correction", label: "Your text", kind: "area", required: true, rows: 8 }] : [{ name: "reason", label: "What is wrong with it", kind: "area", required: true }]} save={(v) => decide({ ...v, status: edit })} />}
    </Panel>
  );
}

export default function Drafts() {
  const offered = useQuery({ queryKey: ["workflows"], queryFn: () => api.get<Workflow[]>("/assistant/workflows") });
  const drafts = useQuery({ queryKey: ["drafts"], queryFn: () => api.get<Draft[]>("/assistant/drafts") });
  const [start, setStart] = useState<Workflow | null>(null);
  const [open, setOpen] = useState("");
  const named = (d: Draft) => `${offered.data?.find((w) => w.name === d.workflow)?.title ?? d.workflow}: ${d.subject}`;
  const draft = drafts.data?.find((d) => d.id === open);
  return (
    <>
      <header className="page-head"><h1>Drafts for analysts</h1></header>
      <p className="hint">Each workflow reads what your role may read, and writes a draft. Nothing in OriSOC changes until you do something with it.</p>
      <ErrorNote error={offered.error ?? drafts.error} />
      {offered.isPending && <Loading />}
      <div className="options">{offered.data?.map((w) => <button key={w.name} type="button" disabled={!w.allowed} title={w.allowed ? undefined : "Your role cannot read everything that this needs."} onClick={() => setStart(w)}><strong>{w.title}</strong><span className="sub">{w.task}</span></button>)}</div>
      {draft && <DraftView key={draft.id + draft.status} draft={draft} title={named(draft)} />}
      <Panel title="Your drafts" className="flush">
        {drafts.data && (drafts.data.length ? <Rows head={["Draft", "Made (UTC)", "State"]} empty="" rows={drafts.data.map((d) => ({ key: d.id, cells: [<button key="o" type="button" className="link" aria-current={d.id === open ? "true" : undefined} onClick={() => setOpen(d.id)}>{named(d)}</button>, formatDateTime(d.created_at), <Status key="s" kind={STATE[d.status].kind}>{STATE[d.status].label}</Status>] }))} /> : <Empty>Choose a workflow above. Its draft appears here.</Empty>)}
      </Panel>
      {start && <FormDialog title={start.title} onClose={() => setStart(null)} submit="Write the draft" keys={["drafts"]} initial={{ hours: 168 }} fields={ASKS[start.name] ?? [HOURS]}
        save={async (v) => {
          const body = Object.fromEntries(Object.entries(v).filter(([, value]) => value !== "" && value !== null));
          setOpen((await api.post<Draft>(`/assistant/workflows/${start.name}`, body)).id);
        }} />}
    </>
  );
}
