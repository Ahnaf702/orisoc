import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { api } from "../../api";
import { FormDialog, StepButton, useChange } from "../../components/forms";
import { DownloadButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../../components/ui";
import type { AuditData, AuditProgram, AuditRequest, Checkpoint, PlanItem } from "../../console";
import type { Stored } from "../../governance";
import { formatDateTime, formatMoment, formatNumber } from "../../format";
import { useCan, useSession } from "../../session";
import { proof } from "./words";

export const AUDIT: Record<string, { kind: "good" | "warn" | "bad" | "idle" | "new"; label: string }> = { planned: { kind: "new", label: "Planned" }, draft: { kind: "new", label: "Planned" }, fieldwork: { kind: "warn", label: "In the field" }, concluded: { kind: "warn", label: "Waits for the reviewer" }, review: { kind: "warn", label: "Waits for the reviewer" }, closed: { kind: "good", label: "Closed" } };
const KINDS = ["internal", "supplier", "external", "regulatory", "contractual", "readiness", "certification", "surveillance", "follow_up", "investigation", "continuous"];
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

function usePrograms() {
  return useQuery({ queryKey: ["audits", "programs"], staleTime: Infinity, queryFn: () => api.get<AuditProgram[]>("/audits/programs") });
}

function List() {
  const canWrite = useCan("audits:write");
  const go = useNavigate();
  const { user } = useSession();
  const found = useQuery({ queryKey: ["audits", "list"], queryFn: () => api.get<Stored<AuditData>[]>("/audits") });
  const programs = usePrograms();
  const [isNew, setNew] = useState(false), [look, setLook] = useState<AuditProgram | null>(null);
  return (
    <>
      <Panel className="flush" title="Audits" actions={canWrite && <button type="button" className="primary" onClick={() => setNew(true)}>New audit</button>}><ErrorNote error={found.error} />{found.isPending && <Loading />}
        {found.data && <Rows head={["Audit", "Kind", "Period (UTC)", "Lead, reviewer", "State"]} empty="No audit yet. You see the audits in which you take part." rows={found.data.map((a) => ({ key: a.id, cells: [<Link key="l" to={`/audits/${a.id}`}>{a.name}</Link>, a.data.kind.replaceAll("_", " "), `${formatMoment(a.data.start)} to ${formatMoment(a.data.end)}`, <>{a.data.lead}<span className="sub">{a.data.reviewer}</span></>, <Status key="s" kind={AUDIT[a.status]?.kind ?? "idle"}>{AUDIT[a.status]?.label ?? a.status}</Status>] }))} />}</Panel>
      <Panel className="flush" title="Audit programs">{programs.data && <Rows head={["Program", "Steps", "Name for forms"]} empty="" rows={programs.data.map((p) => ({ key: p.id, cells: [<button key="b" type="button" className="link" onClick={() => setLook(p)}>{p.title}</button>, p.steps.length, <code key="c">{p.id}</code>] }))} />}</Panel>
      {look && <Dialog side title={look.title} onClose={() => setLook(null)}><ol className="steps">{look.steps.map((s) => <li key={s.title}><strong>{s.title}</strong><span className="sub">{s.procedure}</span><span className="sub">{s.population && `Everything to choose from: ${s.population.replaceAll("_", " ")}. `}{s.controls.length > 0 && `Controls: ${s.controls.join(", ")}`}</span></li>)}</ol></Dialog>}
      {isNew && <FormDialog title="New audit" onClose={() => setNew(false)} submit="Plan it" keys={["audits"]} initial={{ lead: user.email, form: "period" }} fields={[
        { name: "name", label: "Name", required: true }, { name: "kind", label: "Kind", kind: "select", options: KINDS }, { name: "form", label: "What it says", kind: "select", options: [{ value: "period", label: "How it worked over a time" }, { value: "point", label: "How it is built on a day" }] },
        { name: "programs", label: "Programs", kind: "lines", required: true, hint: programs.data?.map((p) => p.id).join(", ") }, { name: "mandate", label: "Who ordered it", kind: "area", required: true }, { name: "scope", label: "What is audited", kind: "area", required: true }, { name: "exclusions", label: "What is not", kind: "area" }, { name: "materiality", label: "What counts as material", kind: "area" },
        { name: "start", label: "From (UTC)", kind: "time", required: true }, { name: "end", label: "To (UTC)", kind: "time", required: true }, { name: "lead", label: "Lead", required: true }, { name: "team", label: "Team", kind: "lines" }, { name: "reviewer", label: "Reviewer", required: true, hint: "Not on the team" }, { name: "auditees", label: "People who are audited", kind: "lines" },
      ]} save={async (v) => {
        const made = await api.post<{ id: string }>("/audits", v);
        void go(`/audits/${made.id}`);
      }} />}
    </>
  );
}

function PlanOfYear() {
  const canWrite = useCan("audits:write"), canApprove = useCan("compliance:approve");
  const { user } = useSession();
  const [year, setYear] = useState(new Date().getUTCFullYear());
  const found = useQuery({ queryKey: ["audits", "plan", year], queryFn: () => api.get<{ items: PlanItem[]; approved_by: string; status?: string; updated_by?: string; version?: number } | null>(`/audits/plan/${year}`) });
  const programs = usePrograms();
  const [edit, setEdit] = useState<PlanItem[] | null>(null);
  const save = useChange(() => api.put(`/audits/plan?version=${found.data?.version ?? 0}`, { year, items: edit }), ["audits"], () => setEdit(null));
  const set = (i: number, change: Partial<PlanItem>) => setEdit((edit ?? []).map((p, j) => (i === j ? { ...p, ...change } : p)));
  const d = found.data;
  return (
    <Panel className="flush" title="Plan of a year" actions={<><input type="number" aria-label="Year" min={2020} max={2100} value={year} onChange={(e) => setYear(Number(e.target.value))} />{canWrite && <button type="button" onClick={() => setEdit(d?.items ?? [{ title: "", programs: [], month: 1, likelihood: 3, impact: 3 }])}>{d ? "Change the plan" : "Make a plan"}</button>}</>}>
      <p className="hint inset">The largest risk comes first. Somebody else approves the plan.</p><ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.isSuccess && !d && <p className="empty">There is no plan for {year}.</p>}
      {d && <><Rows head={["Audit", "Programs", "Month", "Risk"]} empty="" rows={d.items.map((i) => ({ key: i.title, cells: [i.title, i.programs.join(", "), MONTHS[i.month - 1], `${i.likelihood * i.impact} of 25`] }))} />
        <div className="inset-bottom">{d.approved_by ? <Status kind="good">Approved by {d.approved_by}</Status> : <><Status kind="warn">Waits for approval</Status> {canApprove && d.updated_by !== user.email && <StepButton label="Approve the plan" keys={["audits"]} work={() => api.post(`/audits/plan/${year}/approval`)} />}</>}</div></>}
      {edit && <Dialog side title={`Plan of ${year}`} onClose={() => setEdit(null)}><form onSubmit={(e) => {
        e.preventDefault();
        save.mutate(undefined);
      }}>
        {edit.map((p, i) => <fieldset key={i}><legend>Audit {i + 1}</legend><Field label="Title">{(id) => <input id={id} required minLength={3} value={p.title} onChange={(e) => set(i, { title: e.target.value })} />}</Field>
          <Field label="Programs">{(id) => <select id={id} multiple required size={4} value={p.programs} onChange={(e) => set(i, { programs: [...e.target.selectedOptions].map((o) => o.value) })}>{programs.data?.map((x) => <option key={x.id} value={x.id}>{x.title}</option>)}</select>}</Field>
          <div className="form-row"><Field label="Month">{(id) => <select id={id} value={p.month} onChange={(e) => set(i, { month: Number(e.target.value) })}>{MONTHS.map((m, n) => <option key={m} value={n + 1}>{m}</option>)}</select>}</Field>
            <Field label="Likely, 1 to 5">{(id) => <input id={id} type="number" min={1} max={5} value={p.likelihood} onChange={(e) => set(i, { likelihood: Number(e.target.value) })} />}</Field><Field label="Harm, 1 to 5">{(id) => <input id={id} type="number" min={1} max={5} value={p.impact} onChange={(e) => set(i, { impact: Number(e.target.value) })} />}</Field></div>
          {edit.length > 1 && <button type="button" className="link" onClick={() => setEdit(edit.filter((_, j) => j !== i))}>Remove</button>}</fieldset>)}
        <ErrorNote error={save.error} /><div className="actions"><button type="button" onClick={() => setEdit([...edit, { title: "", programs: [], month: 1, likelihood: 3, impact: 3 }])}>Add an audit</button><button type="submit" className="primary" disabled={save.isPending}>Save the plan</button></div>
      </form></Dialog>}
    </Panel>
  );
}

function Asked() {
  const found = useQuery({ queryKey: ["audits", "requests"], queryFn: () => api.get<AuditRequest[]>("/audits/requests") });
  const [open, setOpen] = useState<AuditRequest | null>(null);
  return (
    <Panel className="flush" title="Auditors ask you"><ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Question", "Until (UTC)", "State", ""]} empty="No auditor asked you for something." rows={found.data.map((r) => ({ key: r.id, cells: [<span key="t" className="wrap-text">{r.title}<span className="sub">{r.details}</span></span>, r.due_at ? formatDateTime(r.due_at) : "", r.status, r.status === "accepted" ? "" : <button key="a" type="button" onClick={() => setOpen(r)}>Answer</button>] }))} />}
      {open && <FormDialog title={open.title} onClose={() => setOpen(null)} submit="Answer" keys={["audits"]} fields={[{ name: "text", label: "Answer", kind: "area", required: true }, { name: "evidence", label: "Evidence", kind: "lines", hint: "Numbers or names of documents. Nothing secret." }]} save={(v) => api.post(`/audits/requests/${open.id}/answer`, { ...v, evidence: proof(v.evidence as string[]) })} />}
    </Panel>
  );
}

interface Verdict { checkpoints: number; problems: unknown[]; missing: number; has_receiver: boolean; records?: number }
function Seal() {
  const isAdmin = useCan("users:manage"), canExport = useCan("audit:evidence");
  const found = useQuery({ queryKey: ["seal"], queryFn: () => api.get<{ checkpoints: Checkpoint[]; receiver: { url: string; is_enabled: boolean; with_records: boolean; credential: string } | null; is_ready: boolean }>("/audit-log/checkpoints?days=30") });
  const verify = useChange(() => api.post<Verdict>("/audit-log/verify?days=366"), []);
  const [edit, setEdit] = useState(false);
  const [range] = useState(() => ({ start: new Date(Date.now() - 30 * 86_400_000).toISOString(), end: new Date().toISOString() }));
  const v = verify.data;
  return (
    <Panel className="flush" title="Seal of the audit log" actions={<><button type="button" disabled={verify.isPending} onClick={() => verify.mutate(undefined)}>Check the last year</button>{canExport && <DownloadButton path={`/audit-log/export?start=${encodeURIComponent(range.start)}&end=${encodeURIComponent(range.end)}`} name="audit-log.zip">Take out 30 days with proof</DownloadButton>}{isAdmin && <button type="button" onClick={() => setEdit(true)}>Copy to another system</button>}</>}>
      <p className="hint inset">Each checkpoint holds the sum of the records since the last one, and a signature. Somebody who owns the database could still rewrite everything, so a copy has to go to a system that other people run. <code>scripts/verify_audit_log.py</code> checks an export without OriSOC.</p>
      <ErrorNote error={found.error ?? verify.error} />{found.isPending && <Loading />}
      {v && <div className="inset">{v.problems.length === 0 ? <Status kind="good">{counted(v.checkpoints)} fit, and no record is missing</Status> : <><Status kind="bad">{v.problems.length} problems</Status><ul className="bullets">{v.problems.map((p, i) => <li key={i}>{typeof p === "string" ? p : JSON.stringify(p)}</li>)}</ul></>}</div>}
      {found.data && !found.data.receiver?.is_enabled && <p className="note note-warn">No other system gets a copy, so the log protects against mistakes and not against its own administrators.</p>}
      {found.data && <Rows head={["Number", "Records from", "to (UTC)", "Records", "Sum", "Copied"]} empty="The first checkpoint comes within minutes." rows={found.data.checkpoints.map((c) => ({ key: String(c.number), cells: [c.number, formatMoment(c.from_ts), formatMoment(c.to_ts), formatNumber(c.records), <code key="h">{c.hash.slice(0, 16)}</code>, c.gaps.length ? <Status key="g" kind="bad">a gap</Status> : c.copied_at ? <Status key="g" kind="good">{formatMoment(c.copied_at)}</Status> : c.problem || "no"] }))} />}
      {edit && <FormDialog title="Copy to another system" onClose={() => setEdit(false)} submit="Save" keys={["seal"]} initial={{ ...found.data?.receiver }} fields={[{ name: "url", label: "Address", required: true, hint: "https://, run by other people than OriSOC" }, { name: "credential", label: "Name of the stored credential", hint: "From Integrations" }, { name: "with_records", label: "Send the records too, not only their sums", kind: "check" }, { name: "is_enabled", label: "On", kind: "check" }]} save={(b) => api.put("/audit-log/receiver", b)} />}
    </Panel>
  );
}
const counted = (n: number) => `${formatNumber(n)} ${n === 1 ? "checkpoint" : "checkpoints"}`;

export default function Audits() {
  const mayAudit = useCan("audit:evidence"), mayPlan = useCan("audits:read"), mayLog = useCan("audit:read");
  const parts = [...(mayAudit ? [{ value: "list", label: "Audits" }] : []), ...(mayPlan ? [{ value: "plan", label: "Plan of a year" }] : []), { value: "asked", label: "Asked of me" }, ...(mayLog ? [{ value: "seal", label: "Seal of the audit log" }] : [])];
  const [part, setPart] = useState(parts[0]?.value ?? "asked");
  return (
    <>
      <header className="page-head"><h1>Audits</h1></header>
      <Tabs label="Part of audits" value={part} options={parts} onChange={setPart} />
      {part === "list" && <List />}{part === "plan" && <PlanOfYear />}{part === "asked" && <Asked />}{part === "seal" && <Seal />}
    </>
  );
}
