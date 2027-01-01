import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { api } from "../../api";
import { FormDialog, StepButton, useChange } from "../../components/forms";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import type { AuditDetail, AuditRequest, PaperData, SampleRow } from "../../console";
import type { Stored } from "../../governance";
import { formatDateTime, formatMoment, formatNumber } from "../../format";
import { useCan, useSession } from "../../session";
import { AUDIT } from "./Audits";
import { FindingDialog, FindingTable, NEW_FINDING } from "./Findings";
import { proof, proofText } from "./words";

const RESULT = { "": "none yet", in_order: "in order", exception: "an exception", not_possible: "could not be judged" } as const;
const PAPER: Record<string, { kind: "good" | "warn" | "idle"; label: string }> = { open: { kind: "idle", label: "Open" }, ready: { kind: "warn", label: "Waits for the reviewer" }, reviewed: { kind: "good", label: "Reviewed" } };

function Paper({ paper, isOpen, onClose }: { paper: Stored<PaperData>; isOpen: boolean; onClose: () => void }) {
  const { user } = useSession();
  const [edit, setEdit] = useState(false), [judge, setJudge] = useState(false);
  const p = paper.data;
  return (
    <Dialog side title={p.procedure.slice(0, 90) || paper.name} onClose={onClose}>
      <p><Status kind={PAPER[paper.status]?.kind ?? "idle"}>{PAPER[paper.status]?.label ?? paper.status}</Status> {p.controls.length > 0 && `Controls: ${p.controls.join(", ")}`}</p>
      <p className="prose">{p.procedure}</p>
      {p.text ? <><h3>What was done and found</h3><p className="prose pre">{p.text}</p></> : <p className="empty">Nobody wrote something here yet.</p>}
      <p>Result: {RESULT[p.conclusion as keyof typeof RESULT] ?? p.conclusion}. {p.evidence.length > 0 && `Evidence: ${proofText(p.evidence)}.`}</p>
      <p className="hint">{p.prepared_by && `Prepared by ${p.prepared_by}. `}{p.reviewed_by && `Reviewed by ${p.reviewed_by}.`}</p>
      {p.comments.length > 0 && <ul className="bullets">{p.comments.map((c, i) => <li key={i}>{c.by}: {c.text ?? c.comment}</li>)}</ul>}
      {isOpen && <div className="actions">{paper.status !== "reviewed" && <button type="button" onClick={() => setEdit(true)}>Write</button>}{p.prepared_by && p.prepared_by !== user.email && paper.status !== "reviewed" && <button type="button" className="primary" onClick={() => setJudge(true)}>Review</button>}</div>}
      {edit && <FormDialog title="Working paper" onClose={() => setEdit(false)} submit="Save" keys={["audits"]} initial={{ ...p, evidence: p.evidence.map((e) => e.reference) }} fields={[{ name: "kind", label: "How it was tested", kind: "select", options: ["interview", "walkthrough", "observation", "inspection", "recalculation", "reperformance", "analysis", "note"] }, { name: "text", label: "What was done and found", kind: "area", rows: 10 }, { name: "evidence", label: "Evidence", kind: "lines" }, { name: "conclusion", label: "Result", kind: "select", options: Object.entries(RESULT).map(([value, label]) => ({ value, label })) }]}
        save={(v) => api.put(`/audits/papers/${paper.id}`, { ...p, ...v, name: paper.name, version: paper.version, evidence: (v.evidence as string[]).map((r) => p.evidence.find((e) => e.reference === r) ?? { kind: "document", reference: r }) })} />}
      {judge && <FormDialog title="Review of the paper" onClose={() => setJudge(false)} submit="Write it down" keys={["audits"]} fields={[{ name: "accept", label: "It is complete and right", kind: "check" }, { name: "comment", label: "Comment", kind: "area" }]} save={(v) => api.post(`/audits/papers/${paper.id}/review`, v)} />}
    </Dialog>
  );
}

function Sample({ id, isOpen, onClose }: { id: string; isOpen: boolean; onClose: () => void }) {
  const { user } = useSession();
  const found = useQuery({ queryKey: ["audits", "sample", id], queryFn: () => api.get<SampleRow>(`/audits/samples/${id}`) });
  const [marks, setMarks] = useState<Record<string, { result: string; note: string }>>({}), [conclusion, setConclusion] = useState<string | null>(null);
  const [swap, setSwap] = useState("");
  const repeat = useChange(() => api.get<{ is_same: boolean; population_is_intact: boolean; gone: number }>(`/audits/samples/${id}/repeat`), []);
  const s = found.data;
  const mark = (item: string) => marks[item] ?? { result: s?.items?.find((i) => i.id === item)?.result ?? "", note: s?.items?.find((i) => i.id === item)?.note ?? "" };
  const save = useChange(() => api.post(`/audits/samples/${id}/results`, { conclusion: conclusion ?? s?.conclusion ?? "", items: (s?.items ?? []).filter((i) => mark(i.id).result).map((i) => ({ id: i.id, ...mark(i.id) })) }), ["audits"]);
  return (
    <Dialog side title={s?.title ?? "Sample"} onClose={onClose}><ErrorNote error={found.error ?? save.error ?? repeat.error} />{found.isPending && <Loading />}
      {s && <>
        <p>{formatNumber(s.size)} of {formatNumber(s.counted)}, {s.method}. {s.rationale} {s.limits}</p>
        <dl className="details"><div><dt>Everything</dt><dd>{s.rules}</dd></div><div><dt>Seed</dt><dd><code>{s.seed}</code></dd></div><div><dt>Sum of everything</dt><dd><code>{s.population_sha.slice(0, 32)}</code></dd></div>{s.missing.length > 0 && <div><dt>Missing</dt><dd>{s.missing.join(", ")}</dd></div>}</dl>
        {s.counted === 0 && <p className="note note-warn">There was nothing to choose from in this period, so this sample proves nothing.</p>}
        <div className="actions"><button type="button" onClick={() => repeat.mutate(undefined)}>Draw it again and compare</button>{repeat.data && (repeat.data.is_same && repeat.data.population_is_intact ? <Status kind="good">The same items, and nothing is gone</Status> : <Status kind="bad">{repeat.data.gone} items are gone or changed</Status>)}</div>
        <Rows head={["Item", "Result", "Note", ""]} empty="No item." rows={(s.items ?? []).map((i) => ({ key: i.id, cells: [<span key="t" className="wrap-text">{i.text ?? i.id}<span className="sub">{i.at && formatMoment(i.at)}</span></span>,
          <select key="r" aria-label={`Result of ${i.id}`} disabled={!isOpen} value={mark(i.id).result} onChange={(e) => setMarks({ ...marks, [i.id]: { ...mark(i.id), result: e.target.value } })}><option value="">not tested</option><option value="ok">in order</option><option value="exception">exception</option></select>,
          <input key="n" aria-label={`Note to ${i.id}`} disabled={!isOpen} value={mark(i.id).note} onChange={(e) => setMarks({ ...marks, [i.id]: { ...mark(i.id), note: e.target.value } })} />, isOpen && s.status === "open" ? <button key="x" type="button" className="link" onClick={() => setSwap(i.id)}>Replace</button> : ""] }))} />
        {isOpen && <><Field label="Conclusion">{(f) => <textarea id={f} className="text" rows={3} value={conclusion ?? s.conclusion} onChange={(e) => setConclusion(e.target.value)} />}</Field>
          <div className="actions"><button type="button" className="primary" disabled={save.isPending} onClick={() => save.mutate(undefined)}>Save the results</button>{s.status !== "open" && !s.reviewed_by && s.made_by !== user.email && <StepButton label="I reviewed it" keys={["audits"]} work={() => api.post(`/audits/samples/${id}/review`)} />}</div></>}
        {s.reviewed_by && <p className="hint">Reviewed by {s.reviewed_by}.</p>}
        {swap && <FormDialog title="Replace this item" onClose={() => setSwap("")} submit="Draw another one" keys={["audits"]} fields={[{ name: "why", label: "Why it cannot be tested", kind: "area", required: true }]} save={(v) => api.post(`/audits/samples/${id}/replacement`, { id: swap, ...v })} />}
      </>}
    </Dialog>
  );
}

export default function AuditPage() {
  const { id = "" } = useParams();
  const { user } = useSession();
  const canRead = useCan("compliance:read");
  const found = useQuery({ queryKey: ["audits", "one", id], queryFn: () => api.get<AuditDetail>(`/audits/${id}`) });
  const populations = useQuery({ queryKey: ["audits", "populations"], staleTime: Infinity, queryFn: () => api.get<{ name: string; title: string }[]>("/audits/populations") });
  const [paper, setPaper] = useState(""), [sample, setSample] = useState(""), [finding, setFinding] = useState(""), [settle, setSettle] = useState<AuditRequest | null>(null);
  const [ask, setAsk] = useState<"" | "declare" | "sample" | "request" | "finding" | "conclude" | "close">("");
  const d = found.data;
  if (found.isPending) return <Loading height={300} />;
  if (!d) return <><ErrorNote error={found.error} /><p><Link to="/audits">All audits</Link></p></>;
  const a = d.audit, me = user.email, isLead = a.data.lead === me, isReviewer = a.data.reviewer === me, inField = a.status === "fieldwork";
  const team = [a.data.lead, ...a.data.team, a.data.reviewer];
  const said = new Map(a.data.declarations.map((x) => [x.person, x]));
  const chosen = d.papers.find((p) => p.id === paper);
  return (
    <>
      <header className="page-head"><div><h1>{a.name}</h1><p className="hint">{a.data.kind.replaceAll("_", " ")}, {formatDateTime(a.data.start)} to {formatDateTime(a.data.end)} UTC</p></div><div className="actions"><Link className="button" to="/audits">All audits</Link></div></header>
      <Panel title="State" actions={<>
        {team.includes(me) && !said.has(me) && <button type="button" onClick={() => setAsk("declare")}>Declare that I am independent</button>}
        {isLead && a.status !== "closed" && !inField && !a.data.conclusion && <StepButton primary label="Begin the field work" keys={["audits"]} work={() => api.post(`/audits/${id}/begin`)} />}
        {isLead && inField && <button type="button" onClick={() => setAsk("conclude")}>Write the conclusion</button>}
        {isReviewer && a.data.conclusion && a.status !== "closed" && <button type="button" className="primary" onClick={() => setAsk("close")}>Close the audit</button>}
      </>}>
        <p><Status kind={AUDIT[a.status]?.kind ?? "idle"}>{AUDIT[a.status]?.label ?? a.status}</Status></p>
        <dl className="details"><div><dt>Ordered by</dt><dd>{a.data.mandate}</dd></div><div><dt>Audited</dt><dd>{a.data.scope}</dd></div>{a.data.exclusions && <div><dt>Not audited</dt><dd>{a.data.exclusions}</dd></div>}<div><dt>People</dt><dd>{team.map((p) => `${p}${said.get(p)?.is_independent ? " (declared)" : ""}`).join(", ")}</dd></div>
          {a.data.obligations.length > 0 && <div><dt>Against</dt><dd>{a.data.obligations.map((o) => `${o.name} ${o.edition}`).join(", ")}, as approved when the field work began</dd></div>}{a.data.conclusion && <div><dt>Conclusion</dt><dd>{a.data.conclusion}</dd></div>}</dl>
      </Panel>
      <Panel className="flush" title="Working papers"><Rows head={["Step", "Controls", "Result", "State"]} empty="They are made when the field work begins." rows={d.papers.map((p) => ({ key: p.id, cells: [<span key="p" className="wrap-text"><button type="button" className="link" onClick={() => setPaper(p.id)}>{p.data.procedure.length > 110 ? `${p.data.procedure.slice(0, 109)}…` : p.data.procedure || p.name}</button></span>, p.data.controls.join(", "), RESULT[p.data.conclusion as keyof typeof RESULT] ?? "", <Status key="s" kind={PAPER[p.status]?.kind ?? "idle"}>{PAPER[p.status]?.label ?? p.status}</Status>] }))} /></Panel>
      <Panel className="flush" title="Samples" actions={inField && <button type="button" onClick={() => setAsk("sample")}>Draw a sample</button>}><Rows head={["Sample", "From", "Items", "Exceptions", "State"]} empty="No sample yet." rows={d.samples.map((s) => ({ key: s.id, cells: [<button key="b" type="button" className="link" onClick={() => setSample(s.id)}>{s.title}</button>, s.population.replaceAll("_", " "), `${formatNumber(s.size)} of ${formatNumber(s.counted)}`, s.exceptions, s.reviewed_by ? `reviewed by ${s.reviewed_by}` : s.status] }))} /></Panel>
      <div className="columns">
        <Panel className="flush" title="Requests" actions={inField && <button type="button" onClick={() => setAsk("request")}>Ask for evidence</button>}><Rows head={["Question", "Asked of", "State"]} empty="Nothing was asked." rows={d.requests.map((r) => ({ key: r.id, cells: [r.status === "answered" ? <button key="b" type="button" className="link" onClick={() => setSettle(r)}>{r.title}</button> : r.title, r.asked_of, r.status] }))} /></Panel>
        <Panel className="flush" title="Findings" actions={inField && <button type="button" onClick={() => setAsk("finding")}>New finding</button>}><FindingTable rows={d.findings} onOpen={(f) => canRead && setFinding(f)} /></Panel>
      </div>
      {chosen && <Paper paper={chosen} isOpen={inField} onClose={() => setPaper("")} />}
      {sample && <Sample id={sample} isOpen={inField} onClose={() => setSample("")} />}
      {finding && <FindingDialog id={finding} onClose={() => setFinding("")} />}
      {settle && <FormDialog title={settle.title} onClose={() => setSettle(null)} submit="Write it down" keys={["audits"]} fields={[{ name: "accept", label: "The answer is enough", kind: "check" }, { name: "comment", label: "Comment", kind: "area" }]} save={(v) => api.post(`/audits/requests/${settle.id}/decision`, v)}><p className="prose pre">{settle.answer ?? settle.text}</p></FormDialog>}
      {ask === "declare" && <FormDialog title="Independence" onClose={() => setAsk("")} submit="Declare it" keys={["audits"]} fields={[{ name: "is_independent", label: "I am independent of what is audited", kind: "check" }, { name: "text", label: "Anything that others should know", kind: "area" }]} save={(v) => api.post(`/audits/${id}/declaration`, { ...v, person: me })} />}
      {ask === "sample" && <FormDialog title="Draw a sample" onClose={() => setAsk("")} submit="Draw it" keys={["audits"]} initial={{ size: 25, method: "random" }} fields={[{ name: "title", label: "Title", required: true }, { name: "population", label: "From", kind: "select", options: (populations.data ?? []).map((p) => ({ value: p.name, label: p.title })) }, { name: "method", label: "How", kind: "select", options: ["random", "systematic", "stratified", "risk", "full"] }, { name: "size", label: "Items", kind: "number", min: 1, max: 2000 }, { name: "rationale", label: "Why this sample", kind: "area", required: true }, { name: "limits", label: "What it cannot show", kind: "area" }]} save={(v) => api.post(`/audits/${id}/samples`, v)} />}
      {ask === "request" && <FormDialog title="Ask for evidence" onClose={() => setAsk("")} submit="Ask" keys={["audits"]} fields={[{ name: "title", label: "What you need", required: true }, { name: "asked_of", label: "From", required: true }, { name: "details", label: "Details", kind: "area" }, { name: "due_at", label: "Until (UTC)", kind: "time" }]} save={(v) => api.post(`/audits/${id}/requests`, v)} />}
      {ask === "finding" && <FormDialog title="New finding" onClose={() => setAsk("")} submit="Write it down" keys={["audits", "findings"]} fields={NEW_FINDING} save={(v) => api.post(`/audits/${id}/findings`, { ...v, evidence: proof([]) })} />}
      {ask === "conclude" && <FormDialog title="Conclusion" onClose={() => setAsk("")} submit="Write it down" keys={["audits"]} fields={[{ name: "text", label: "Conclusion of the auditor", kind: "area", rows: 8, required: true }]} save={(v) => api.post(`/audits/${id}/conclusion`, v)} />}
      {ask === "close" && <FormDialog title="Close the audit" onClose={() => setAsk("")} submit="Write it down" keys={["audits"]} fields={[{ name: "accept", label: "The audit is complete", kind: "check" }, { name: "comment", label: "Comment", kind: "area" }]} save={(v) => api.post(`/audits/${id}/close`, v)} />}
    </>
  );
}
