import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { FormDialog, StepButton, type FieldSpec } from "../../components/forms";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import { SeverityMark } from "../../components/security";
import type { DutyRow, FindingRow, Referral } from "../../console";
import { formatDateTime, formatMoment } from "../../format";
import type { Severity } from "../../security";
import { useCan, useSession } from "../../session";
import { proof, proofText } from "./words";

const STATUS = { open: { kind: "bad", label: "Open" }, working: { kind: "warn", label: "In work" }, retest: { kind: "new", label: "Waits for a test" }, closed: { kind: "good", label: "Closed" } } as const;
const SEVERITY: FieldSpec = { name: "severity", label: "Severity", kind: "select", options: ["critical", "high", "medium", "low"] };
export const NEW_FINDING: FieldSpec[] = [{ name: "title", label: "Title", required: true }, SEVERITY, { name: "expected", label: "What should be", kind: "area", required: true }, { name: "actual", label: "What is", kind: "area", required: true }, { name: "cause", label: "Cause", kind: "area" }, { name: "impact", label: "What it can lead to", kind: "area" }, { name: "owner", label: "Owner" }, { name: "due_at", label: "Due (UTC)", kind: "time", hint: "Empty: no date" }];

export function FindingDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const canWrite = useCan("compliance:write"), canApprove = useCan("compliance:approve");
  const { user } = useSession();
  const found = useQuery({ queryKey: ["findings", id], queryFn: () => api.get<FindingRow>(`/findings/${id}`) });
  const [ask, setAsk] = useState<"" | "change" | "test" | "reopen">("");
  const f = found.data;
  return (
    <Dialog side title={f ? `Finding ${f.number}: ${f.title}` : "Finding"} onClose={onClose}>
      <ErrorNote error={found.error} />{found.isPending && <Loading />}
      {f && <>
        <p className="alert-facts"><SeverityMark severity={f.severity as Severity} /><Status kind={STATUS[f.status].kind}>{STATUS[f.status].label}</Status><span>{f.due_at ? `Due ${formatDateTime(f.due_at)} UTC` : "No date"}</span>{f.is_late && <Status kind="bad">late</Status>}{f.reopened > 0 && <Status kind="warn">came back {f.reopened} times</Status>}</p>
        <dl className="details">{([["What should be", f.expected], ["What is", f.actual], ["Cause", f.cause], ["Can lead to", f.impact], ["Answer of the management", f.response], ["What is done", f.action], ["Risk that stays", f.residual], ["Owner", f.owner], ["Evidence", proofText(f.evidence)], ["Found by", f.control ? `control ${f.control}` : f.created_by], ["Closed by", f.closed_by]] as const).filter(([, v]) => v).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
        <div className="actions">
          {canWrite && f.status !== "closed" && <button type="button" onClick={() => setAsk("change")}>Work on it</button>}
          {canWrite && f.status !== "closed" && f.status !== "retest" && <StepButton label="It is repaired, test it" keys={["findings"]} work={() => api.patch(`/findings/${id}`, { status: "retest" })} />}
          {canApprove && f.status === "retest" && f.owner !== user.email && <button type="button" className="primary" onClick={() => setAsk("test")}>Enter the test</button>}
          {canWrite && f.status === "closed" && <button type="button" onClick={() => setAsk("reopen")}>Open it again</button>}
        </div>
        <h3>History</h3><ol className="history">{f.history?.map((h, i) => <li key={i}><span className="when">{formatMoment(h.ts)}</span><span>{h.step.replaceAll("_", " ")} by {h.actor}</span>{typeof h.details.note === "string" && h.details.note && <span className="sub">{h.details.note}</span>}</li>)}</ol>
        {ask === "change" && <FormDialog title="Work on the finding" onClose={() => setAsk("")} submit="Save" keys={["findings"]} initial={f as unknown as Record<string, unknown>} fields={[SEVERITY, { name: "owner", label: "Owner" }, { name: "due_at", label: "Due (UTC)", kind: "time" }, { name: "cause", label: "Cause", kind: "area" }, { name: "response", label: "Answer of the management", kind: "area" }, { name: "action", label: "What is done", kind: "area" }, { name: "residual", label: "Risk that stays", kind: "area" }, { name: "note", label: "Note for the history", kind: "area" }]} save={(v) => api.patch(`/findings/${id}`, v)} />}
        {ask === "test" && <FormDialog title="Test of the repair" onClose={() => setAsk("")} submit="Enter it" keys={["findings", "compliance"]} fields={[{ name: "passed", label: "The repair works", kind: "check" }, { name: "note", label: "What you tested", kind: "area", required: true }, { name: "evidence", label: "Evidence", kind: "lines" }]} save={(v) => api.post(`/findings/${id}/retest`, { ...v, evidence: proof(v.evidence as string[]) })} />}
        {ask === "reopen" && <FormDialog title="Open it again" onClose={() => setAsk("")} submit="Open it" keys={["findings"]} fields={[{ name: "why", label: "Why", kind: "area", required: true }]} save={(v) => api.post(`/findings/${id}/reopen`, v)} />}
      </>}
    </Dialog>
  );
}

export function FindingTable({ rows, onOpen }: { rows: FindingRow[]; onOpen: (id: string) => void }) {
  return <Rows head={["Finding", "Severity", "State", "Owner", "Due (UTC)"]} empty="No finding." rows={rows.map((f) => ({ key: f.id, cells: [<span key="t" className="wrap-text"><button type="button" className="link" onClick={() => onOpen(f.id)}>{f.number}. {f.title}</button>{f.control && <span className="sub">{f.control}</span>}</span>, <SeverityMark key="s" severity={f.severity as Severity} />, <Status key="k" kind={STATUS[f.status].kind}>{STATUS[f.status].label}</Status>, f.owner || "nobody", f.is_late ? <Status key="d" kind="bad">{formatMoment(f.due_at ?? "")}, late</Status> : f.due_at ? formatMoment(f.due_at) : "no date"] }))} />;
}

export function Findings() {
  const canWrite = useCan("compliance:write");
  const [status, setStatus] = useState(""), [open, setOpen] = useState(""), [isNew, setNew] = useState(false);
  const found = useQuery({ queryKey: ["findings", "list", status], queryFn: () => api.get<FindingRow[]>(`/findings?status=${status}`) });
  return (
    <Panel className="flush" title="Findings" actions={<><select aria-label="State" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Every state</option>{Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>{canWrite && <button type="button" onClick={() => setNew(true)}>New finding</button>}</>}>
      <p className="hint inset">A control that fails makes one finding. Who repaired it does not close it: somebody else tests the repair.</p>
      <ErrorNote error={found.error} />{found.isPending && <Loading />}{found.data && <FindingTable rows={found.data} onOpen={setOpen} />}
      {open && <FindingDialog id={open} onClose={() => setOpen("")} />}
      {isNew && <FormDialog title="New finding" onClose={() => setNew(false)} submit="Write it down" keys={["findings"]} fields={NEW_FINDING} save={(v) => api.post("/findings", v)} />}
    </Panel>
  );
}

const DUTY: Record<string, { kind: "good" | "warn" | "bad" | "idle" | "new"; label: string }> = { assessing: { kind: "warn", label: "Somebody has to decide whether it is needed" }, preparing: { kind: "warn", label: "Is prepared" }, approved: { kind: "new", label: "Approved, a person sends it" }, sent: { kind: "good", label: "Sent by a person" }, not_needed: { kind: "idle", label: "Not needed" }, missed: { kind: "bad", label: "The time is over" } };
export function Duties() {
  const canWrite = useCan("compliance:write"), canApprove = useCan("compliance:approve");
  const { user } = useSession();
  const found = useQuery({ queryKey: ["duties"], refetchInterval: 60_000, queryFn: () => api.get<DutyRow[]>("/duties") });
  const [open, setOpen] = useState(""), [ask, setAsk] = useState<"" | "assess" | "draft" | "receipt">("");
  const history = useQuery({ queryKey: ["duties", open], enabled: Boolean(open), queryFn: () => api.get<{ step: string; actor: string; ts: string }[]>(`/duties/${open}/history`) });
  const d = found.data?.find((x) => x.id === open);
  const time = (x: DutyRow) => (["sent", "not_needed"].includes(x.status) ? "" : x.hours_left > 0 ? <Status kind={x.hours_left < 12 ? "bad" : "warn"}>{Math.floor(x.hours_left)} hours left</Status> : <Status kind="bad">{Math.ceil(-x.hours_left)} hours late</Status>);
  return (
    <Panel className="flush" title="Duties to tell an authority">
      <p className="hint inset">OriSOC counts the time and keeps the text. It sends nothing: a person approves the text, sends it, and enters the answer here.</p>
      <ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Case", "To", "Until (UTC)", "State", "Asked by"]} empty="No duty is open. They begin with a case when an approved obligation names a time." rows={found.data.map((x) => ({ key: x.id, cells: [<><button type="button" className="link" onClick={() => setOpen(x.id)}>Case {x.case_number}, {x.stage}</button><span className="sub wrap-text">{x.case_title}</span></>, <span key="r" className="wrap-text">{x.recipient}</span>, <>{formatMoment(x.deadline)}<span className="sub">{time(x)}</span></>, <Status key="s" kind={DUTY[x.status]?.kind ?? "idle"}>{DUTY[x.status]?.label ?? x.status}</Status>, <span key="c" className="wrap-text">{x.clause}</span>] }))} />}
      {d && <Dialog side title={`Case ${d.case_number}: ${d.recipient}`} onClose={() => setOpen("")}>
        <p><Status kind={DUTY[d.status]?.kind ?? "idle"}>{DUTY[d.status]?.label ?? d.status}</Status> {time(d)}</p>
        <dl className="details"><div><dt>Case</dt><dd><Link to={`/cases/${d.case_id}`}>{d.case_title}</Link></dd></div><div><dt>Clause</dt><dd>{d.clause}</dd></div><div><dt>The time began</dt><dd>{formatDateTime(d.clock_from)} UTC, {d.clock_why}</dd></div><div><dt>It ends</dt><dd>{formatDateTime(d.deadline)} UTC</dd></div>
          {d.assessment && <div><dt>Decision</dt><dd>{d.assessment} ({d.assessed_by})</dd></div>}{d.approved_by && <div><dt>Approved by</dt><dd>{d.approved_by}</dd></div>}{d.receipt && <div><dt>Receipt</dt><dd>{d.receipt}, entered by {d.sent_by}</dd></div>}</dl>
        {d.draft && <><h3>Text</h3><p className="prose pre">{d.draft}</p></>}
        <div className="actions">
          {canWrite && ["assessing", "missed"].includes(d.status) && !d.assessment && <button type="button" onClick={() => setAsk("assess")}>Decide whether it is needed</button>}
          {canWrite && ["preparing", "missed"].includes(d.status) && !d.approved_by && <button type="button" onClick={() => setAsk("draft")}>Write the text</button>}
          {canApprove && d.draft && !d.approved_by && d.drafted_by !== user.email && <StepButton primary label="Approve the text" keys={["duties"]} work={() => api.post(`/duties/${d.id}/approval`)} />}
          {canWrite && d.approved_by && !d.receipt && <button type="button" onClick={() => setAsk("receipt")}>I sent it: enter the answer</button>}
        </div>
        <h3>History</h3><ol className="history">{history.data?.map((h, i) => <li key={i}><span className="when">{formatMoment(h.ts)}</span><span>{h.step} by {h.actor}</span></li>)}</ol>
        {ask === "assess" && <FormDialog title="Is a message needed?" onClose={() => setAsk("")} submit="Write the decision down" keys={["duties"]} fields={[{ name: "is_needed", label: "A message is needed", kind: "check" }, { name: "why", label: "Why", kind: "area", required: true }]} save={(v) => api.post(`/duties/${d.id}/assessment`, v)} />}
        {ask === "draft" && <FormDialog title="Text for the authority" onClose={() => setAsk("")} submit="Keep the text" keys={["duties"]} initial={{ text: d.draft }} fields={[{ name: "text", label: "Text", kind: "area", rows: 12, required: true, hint: "No password, no card number, and only the persons that it needs." }]} save={(v) => api.put(`/duties/${d.id}/draft`, v)} />}
        {ask === "receipt" && <FormDialog title="What the authority answered" onClose={() => setAsk("")} submit="Enter it" keys={["duties"]} fields={[{ name: "reference", label: "Number of the receipt", required: true }, { name: "sent_at", label: "Sent at (UTC)", kind: "time", required: true }]} save={(v) => api.post(`/duties/${d.id}/receipt`, v)} />}
      </Dialog>}
    </Panel>
  );
}

const KINDS = ["fraud", "aml", "privacy", "personnel", "legal"];
export function Referrals() {
  const mayRead = useCan("restricted:read"), canRefer = useCan("cases:write");
  const found = useQuery({ queryKey: ["referrals"], enabled: mayRead, queryFn: () => api.get<Referral[]>("/referrals") });
  const [isNew, setNew] = useState(false), [open, setOpen] = useState<Referral | null>(null);
  return (
    <Panel className="flush" title="Referrals to other teams" actions={canRefer && <button type="button" onClick={() => setNew(true)}>Refer something</button>}>
      <p className="hint inset">For fraud, money laundering, privacy, personnel and legal questions. Only people with the right for restricted data read them, and each look is written down.</p>
      <ErrorNote error={found.error} />
      {mayRead ? found.data && <Rows head={["Referral", "Kind", "State", "Made (UTC)"]} empty="No referral." rows={found.data.map((r) => ({ key: r.id, cells: [<button key="o" type="button" className="link" onClick={() => setOpen(r)}>{r.title}</button>, r.kind, r.status.replaceAll("_", " "), formatDateTime(r.created_at)] }))} /> : <p className="empty">You may refer something, and not read what others referred.</p>}
      {isNew && <FormDialog title="Refer something" onClose={() => setNew(false)} submit="Refer it" keys={["referrals"]} fields={[{ name: "kind", label: "Kind", kind: "select", options: KINDS }, { name: "title", label: "Title", required: true }, { name: "facts", label: "Facts", kind: "area", rows: 6, required: true, hint: "What is known, without an accusation." }, { name: "case_id", label: "Case", hint: "The last part of its address, or empty" }]} save={(v) => api.post("/referrals", { ...v, case_id: v.case_id || null })} />}
      {open && <Dialog side title={open.title} onClose={() => setOpen(null)}><p className="prose pre">{open.facts}</p>{open.decision && <p>Decision of {open.decided_by}: {open.decision}</p>}
        <StepDecision id={open.id} onDone={() => setOpen(null)} /></Dialog>}
    </Panel>
  );
}
function StepDecision({ id, onDone }: { id: string; onDone: () => void }) {
  const [ask, setAsk] = useState(false);
  return <><div className="actions"><button type="button" onClick={() => setAsk(true)}>Decide</button></div>{ask && <FormDialog title="Decision" onClose={() => setAsk(false)} onDone={onDone} submit="Write it down" keys={["referrals"]} fields={[{ name: "status", label: "State", kind: "select", options: ["assessing", "reported", "no_action", "closed"] }, { name: "decision", label: "Decision and reason", kind: "area", required: true }]} save={(v) => api.post(`/referrals/${id}/decision`, v)} />}</>;
}
