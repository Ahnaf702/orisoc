import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, StepButton, useChange } from "../../components/forms";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Loading, Panel, Status, Tabs } from "../../components/ui";
import { formatDateTime, formatNumber } from "../../format";
import type { Compartment, Elevation, Engagement, ExportRequest, Review, ReviewItem, Scope, Stored } from "../../governance";

const VIEWS = [
  { value: "rights", label: "Rights for a time" }, { value: "reviews", label: "Reviews" }, { value: "sight", label: "What people see" },
  { value: "exports", label: "Exports" }, { value: "audits", label: "Auditors" },
] as const;
type View = (typeof VIEWS)[number]["value"];
export const ELEVATION = {
  waiting: { kind: "warn", label: "Waits for a decision" }, active: { kind: "good", label: "Active" }, rejected: { kind: "bad", label: "Rejected" },
  ended: { kind: "idle", label: "Ended" }, expired: { kind: "idle", label: "Time is over" },
} as const;

function Rights() {
  const list = useQuery({ queryKey: ["elevations"], queryFn: () => api.get<Elevation[]>("/access/elevations") });
  const [review, setReview] = useState<Elevation | null>(null);
  const activity = useQuery({ queryKey: ["elevations", "activity", review?.id], enabled: review !== null, queryFn: () => api.get<{ ts: string; action: string; resource: string; outcome: string }[]>(`/access/elevations/${review?.id ?? ""}/activity`) });
  return (
    <Panel title="Rights for a time" className="flush">
      <p className="hint inset">Somebody asks with a reason and a ticket, and another person decides. Accounts of one person count as one. People ask on their own page under Account.</p>
      <ErrorNote error={list.error} />
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Person", "Rights", "Why", "State", ""]} empty="Nobody has asked yet." rows={list.data.map((e) => ({ key: e.id, cells: [
        <>{e.email}<span className="sub">{formatDateTime(e.requested_at)} UTC</span></>, e.permissions.join(", "), <>{e.reason}<span className="sub">{e.ticket}, {e.minutes} minutes</span></>,
        <><Status kind={ELEVATION[e.status].kind}>{ELEVATION[e.status].label}</Status>{e.ends_at && <span className="sub">until {formatDateTime(e.ends_at)} UTC, by {e.decided_by}</span>}{e.reviewed_by && <span className="sub">Looked at by {e.reviewed_by}</span>}</>,
        <div key="a" className="actions">
          {e.status === "waiting" && <><StepButton primary label="Approve" keys={["elevations"]} work={() => api.post(`/access/elevations/${e.id}/decision`, { approve: true })} /><StepButton label="Reject" keys={["elevations"]} work={() => api.post(`/access/elevations/${e.id}/decision`, { approve: false })} /></>}
          {e.status === "active" && <StepButton label="End now" keys={["elevations"]} work={() => api.post(`/access/elevations/${e.id}/end`)} />}
          {(e.status === "ended" || e.status === "expired") && e.decided_by && !e.reviewed_by && <button type="button" onClick={() => setReview(e)}>Look at the use</button>}
        </div>,
      ] }))} />}
      {review && <FormDialog title={`What ${review.email} did`} onClose={() => setReview(null)} submit="I looked at it" keys={["elevations"]} fields={[{ name: "note", label: "What you found", kind: "area", required: true }]} save={(v) => api.post(`/access/elevations/${review.id}/review`, v)}>
        <ErrorNote error={activity.error} />
        {activity.isPending && <Loading />}
        {activity.data && <Rows head={["Time (UTC)", "Action", "About", "Result"]} empty="Nothing was recorded in this time." rows={activity.data.map((a, i) => ({ key: String(i), cells: [formatDateTime(a.ts), a.action, a.resource, a.outcome] }))} />}
      </FormDialog>}
    </Panel>
  );
}

function Items({ review, onClose }: { review: Review; onClose: () => void }) {
  const items = useQuery({ queryKey: ["reviews", review.id], queryFn: () => api.get<ReviewItem[]>(`/access/reviews/${review.id}`) });
  const [keep, setKeep] = useState<ReviewItem | null>(null);
  const remove = useChange((id: string) => api.post(`/access/reviews/items/${id}`, { decision: "remove", note: "Not needed any more" }), ["reviews"]);
  return (
    <Dialog side title={review.title} onClose={onClose}>
      <p className="hint">As it was when the review began. “Remove” turns the account off or revokes the token at once.</p>
      <ErrorNote error={items.error ?? remove.error} />
      {items.isPending && <Loading />}
      {items.data && <Rows head={["Who", "Facts", "Decision"]} empty="Nothing to look at." rows={items.data.map((i) => ({ key: i.id, cells: [
        <>{i.subject}<span className="sub">{i.kind === "token" ? `Token of ${String(i.facts.owner)}` : i.role}</span></>,
        <>{(i.facts.permissions as string[]).length} rights{i.facts.unused ? <span className="sub"><Status kind="warn">Not used for 60 days</Status></span> : null}{i.kind === "account" && !i.facts.second_factor && <span className="sub">No second factor</span>}</>,
        i.decision ? <>{i.decision === "keep" ? <Status kind="good">Stays</Status> : <Status kind="idle">Removed</Status>}<span className="sub">{i.decided_by}: {i.note}</span></> : <div className="actions"><button type="button" onClick={() => setKeep(i)}>Keep</button><ConfirmButton label="Remove" confirm="Remove now" busy={remove.isPending} onConfirm={() => remove.mutate(i.id)} /></div>,
      ] }))} />}
      {!review.closed_at && <StepButton primary label="Close the review" keys={["reviews"]} work={() => api.post(`/access/reviews/${review.id}/close`)} />}
      {keep && <FormDialog title={`Keep ${keep.subject}`} onClose={() => setKeep(null)} submit="Keep" keys={["reviews"]} fields={[{ name: "note", label: "Why it is still needed", kind: "area", required: true }]} save={(v) => api.post(`/access/reviews/items/${keep.id}`, { ...v, decision: "keep" })} />}
    </Dialog>
  );
}

function Reviews() {
  const list = useQuery({ queryKey: ["reviews"], queryFn: () => api.get<Review[]>("/access/reviews") });
  const [open, setOpen] = useState<Review | null>(null);
  const [start, setStart] = useState(false);
  return (
    <Panel title="Reviews of accounts and tokens" className="flush" actions={<button type="button" onClick={() => setStart(true)}>Start a review</button>}>
      <ErrorNote error={list.error} />
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Review", "Until (UTC)", "Open", "State"]} numeric={[2]} empty="No review yet." rows={list.data.map((r) => ({ key: r.id, cells: [
        <button key="o" type="button" className="link" onClick={() => setOpen(r)}>{r.title}</button>, formatDateTime(r.due_at), `${r.open} of ${r.items}`, r.closed_at ? <Status kind="good">Closed</Status> : <Status kind="warn">Open</Status>,
      ] }))} />}
      {open && <Items review={open} onClose={() => setOpen(null)} />}
      {start && <FormDialog title="Start a review" onClose={() => setStart(false)} submit="Start" keys={["reviews"]} initial={{ days: 14 }} fields={[{ name: "title", label: "Name", required: true, hint: "For example: first quarter of 2027" }, { name: "days", label: "Days to finish it", kind: "number", min: 1, max: 90 }]} save={(v) => api.post("/access/reviews", v)} />}
    </Panel>
  );
}

function Sight() {
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: () => api.get<Stored<Scope>[]>("/access/scopes") });
  const groups = useQuery({ queryKey: ["compartments"], queryFn: () => api.get<Compartment[]>("/access/compartments") });
  const [scope, setScope] = useState<Stored<Scope> | "new" | null>(null);
  const [group, setGroup] = useState<Compartment | "new" | null>(null);
  const remove = useChange((id: string) => api.delete(`/access/scopes/${id}`), ["scopes"]);
  return (
    <>
      <Panel title="Limits on the logs" className="flush" actions={<button type="button" onClick={() => setScope("new")}>Add a limit</button>}>
        <p className="hint inset">These people see only some log sources, or not every field. Alerts, dashboards, answers and reports are made from all logs, so they are closed for them.</p>
        <ErrorNote error={scopes.error ?? remove.error} />
        {scopes.data && <Rows head={["Name", "For", "Sources", "Hidden fields", ""]} empty="Everybody with the right to read logs sees all of them." rows={scopes.data.map((s) => ({ key: s.id, cells: [
          <button key="n" type="button" className="link" onClick={() => setScope(s)}>{s.name}</button>, [...s.data.users, ...s.data.roles.map((r) => `role ${r}`)].join(", "), s.data.sources.join(", ") || "all", s.data.hidden.join(", ") || "none",
          <ConfirmButton key="d" label="Delete" confirm="Delete limit" onConfirm={() => remove.mutate(s.id)} />,
        ] }))} />}
      </Panel>
      <Panel title="Compartments for cases" className="flush" actions={<button type="button" onClick={() => setGroup("new")}>Add a compartment</button>}>
        <p className="hint inset">Only its members can find or open a case in a compartment. Administrators are no exception, and a change of the members is in the audit log.</p>
        <ErrorNote error={groups.error} />
        {groups.data && <Rows head={["Name", "Members", "About"]} empty="No compartment yet." rows={groups.data.map((g) => ({ key: g.id, cells: [<button key="n" type="button" className="link" onClick={() => setGroup(g)}>{g.name}</button>, g.members.join(", "), g.description] }))} />}
      </Panel>
      {scope && <FormDialog title={scope === "new" ? "New limit" : scope.name} onClose={() => setScope(null)} submit="Save" keys={["scopes"]} initial={scope === "new" ? { users: [], roles: [], sources: [], hidden: [] } : { name: scope.name, ...scope.data }}
        fields={[{ name: "name", label: "Name", required: true }, { name: "users", label: "People", kind: "lines", hint: "Email addresses, one on each line" }, { name: "roles", label: "Roles", kind: "lines" }, { name: "sources", label: "Log sources", kind: "lines", hint: "Names, one on each line. Empty means all." }, { name: "hidden", label: "Fields that they do not see", kind: "lines", hint: "Such as command_line or fields.branch. The original record is hidden too." }]}
        save={(v) => (scope === "new" ? api.post("/access/scopes", v) : api.put(`/access/scopes/${scope.id}`, v))} />}
      {group && <FormDialog title={group === "new" ? "New compartment" : group.name} onClose={() => setGroup(null)} submit="Save" keys={["compartments", "cases"]} initial={group === "new" ? { members: [] } : { name: group.name, members: group.members, description: group.description }}
        fields={[{ name: "name", label: "Name", required: true }, { name: "members", label: "Members", kind: "lines", required: true, hint: "Email addresses, one on each line" }, { name: "description", label: "About" }]}
        save={(v) => (group === "new" ? api.post("/access/compartments", v) : api.put(`/access/compartments/${group.id}`, v))} />}
    </>
  );
}

function Exports() {
  const found = useQuery({ queryKey: ["export-requests"], queryFn: () => api.get<{ policy: { records: number; sources: string[] }; requests: ExportRequest[] }>("/access/exports") });
  const [edit, setEdit] = useState(false);
  return (
    <Panel title="Exports that need a second person" className="flush" actions={<button type="button" onClick={() => setEdit(true)}>Change the rule</button>}>
      {found.data && <p className="hint inset">{found.data.policy.records ? `From ${formatNumber(found.data.policy.records)} events on` : "No number of events needs an approval"}{found.data.policy.sources.length > 0 && `, and always for ${found.data.policy.sources.join(", ")}`}. Each line of an approved file names who got it.</p>}
      <ErrorNote error={found.error} />
      {found.data && <Rows head={["Person", "What", "Events", "State", ""]} numeric={[2]} empty="Nobody has asked yet." rows={found.data.requests.map((r) => ({ key: r.id, cells: [
        <>{r.requested_by}<span className="sub">{formatDateTime(r.requested_at)} UTC</span></>, <>{r.reason}<span className="sub"><code>{r.query || "everything"}</code> from {formatDateTime(r.from_ts)} to {formatDateTime(r.to_ts)}</span></>, formatNumber(r.records),
        <>{r.status}{r.watermark && <span className="sub">{r.watermark}</span>}</>,
        r.status === "waiting" && <div key="a" className="actions"><StepButton primary label="Approve" keys={["export-requests"]} work={() => api.post(`/access/exports/${r.id}/decision`, { approve: true })} /><StepButton label="Reject" keys={["export-requests"]} work={() => api.post(`/access/exports/${r.id}/decision`, { approve: false })} /></div>,
      ] }))} />}
      {edit && <FormDialog title="Exports" onClose={() => setEdit(false)} submit="Save" keys={["export-requests"]} initial={found.data?.policy as never} fields={[{ name: "records", label: "From how many events on", kind: "number", min: 0, hint: "0 means never" }, { name: "sources", label: "Always for these log sources", kind: "lines" }]} save={(v) => api.put("/access/exports/policy", v)} />}
    </Panel>
  );
}

function Audits() {
  const list = useQuery({ queryKey: ["engagements"], queryFn: () => api.get<Stored<Engagement>[]>("/access/engagements") });
  const [open, setOpen] = useState(false);
  return (
    <Panel title="Auditors" className="flush" actions={<button type="button" onClick={() => setOpen(true)}>Add an audit</button>}>
      <p className="hint inset">An account with the role “auditor” can read the evidence of one period, until a day, and nothing else. Without an audit here it can do nothing.</p>
      <ErrorNote error={list.error} />
      {list.data && <Rows head={["Audit", "Who", "Period", "Access until (UTC)", ""]} empty="No audit yet." rows={list.data.map((e) => ({ key: e.id, cells: [
        <>{e.name}<span className="sub">{e.data.firm}</span></>, e.data.auditors.join(", "), `${e.data.period_start.slice(0, 10)} to ${e.data.period_end.slice(0, 10)}`, formatDateTime(e.data.access_until),
        <StepButton key="e" label="End" keys={["engagements"]} work={() => api.delete(`/access/engagements/${e.id}`)} />,
      ] }))} />}
      {open && <FormDialog title="New audit" onClose={() => setOpen(false)} submit="Give access" keys={["engagements"]} initial={{ auditors: [] }}
        fields={[{ name: "name", label: "Name", required: true }, { name: "auditors", label: "Auditors", kind: "lines", required: true, hint: "Email addresses of accounts with the role auditor" }, { name: "firm", label: "Company" }, { name: "period_start", label: "Evidence from (UTC)", kind: "time", required: true }, { name: "period_end", label: "Evidence to (UTC)", kind: "time", required: true }, { name: "access_until", label: "Access until (UTC)", kind: "time", required: true }]}
        save={(v) => api.post("/access/engagements", v)} />}
    </Panel>
  );
}

export default function Access() {
  const [view, setView] = useState<View>("rights");
  const Shown = { rights: Rights, reviews: Reviews, sight: Sight, exports: Exports, audits: Audits }[view];
  return (
    <>
      <header className="page-head"><h1>Access</h1><Tabs label="View" value={view} options={[...VIEWS]} onChange={setView} /></header>
      <Shown />
    </>
  );
}
