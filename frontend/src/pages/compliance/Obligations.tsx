import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { SpecForm, StepButton, useChange } from "../../components/forms";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import type { Assessed, CatalogItem, Change, Conflict, ObligationData } from "../../console";
import type { Stored } from "../../governance";
import { formatDateTime } from "../../format";
import { useCan, useSession } from "../../session";
import { ControlState, percent, ScoreBar } from "./words";

const DECISION: Record<string, { kind: "good" | "warn" | "bad" | "idle"; label: string }> = { review: { kind: "warn", label: "Waits for a second person" }, approved: { kind: "good", label: "Approved" }, rejected: { kind: "bad", label: "Rejected" } };
const CHECKED: Record<string, string> = { publisher: "Checked at the publisher", secondary: "Checked in another source only", none: "Nobody could check this text. Read the original before you approve it." };

export function Assessment() {
  const found = useQuery({ queryKey: ["compliance", "assessment"], queryFn: () => api.get<Assessed[]>("/compliance/assessment") });
  const conflicts = useQuery({ queryKey: ["compliance", "conflicts"], queryFn: () => api.get<Conflict[]>("/compliance/obligations/conflicts") });
  const [open, setOpen] = useState<Assessed | null>(null);
  return (
    <>
      <p className="note note-warn">This shows what was measured against the obligations that your people approved. It is no certificate and no legal opinion.</p>
      <ErrorNote error={found.error ?? conflicts.error} />{found.isPending && <Loading />}
      {found.data?.length === 0 && <p className="empty">No obligation is approved yet. Begin under Obligations: one person proposes, and another one approves.</p>}
      <div className="columns">{found.data?.map((o) => (
        <Panel key={o.id} title={`${o.name} ${o.edition}`} actions={<button type="button" className="link" onClick={() => setOpen(o)}>Each clause</button>}>
          <ScoreBar score={o.score} />
          <p className="hint">{o.score.passed} of {o.score.applicable} clauses passed ({percent(o.score.passed_percent)}). {percent(o.score.assessed_percent)} were looked at. {o.sources.length > 0 && `Only for ${o.sources.join(", ")}.`}</p>
          {o.score.failed_critical.length > 0 && <p><Status kind="bad">Critical and not passed: {o.score.failed_critical.join(", ")}</Status></p>}
        </Panel>
      ))}</div>
      {conflicts.data && conflicts.data.length > 0 && <Panel title="Obligations that ask for different numbers" className="flush">
        <p className="hint inset">OriSOC chooses nothing here. Your people decide which number is right, and for which systems.</p>
        <Rows head={["Number", "Value", "Asked by", "For"]} empty="" rows={conflicts.data.flatMap((c) => c.values.map((v, i) => ({ key: `${c.condition}${i}`, cells: [c.condition.replaceAll("_", " "), String(v.value), <span key="a" className="wrap-text">{v.asked_by.join(", ")}</span>, v.sources.join(", ")] })))} />
      </Panel>}
      {open && <Dialog side title={`${open.name} ${open.edition}`} onClose={() => setOpen(null)}>
        <Rows head={["Clause", "State", "Why"]} empty="No clause applies." rows={open.clauses.map((c) => ({ key: c.clause, cells: [<span key="c" className="wrap-text">{c.clause}<span className="sub">{c.title}</span></span>, <ControlState key="s" state={c.state} />, <span key="w" className="wrap-text">{c.parts.map((p) => `${p.control ?? ""} ${p.why ?? ""}`.trim()).filter(Boolean).join(" ")}</span>] }))} />
      </Dialog>}
    </>
  );
}

function Proposal({ item, record, onClose }: { item: CatalogItem; record?: Stored<ObligationData>; onClose: () => void }) {
  const canWrite = useCan("compliance:write"), canApprove = useCan("compliance:approve");
  const { user } = useSession();
  const i = item.instrument, before = record?.data;
  const [applies, setApplies] = useState(before?.applies ?? true), [why, setWhy] = useState(before?.why ?? ""), [owner, setOwner] = useState(before?.owner ?? user.email), [review, setReview] = useState(before?.next_review ?? "");
  const [services, setServices] = useState(before?.services ?? ""), [sources, setSources] = useState((before?.sources ?? []).join("\n"));
  const [clauses, setClauses] = useState<ObligationData["clauses"]>(before?.clauses ?? {});
  const history = useQuery({ queryKey: ["compliance", "history", record?.id], enabled: Boolean(record), queryFn: () => api.get<Change<ObligationData>[]>(`/compliance/obligations/${record?.id ?? ""}/history`) });
  const save = useChange(() => api.post(`/compliance/obligations?version=${record?.version ?? 0}`, { pack: item.pack, instrument: i.id, applies, why, owner, next_review: review, services, sources: sources.split("\n").map((s) => s.trim()).filter(Boolean), clauses }), ["compliance"], onClose);
  const set = (id: string, change: { applies?: boolean; why?: string }) => {
    const next = { ...clauses[id], ...change };
    const rest = Object.fromEntries(Object.entries(clauses).filter(([key]) => key !== id));
    setClauses(next.applies === false || next.why ? { ...rest, [id]: next } : rest);
  };
  const isMine = before?.proposed_by === user.email;
  return (
    <Dialog side title={`${i.name} ${i.edition}`} onClose={onClose}>
      <p>{i.issuer}. <a href={i.url} target="_blank" rel="noreferrer">Original text</a></p>
      <p className={i.checked === "publisher" ? "hint" : "note note-warn"}>{CHECKED[i.checked] ?? i.checked}{i.checked_at && ` (${i.checked_at})`} {i.published_note} {i.note}{i.licensed && " The text is licensed, so only its numbers and our own short titles are here."}</p>
      {record && <p><Status kind={DECISION[record.status]?.kind ?? "idle"}>{DECISION[record.status]?.label ?? record.status}</Status> Proposed by {before?.proposed_by}{before?.decided_by && `, decided by ${before.decided_by}`}</p>}
      {record?.status === "review" && canApprove && !isMine && <div className="actions">
        <StepButton primary label="Approve it" keys={["compliance"]} work={() => api.post(`/compliance/obligations/${record.id}/decision`, { approve: true, version: record.version }).then(onClose)} />
        <StepButton label="Reject it" keys={["compliance"]} work={() => api.post(`/compliance/obligations/${record.id}/decision`, { approve: false, version: record.version }).then(onClose)} /></div>}
      {record?.status === "review" && isMine && <p className="hint">Somebody else decides about it.</p>}
      <form onSubmit={(e) => {
        e.preventDefault();
        save.mutate(undefined);
      }}>
        <fieldset disabled={!canWrite}>
          <legend>Your decision</legend>
          <label className="check"><input type="checkbox" checked={applies} onChange={(e) => setApplies(e.target.checked)} />It applies to us</label>
          <Field label="Why">{(id) => <textarea id={id} className="text" required minLength={10} rows={2} value={why} onChange={(e) => setWhy(e.target.value)} />}</Field>
          <div className="form-row"><Field label="Owner">{(id) => <input id={id} required value={owner} onChange={(e) => setOwner(e.target.value)} />}</Field><Field label="Look at it again on">{(id) => <input id={id} type="date" required value={review} onChange={(e) => setReview(e.target.value)} />}</Field></div>
          <Field label="Services that it covers">{(id) => <input id={id} value={services} onChange={(e) => setServices(e.target.value)} />}</Field>
          <Field label="Log sources" hint="One on each line. Empty: all.">{(id) => <textarea id={id} className="text" rows={2} value={sources} onChange={(e) => setSources(e.target.value)} />}</Field>
        </fieldset>
        <h3>{i.clauses.length} clauses</h3>
        {i.clauses.map((c) => <details key={c.id} className="clause">
          <summary><strong>{c.id}</strong> {c.title} {c.unconfirmed.length > 0 && <Status kind="warn">not confirmed</Status>}{clauses[c.id]?.applies === false && <Status kind="idle">does not apply</Status>}</summary>
          <p className="hint">{c.force}. Controls: {c.controls.join(", ") || "none"}. {c.note} {c.unconfirmed.length > 0 && `Nobody could confirm: ${c.unconfirmed.join(", ")}. Say below what you read.`}</p>
          <label className="check"><input type="checkbox" disabled={!canWrite} checked={clauses[c.id]?.applies !== false} onChange={(e) => set(c.id, { applies: e.target.checked ? undefined : false })} />It applies</label>
          <Field label="Note or reason">{(id) => <input id={id} disabled={!canWrite} value={clauses[c.id]?.why ?? ""} onChange={(e) => set(c.id, { why: e.target.value })} />}</Field>
        </details>)}
        <ErrorNote error={save.error} />
        {canWrite && <div className="actions"><button type="submit" className="primary" disabled={save.isPending}>{record ? "Propose the change" : "Propose it"}</button></div>}
      </form>
      {history.data && <><h3>History</h3><Rows head={["Version", "Change", "By", "When (UTC)"]} empty="" rows={history.data.map((h) => ({ key: String(h.version), cells: [h.version, h.change, h.actor, formatDateTime(h.ts)] }))} /></>}
    </Dialog>
  );
}

export function Obligations() {
  const canWrite = useCan("compliance:write");
  const catalog = useQuery({ queryKey: ["compliance", "instruments"], queryFn: () => api.get<CatalogItem[]>("/compliance/instruments") });
  const records = useQuery({ queryKey: ["compliance", "obligations"], queryFn: () => api.get<Stored<ObligationData>[]>("/compliance/obligations") });
  const profile = useQuery({ queryKey: ["compliance", "profile"], queryFn: () => api.get<Record<string, unknown>>("/compliance/profile") });
  const [all, setAll] = useState(false), [words, setWords] = useState(""), [open, setOpen] = useState<CatalogItem | null>(null), [about, setAbout] = useState(false);
  const shown = (catalog.data ?? []).filter((c) => (all || c.fits || c.decision) && `${c.instrument.name} ${c.instrument.issuer} ${c.pack_title}`.toLowerCase().includes(words.toLowerCase()));
  return (
    <>
      <div className="search"><input type="search" aria-label="Find a law or standard" placeholder="Find a law or standard" value={words} onChange={(e) => setWords(e.target.value)} />
        <label className="check"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />Also those of other countries</label>{canWrite && <button type="button" onClick={() => setAbout(true)}>About our organization</button>}</div>
      <ErrorNote error={catalog.error ?? records.error} />{catalog.isPending && <Loading />}
      {catalog.data && <Panel className="flush"><p className="hint inset">Everything here is a proposal until two of your people decided about it.</p>
        <Rows head={["Law, guideline or standard", "Pack", "Text", "Decision", "Next look"]} empty="Nothing has these words." rows={shown.map((c) => ({ key: c.pack + c.instrument.id, cells: [
          <span key="n" className="wrap-text"><button type="button" className="link" onClick={() => setOpen(c)}>{c.instrument.name} {c.instrument.edition}</button><span className="sub">{c.instrument.issuer}, {c.instrument.clauses.length} clauses</span></span>, <span key="p" className="wrap-text">{c.pack_title}</span>,
          c.instrument.checked === "publisher" ? <Status kind="good">checked</Status> : <Status kind="warn">{c.instrument.checked === "none" ? "not checked" : "checked in part"}</Status>,
          c.decision ? <><Status kind={DECISION[c.decision.status]?.kind ?? "idle"}>{DECISION[c.decision.status]?.label ?? c.decision.status}</Status><span className="sub">{c.decision.applies ? "applies" : "does not apply"}{c.decision.is_old && ", the pack has a newer text"}</span></> : "none yet", c.decision?.next_review ?? "",
        ] }))} /></Panel>}
      {open && <Proposal item={open} record={records.data?.find((r) => r.data.pack === open.pack && r.data.instrument === open.instrument.id)} onClose={() => setOpen(null)} />}
      {about && profile.data && <Dialog side title="About our organization" onClose={() => setAbout(false)}><SpecForm keys={["compliance"]} submit="Save" onDone={() => setAbout(false)} initial={{ ...profile.data, is_critical: profile.data.is_critical === null ? "" : String(profile.data.is_critical) }} fields={[
        { name: "legal_entity", label: "Legal name" }, { name: "jurisdictions", label: "Countries", kind: "lines", hint: "BD, EU, US: one on each line" }, { name: "licenses", label: "Licenses", kind: "lines" }, { name: "products", label: "Products", kind: "lines" }, { name: "payment_channels", label: "Payment channels", kind: "lines" },
        { name: "data_places", label: "Where data are kept", kind: "lines" }, { name: "outsourced", label: "Outsourced work", kind: "lines" }, { name: "contracts", label: "Contracts that ask for something", kind: "lines" }, { name: "is_critical", label: "Named as critical infrastructure", kind: "select", options: [{ value: "", label: "Nobody said" }, { value: "true", label: "Yes" }, { value: "false", label: "No" }] },
      ]} save={(v) => api.put("/compliance/profile", { ...v, is_critical: v.is_critical === "" ? null : v.is_critical === "true" })} /></Dialog>}
    </>
  );
}
