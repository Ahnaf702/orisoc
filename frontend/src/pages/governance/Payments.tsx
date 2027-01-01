import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, SpecForm, StepButton, useChange } from "../../components/forms";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../../components/ui";
import { formatDateTime, formatNumber } from "../../format";
import type { Day, ListEntry, Plan, Stored, WatchList } from "../../governance";
import { useCan } from "../../session";

const VIEWS = [{ value: "days", label: "Complete days" }, { value: "lists", label: "Lists" }, { value: "places", label: "Places" }] as const;
type View = (typeof VIEWS)[number]["value"];
export const DAY = {
  complete: { kind: "good", label: "Complete" }, open: { kind: "idle", label: "Not over yet" }, mismatch: { kind: "bad", label: "Does not match" }, no_claim: { kind: "warn", label: "No total to compare with" },
} as const;

/** What is wrong with a day, in words. */
export function dayProblems({ figures: f }: Pick<Day, "figures">): string[] {
  return [
    ...f.wrong, ...(f.missing && f.gaps.length ? [`Missing numbers: ${f.gaps.slice(0, 3).map(([a, b]) => (a === b ? a : `${a} to ${b}`)).join(", ")}`] : []),
    ...(f.duplicates ? [`${formatNumber(f.duplicates)} came twice`] : []), ...(f.late ? [`${formatNumber(f.late)} came late`] : []), ...(f.out_of_order ? [`${formatNumber(f.out_of_order)} out of order`] : []),
    ...(f.clock_ahead ? [`${formatNumber(f.clock_ahead)} from a clock that is ahead`] : []),
  ];
}

function Days() {
  const canWrite = useCan("sources:write");
  const found = useQuery({ queryKey: ["completeness"], queryFn: () => api.get<{ plans: Stored<Plan>[]; results: Day[] }>("/completeness") });
  const [plan, setPlan] = useState<Stored<Plan> | "new" | null>(null);
  const [claim, setClaim] = useState(false);
  const [explain, setExplain] = useState<Day | null>(null);
  const remove = useChange((id: string) => api.delete(`/completeness/plans/${id}`), ["completeness"]);
  return (
    <>
      <Panel title="Are all payment events here?" className="flush" actions={canWrite && <><button type="button" onClick={() => setClaim(true)}>Enter a total</button><button type="button" onClick={() => setPlan("new")}>Watch a source</button></>}>
        <p className="hint inset">OriSOC compares what it stored with the numbers and totals of the source, for each business day. This is about logs. It is no settlement of money.</p>
        <ErrorNote error={found.error} />
        {found.isPending && <Loading />}
        {found.data && <Rows head={["Day", "Source", "Stored", "Stated", "State", ""]} numeric={[2, 3]} empty="No day yet. Say which source to watch." rows={found.data.results.map((d) => ({ key: d.source + d.business_date + d.batch, cells: [
          <>{d.business_date}{d.batch && <span className="sub">{d.batch}</span>}</>, d.source, formatNumber(d.figures.stored), d.figures.claim?.records == null ? "nothing" : formatNumber(d.figures.claim.records),
          <><Status kind={DAY[d.status].kind}>{DAY[d.status].label}</Status>{dayProblems(d).map((p) => <span key={p} className="sub">{p}</span>)}{d.explanation && <span className="sub">{d.explained_by}: {d.explanation}</span>}</>,
          canWrite && <div key="a" className="actions"><StepButton label="Check again" keys={["completeness"]} work={() => api.post("/completeness/check", { source: d.source, business_date: d.business_date })} />{d.status === "mismatch" && !d.explanation && <button type="button" onClick={() => setExplain(d)}>Explain</button>}</div>,
        ] }))} />}
      </Panel>
      <Panel title="Watched sources" className="flush">
        {found.data && <Rows head={["Source", "Day ends", "Compares", "Told", ""]} empty="No source is watched yet." rows={found.data.plans.map((p) => ({ key: p.id, cells: [
          <button key="n" type="button" className="link" disabled={!canWrite} onClick={() => setPlan(p)}>{p.name}</button>, `${p.data.cutoff} ${p.data.timezone}`, [p.data.has_sequence && "numbers", p.data.has_statement && "totals"].filter(Boolean).join(" and ") || "fields only", p.data.owner || "nobody",
          canWrite && <ConfirmButton key="d" label="Stop" confirm="Stop watching" onConfirm={() => remove.mutate(p.id)} />,
        ] }))} />}
      </Panel>
      {plan && <FormDialog title={plan === "new" ? "Watch a source" : plan.name} onClose={() => setPlan(null)} submit="Save" keys={["completeness"]}
        initial={plan === "new" ? { timezone: "Asia/Dhaka", cutoff: "23:59", grace_minutes: 60, has_sequence: true, has_statement: true, mandatory: ["fields.transaction"], late_minutes: 60, clock_seconds: 300 } : { source: plan.name, ...plan.data }}
        fields={[{ name: "source", label: "Log source", required: true }, { name: "timezone", label: "Time zone of the business day", required: true }, { name: "cutoff", label: "The day ends at", required: true }, { name: "grace_minutes", label: "Wait after the end, minutes", kind: "number", min: 0 },
          { name: "has_sequence", label: "Records have running numbers", kind: "check" }, { name: "has_statement", label: "The source states totals", kind: "check" }, { name: "owner", label: "Who is told", hint: "An email address" }, { name: "mandatory", label: "Fields that may not be empty", kind: "lines" },
          { name: "late_minutes", label: "Late after minutes", kind: "number", min: 1 }, { name: "clock_seconds", label: "Clock ahead after seconds", kind: "number", min: 1 }]}
        save={(v) => api.put("/completeness/plans", v)} />}
      {claim && <FormDialog title="Total of a day" onClose={() => setClaim(false)} submit="Save" keys={["completeness"]}
        fields={[{ name: "source", label: "Log source", required: true }, { name: "business_date", label: "Business day", required: true, hint: "2027-01-31" }, { name: "batch", label: "Batch" }, { name: "records", label: "Records", kind: "number", min: 0 }, { name: "amount_minor", label: "Sum in the smallest unit", kind: "number", hint: "For example paisa or cents" }, { name: "currency", label: "Currency" }, { name: "first_number", label: "First number", kind: "number" }, { name: "last_number", label: "Last number", kind: "number" }]}
        save={(v) => api.post("/completeness/claims", v)} />}
      {explain && <FormDialog title={`Explain ${explain.business_date}`} onClose={() => setExplain(null)} submit="Save" keys={["completeness"]} fields={[{ name: "text", label: "What happened", kind: "area", required: true, hint: "The day stays marked as not matching." }]} save={(v) => api.post("/completeness/explain", { ...v, source: explain.source, business_date: explain.business_date, batch: explain.batch })} />}
    </>
  );
}

function Entries({ list, onClose }: { list: WatchList; onClose: () => void }) {
  const canWrite = useCan("detections:write");
  const entries = useQuery({ queryKey: ["lists", list.name], queryFn: () => api.get<ListEntry[]>(`/lists/${encodeURIComponent(list.name)}/entries`) });
  const remove = useChange((value: string) => api.post(`/lists/${encodeURIComponent(list.name)}/entries/remove`, { values: [value] }), ["lists"]);
  return (
    <Dialog side title={list.name} onClose={onClose}>
      <p className="hint">{list.data.description}</p>
      {canWrite && <SpecForm submit="Add" keys={["lists"]} fields={[{ name: "values", label: "New entries", kind: "lines", required: true, hint: "One on each line" }, { name: "note", label: "Note" }]} save={(v) => api.post(`/lists/${encodeURIComponent(list.name)}/entries`, v)} />}
      <ErrorNote error={entries.error ?? remove.error} />
      {entries.data && <Rows head={["Value", "Since (UTC)", "Until (UTC)", "From", ""]} empty="The list is empty." rows={entries.data.map((e) => ({ key: e.value, cells: [<code key="v">{e.value}</code>, formatDateTime(e.added_at), e.expires_at ? formatDateTime(e.expires_at) : "removed by hand", <>{e.origin}{e.note && <span className="sub">{e.note}</span>}</>, canWrite && <ConfirmButton key="r" label="Remove" confirm="Remove entry" onConfirm={() => remove.mutate(e.value)} />] }))} />}
    </Dialog>
  );
}

function Lists() {
  const canWrite = useCan("detections:write");
  const lists = useQuery({ queryKey: ["lists"], queryFn: () => api.get<WatchList[]>("/lists") });
  const [open, setOpen] = useState<WatchList | null>(null);
  const [edit, setEdit] = useState<WatchList | "new" | null>(null);
  const remove = useChange((id: string) => api.delete(`/lists/${id}`), ["lists"]);
  return (
    <Panel title="Lists for rules" className="flush" actions={canWrite && <button type="button" onClick={() => setEdit("new")}>New list</button>}>
      <p className="hint inset">Write <code>user:@name</code> in a rule to ask for members of a list. A rule can fill a list with what it found, for example an account with a new SIM card.</p>
      <ErrorNote error={lists.error ?? remove.error} />
      {lists.isPending && <Loading />}
      {lists.data && <Rows head={["List", "Entries", "Filled by", "Counts for", ""]} numeric={[1]} empty="No list yet." rows={lists.data.map((l) => ({ key: l.id, cells: [
        <><button type="button" className="link" onClick={() => setOpen(l)}>{l.name}</button><span className="sub">{l.data.description}</span></>, formatNumber(l.entries), l.data.rules.length ? `${l.data.rules.join(", ")} (${l.data.take})` : "hand", l.data.hours ? `${l.data.hours} hours` : "until removed",
        canWrite && <div key="a" className="actions"><button type="button" onClick={() => setEdit(l)}>Change</button><ConfirmButton label="Delete" confirm="Delete list" onConfirm={() => remove.mutate(l.id)} /></div>,
      ] }))} />}
      {open && <Entries list={open} onClose={() => setOpen(null)} />}
      {edit && <FormDialog title={edit === "new" ? "New list" : edit.name} onClose={() => setEdit(null)} submit="Save" keys={["lists"]} initial={edit === "new" ? { take: "user", rules: [], hours: 0 } : { name: edit.name, ...edit.data }}
        fields={[{ name: "name", label: "Name", required: true, hint: "Small letters, digits and _" }, { name: "description", label: "About" }, { name: "rules", label: "Rules that fill it", kind: "lines", hint: "Numbers such as ORI-BANK-001" }, { name: "take", label: "Field that is taken from the event" }, { name: "hours", label: "An entry counts for hours", kind: "number", min: 0, hint: "0: until somebody removes it" }]}
        save={(v) => (edit === "new" ? api.post("/lists", v) : api.put(`/lists/${edit.id}`, v))} />}
    </Panel>
  );
}

function Places() {
  const canWrite = useCan("sources:write");
  const places = useQuery({ queryKey: ["places"], queryFn: () => api.get<{ total: number; places: { network: string; country: string; city: string; accuracy_km: number; role: string }[] }>("/places") });
  const [text, setText] = useState("");
  const [replace, setReplace] = useState(false);
  const load = useChange(() => api.post<{ networks: number }>("/places", { csv: text, replace }), ["places"]);
  return (
    <Panel title="Where addresses are" className="flush">
      <p className="hint inset">For the detection of sign-ins from two places that are too far apart. OriSOC has no such table of its own and asks no outside service: load yours, for example from your address plan. Networks with the role “vpn” or “trusted” never count as travel.</p>
      <ErrorNote error={places.error ?? load.error} />
      {canWrite && <div className="inset">
        <Field label="Table" hint="Columns: network, country, city, latitude, longitude, accuracy_km, role">{(id) => <input id={id} type="file" accept=".csv,text/csv" onChange={(e) => void e.target.files?.[0]?.text().then(setText)} />}</Field>
        <label className="check"><input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />Replace the networks that are here</label>
        <div className="actions"><button type="button" className="primary" disabled={!text || load.isPending} onClick={() => load.mutate(undefined)}>Load</button>{load.data && <Status kind="good">{formatNumber(load.data.networks)} networks loaded</Status>}</div>
      </div>}
      {places.data && <Rows head={["Network", "Place", "Exact to", "Role"]} empty="No place is known yet, so travel is not detected." rows={places.data.places.map((p) => ({ key: p.network, cells: [<code key="n">{p.network}</code>, [p.city, p.country].filter(Boolean).join(", "), `${p.accuracy_km} km`, p.role] }))} />}
    </Panel>
  );
}

export default function Payments() {
  const canRules = useCan("detections:read");
  const [view, setView] = useState<View>("days");
  const Shown = { days: Days, lists: Lists, places: Places }[view];
  return (
    <>
      <header className="page-head"><h1>Payments</h1><Tabs label="View" value={view} options={VIEWS.filter((v) => v.value !== "lists" || canRules)} onChange={setView} /></header>
      <Shown />
    </>
  );
}
