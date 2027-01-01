import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, StepButton, useChange } from "../../components/forms";
import { DownloadButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../../components/ui";
import { formatDateTime, formatNumber } from "../../format";
import type { Assurance as State, ControlState, ControlTest, Stored } from "../../governance";
import { useCan, useSession } from "../../session";

const STATE = { tested: { kind: "good", label: "Tested" }, gaps: { kind: "warn", label: "Something is missing" }, out_of_scope: { kind: "idle", label: "Out of scope" } } as const;
const RESULT = { open: { kind: "new", label: "Being tested" }, passed: { kind: "good", label: "No exception found" }, exception: { kind: "bad", label: "Exceptions" }, not_testable: { kind: "warn", label: "Nothing to test" } } as const;

const day = (at: Date) => at.toISOString().slice(0, 10);
const whole = (from: string, to: string) => `start=${encodeURIComponent(`${from}T00:00:00Z`)}&end=${encodeURIComponent(`${to}T00:00:00Z`)}`;

function TestDialog({ test, onClose }: { test: ControlTest; onClose: () => void }) {
  const canWrite = useCan("reports:write");
  const { user } = useSession();
  const found = useQuery({ queryKey: ["assurance", "test", test.id], queryFn: () => api.get<ControlTest>(`/assurance/tests/${test.id}`) });
  const [marks, setMarks] = useState<Record<string, { result: "ok" | "exception"; note: string }>>({});
  const [form, setForm] = useState({ note: "", action: "", action_due: "", design_ok: true });
  const finish = useChange(() => api.post(`/assurance/tests/${test.id}/result`, {
    items: Object.entries(marks).map(([id, m]) => ({ id, ...m })), design_ok: t.kind === "design" ? form.design_ok : null, note: form.note, action: form.action, action_due: form.action_due || null,
  }), ["assurance"], onClose);
  const t = found.data ?? test;
  const isOpen = t.result === "open" && canWrite;
  return (
    <Dialog side title={t.kind === "design" ? "Test of the design" : "Test of the operation"} onClose={onClose}>
      <ErrorNote error={found.error} />
      <p><Status kind={RESULT[t.result].kind}>{RESULT[t.result].label}</Status></p>
      {t.kind === "operation" && <p className="hint">{formatNumber(t.population)} items happened in the period, {t.sample.length} were drawn by chance. With the start number <code>{t.seed}</code> anybody draws the same ones again.</p>}
      {t.note && <p className="prose pre">{t.note}</p>}
      {t.action && <p>To repair: {t.action}{t.action_due && `, until ${t.action_due}`}</p>}
      {t.sample.length > 0 && <Rows head={["When (UTC)", "Item", "Result"]} empty="" rows={t.sample.map((s) => ({ key: s.id, cells: [formatDateTime(s.at), <span key="t" className="wrap-text">{s.text}</span>, isOpen ? (
        <div key="r">
          <select aria-label={`Result of ${s.id}`} value={marks[s.id]?.result ?? ""} onChange={(e) => setMarks({ ...marks, [s.id]: { result: e.target.value as "ok" | "exception", note: marks[s.id]?.note ?? "" } })}><option value="" disabled>Not looked at</option><option value="ok">In order</option><option value="exception">Exception</option></select>
          {marks[s.id]?.result === "exception" && <input aria-label={`Note on ${s.id}`} placeholder="What was wrong" value={marks[s.id]?.note ?? ""} onChange={(e) => setMarks({ ...marks, [s.id]: { result: "exception", note: e.target.value } })} />}
        </div>
      ) : <>{s.result === "ok" ? <Status kind="good">In order</Status> : s.result ? <Status kind="bad">Exception</Status> : "open"}{s.note && <span className="sub">{s.note}</span>}</>] }))} />}
      {isOpen && <form onSubmit={(e) => {
        e.preventDefault();
        finish.mutate(undefined);
      }}>
        {t.kind === "design" && <label className="check"><input type="checkbox" checked={form.design_ok} onChange={(e) => setForm({ ...form, design_ok: e.target.checked })} />The control is made so that it can reach its goal</label>}
        <Field label="What you did and found">{(id) => <textarea id={id} required minLength={10} rows={3} value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} />}</Field>
        <div className="form-row"><Field label="What repairs an exception">{(id) => <input id={id} value={form.action} onChange={(e) => setForm({ ...form, action: e.target.value })} />}</Field><Field label="Until">{(id) => <input id={id} type="date" value={form.action_due} onChange={(e) => setForm({ ...form, action_due: e.target.value })} />}</Field></div>
        <ErrorNote error={finish.error} />
        <div className="actions"><button type="submit" className="primary" disabled={finish.isPending}>Finish the test</button></div>
      </form>}
      {t.result !== "open" && (t.reviewed_by ? <p className="hint">Reviewed by {t.reviewed_by}.</p> : canWrite && t.tested_by !== user.email && <StepButton primary label="I reviewed this test" keys={["assurance"]} work={() => api.post(`/assurance/tests/${t.id}/review`)} />)}
    </Dialog>
  );
}

function Control({ found, period, onClose }: { found: ControlState; period: { from: string; to: string }; onClose: () => void }) {
  const canWrite = useCan("reports:write");
  const [open, setOpen] = useState<ControlTest | null>(null);
  const [start, setStart] = useState(false);
  const populations = useQuery({ queryKey: ["populations"], queryFn: () => api.get<{ name: string; title: string; about: string }[]>("/assurance/populations") });
  const c = found.control;
  return (
    <Dialog side title={`${c.framework} ${c.control}`} onClose={onClose}>
      <p>{c.title}</p>
      <p className="hint">Owner: {c.owner || "nobody"}</p>
      {found.gaps.length > 0 && <><h3>What is missing</h3><ul>{found.gaps.map((g) => <li key={g}>{g}</li>)}</ul></>}
      <h3>Tests of this period</h3>
      <Rows head={["Kind", "By", "Items", "Result"]} empty="Nobody has tested this control in the period." rows={found.tests.map((t) => ({ key: t.id, cells: [
        <button key="o" type="button" className="link" onClick={() => setOpen(t)}>{t.kind === "design" ? "Design" : "Operation"}</button>, t.tested_by, t.kind === "operation" ? `${t.sample.length} of ${t.population}` : "", <Status key="r" kind={RESULT[t.result].kind}>{RESULT[t.result].label}</Status>,
      ] }))} />
      {canWrite && <div className="actions"><button type="button" className="primary" onClick={() => setStart(true)}>Start a test</button></div>}
      {open && <TestDialog test={open} onClose={() => setOpen(null)} />}
      {start && <FormDialog title="Start a test" onClose={() => setStart(false)} submit="Start" keys={["assurance"]} initial={{ kind: "operation", sample_size: 25 }}
        fields={[{ name: "kind", label: "What is tested", kind: "select", options: [{ value: "design", label: "The design: can it reach its goal?" }, { value: "operation", label: "The operation: did it work in the period?" }] },
          { name: "population", label: "Items to draw from", kind: "select", options: [{ value: "", label: "None, for a test of the design" }, ...(populations.data ?? []).map((p) => ({ value: p.name, label: p.title }))], hint: "OriSOC collects every item of the period, then draws by chance." },
          { name: "sample_size", label: "How many to look at", kind: "number", min: 1, max: 500 }]}
        save={(v) => api.post("/assurance/tests", { ...v, control_id: c.id, start: `${period.from}T00:00:00Z`, end: `${period.to}T00:00:00Z` })} />}
    </Dialog>
  );
}

interface Company { service: string; data: string; region: string; owner: string; contract: string; report: string; report_until: string | null; reviewed_at: string | null; review_days: number }

function Companies({ gaps }: { gaps: State["companies"] }) {
  const canWrite = useCan("reports:write");
  const list = useQuery({ queryKey: ["third-parties"], queryFn: () => api.get<Stored<Company>[]>("/third-parties") });
  const [edit, setEdit] = useState<Stored<Company> | "new" | null>(null);
  return (
    <Panel title="Companies that do a part of the work" className="flush" actions={canWrite && <button type="button" onClick={() => setEdit("new")}>Add a company</button>}>
      <ErrorNote error={list.error} />
      {list.data && <Rows head={["Company", "Service", "Region", "Missing"]} empty="No company yet." rows={list.data.map((c) => ({ key: c.id, cells: [
        canWrite ? <button key="n" type="button" className="link" onClick={() => setEdit(c)}>{c.name}</button> : c.name, c.data.service, c.data.region, gaps.find((g) => g.name === c.name)?.gaps.join(" ") || "nothing",
      ] }))} />}
      {edit && <FormDialog title={edit === "new" ? "New company" : edit.name} onClose={() => setEdit(null)} submit="Save" keys={["third-parties", "assurance"]} initial={edit === "new" ? { review_days: 365 } : { name: edit.name, ...edit.data }}
        fields={[{ name: "name", label: "Name", required: true }, { name: "service", label: "What it does", required: true }, { name: "data", label: "Data that it gets" }, { name: "region", label: "Region" }, { name: "owner", label: "Who looks after it" }, { name: "contract", label: "Contract" }, { name: "report", label: "Its last audit report" }, { name: "report_until", label: "The report covers until", hint: "2027-12-31" }, { name: "reviewed_at", label: "Last looked at", hint: "2027-01-31" }, { name: "review_days", label: "Look again after days", kind: "number", min: 1 }]}
        save={(v) => {
          const body = { ...v, report_until: v.report_until || null, reviewed_at: v.reviewed_at || null };
          return edit === "new" ? api.post("/third-parties", body) : api.put(`/third-parties/${edit.id}`, body);
        }} />}
    </Panel>
  );
}

export default function Assurance() {
  const { user } = useSession();
  const canReports = useCan("reports:read");
  const isAuditor = user.role === "auditor";
  const mine = useQuery({ queryKey: ["my-engagements"], enabled: isAuditor, queryFn: () => api.get<{ name: string; period_start: string; period_end: string; access_until: string }[]>("/assurance/engagements") });
  const [now] = useState(() => Date.now());
  const [chosen, setChosen] = useState<{ from: string; to: string } | null>(null);
  const [framework, setFramework] = useState("");
  const [view, setView] = useState<"controls" | "companies">("controls");
  const [open, setOpen] = useState("");
  const own = mine.data?.[0];
  const period = chosen ?? (isAuditor ? (own ? { from: own.period_start.slice(0, 10), to: own.period_end.slice(0, 10) } : null) : { from: day(new Date(now - 90 * 86_400_000)), to: day(new Date(now + 86_400_000)) });
  const query = period ? `${whole(period.from, period.to)}${framework ? `&framework=${encodeURIComponent(framework)}` : ""}` : "";
  const state = useQuery({ queryKey: ["assurance", query], enabled: query !== "", queryFn: () => api.get<State>(`/assurance?${query}`) });
  const found = state.data?.controls.find((c) => c.control.id === open);
  return (
    <>
      <header className="page-head"><h1>Assurance</h1>{canReports && <Tabs label="View" value={view} options={[{ value: "controls", label: "Controls" }, { value: "companies", label: "Companies" }]} onChange={setView} />}</header>
      {isAuditor && mine.data?.length === 0 && <p className="empty">No audit is open for this account.</p>}
      {own && <p className="hint">{own.name}: you can read this until {formatDateTime(own.access_until)} UTC.</p>}
      {period && <div className="search">
        <label>From <input type="date" aria-label="From" value={period.from} onChange={(e) => setChosen({ ...period, from: e.target.value })} /></label>
        <label>to <input type="date" aria-label="To" value={period.to} onChange={(e) => setChosen({ ...period, to: e.target.value })} /></label>
        <select aria-label="Framework" value={framework} onChange={(e) => setFramework(e.target.value)}><option value="">All frameworks</option>{["SOC 2", "PCI DSS", "ISO/IEC 27001", "NIST CSF"].map((f) => <option key={f}>{f}</option>)}</select>
        <DownloadButton path={`/assurance/bundle?${query}`} name={`evidence-${period.from}-${period.to}.zip`}>Download the signed evidence</DownloadButton>
      </div>}
      <ErrorNote error={state.error ?? mine.error} />
      {period && state.isPending && <Loading />}
      {state.data && view === "controls" && <Panel title={`${state.data.counts.tested} tested, ${state.data.counts.gaps} with something missing`} className="flush">
        <p className="hint inset">{state.data.statement}</p>
        <Rows head={["Control", "About", "Owner", "State"]} empty="No control yet. Add them under Reports, Controls." rows={state.data.controls.map((c) => ({ key: c.control.id, cells: [
          <><button type="button" className="link" onClick={() => setOpen(c.control.id)}>{c.control.control}</button><span className="sub">{c.control.framework}</span></>, c.control.title, c.control.owner || "nobody", <><Status kind={STATE[c.state].kind}>{STATE[c.state].label}</Status>{c.gaps[0] && <span className="sub">{c.gaps[0]}{c.gaps.length > 1 && ` And ${c.gaps.length - 1} more.`}</span>}</>,
        ] }))} />
      </Panel>}
      {state.data && view === "companies" && <Companies gaps={state.data.companies} />}
      {found && period && <Control found={found} period={period} onClose={() => setOpen("")} />}
    </>
  );
}
