import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { api } from "../../api";
import { FormDialog, SpecForm, useChange } from "../../components/forms";
import { ConfirmButton, DownloadButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../../components/ui";
import type { Calendar, MetricInfo, ReportDesign, ReportRun, ReportSchedule, RunState, Snapshot, TemplateRow } from "../../console";
import type { Stored } from "../../governance";
import { counted, formatDateTime, formatMoment } from "../../format";
import { useCan } from "../../session";
import { Designer } from "./Designer";
import { SnapshotView } from "./SnapshotView";

export const RUN: Record<RunState, { kind: "good" | "warn" | "bad" | "idle" | "new"; label: string }> = {
  queued: { kind: "new", label: "Waits" }, running: { kind: "new", label: "Is made" }, draft: { kind: "warn", label: "Draft, nobody reviewed it" }, reviewed: { kind: "warn", label: "Reviewed, not approved" },
  final: { kind: "good", label: "Final" }, superseded: { kind: "idle", label: "Corrected by a newer one" }, failed: { kind: "bad", label: "Failed" }, cancelled: { kind: "idle", label: "Stopped" },
};
const WORDS: Record<string, string> = { ad_hoc: "when asked", audit: "for an audit", incident: "for a case", live: "now", threshold: "at a threshold" };
const DAYS = [1, 7, 30, 90, 365];

/** Makes a report. The period can be days until now, or two moments. */
export function MakeReport({ template, onClose }: { template: TemplateRow; onClose: () => void }) {
  const go = useNavigate();
  const canModel = useCan("assistant:use");
  const [days, setDays] = useState(template.every.includes("monthly") ? 30 : template.every.includes("weekly") ? 7 : template.every.includes("quarterly") ? 90 : template.every.includes("annual") ? 365 : 1);
  const [from, setFrom] = useState(""), [to, setTo] = useState("");
  const [caseId, setCase] = useState(""), [language, setLanguage] = useState("en"), [narrative, setNarrative] = useState("fixed"), [remarks, setRemarks] = useState(""), [label, setLabel] = useState("");
  const period = () => {
    const end = from && to ? new Date(`${to}:00Z`) : new Date();
    return { end: end.toISOString(), start: (from && to ? new Date(`${from}:00Z`) : new Date(end.getTime() - days * 86_400_000)).toISOString() };
  };
  const make = useChange(() => api.post<ReportRun>("/reporting/runs", { template: template.id, ...period(), language, narrative, remarks, label, case_id: caseId || null }), ["reporting"], (run) => void go(`/reporting/${run.id}`));
  const look = useChange(() => api.post<{ snapshot: Snapshot }>("/reporting/preview", { template: template.id, ...period(), case_id: caseId || null }), []);
  return (
    <Dialog side title={template.title} onClose={onClose}>
      {template.missing.length > 0 && <p className="note note-warn">You lack the right {template.missing.join(", ")}. The parts that need it are left out, and the report says so.</p>}
      <form onSubmit={(e) => {
        e.preventDefault();
        make.mutate(undefined);
      }}>
        <div className="form-row">
          <Field label="Time">{(id) => <select id={id} value={days} disabled={Boolean(from && to)} onChange={(e) => setDays(Number(e.target.value))}>{DAYS.map((d) => <option key={d} value={d}>Last {d === 1 ? "24 hours" : `${d} days`}</option>)}</select>}</Field>
          <Field label="Or from (UTC)">{(id) => <input id={id} type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} />}</Field>
          <Field label="to (UTC)">{(id) => <input id={id} type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} />}</Field>
        </div>
        {template.needs_case && <Field label="Case" hint="The last part of its address.">{(id) => <input id={id} required value={caseId} onChange={(e) => setCase(e.target.value.trim())} />}</Field>}
        <div className="form-row">
          <Field label="Language">{(id) => <select id={id} value={language} onChange={(e) => setLanguage(e.target.value)}><option value="en">English</option><option value="bn">বাংলা (Bengali)</option></select>}</Field>
          <Field label="Sentences at the start" hint={narrative === "model" ? "Each sentence is checked against the figures, and a wrong one is left out." : undefined}>{(id) => <select id={id} value={narrative} onChange={(e) => setNarrative(e.target.value)}><option value="fixed">By fixed rules</option>{canModel && <option value="model">By the approved language model</option>}<option value="none">None</option></select>}</Field>
        </div>
        <Field label="Remarks of yours">{(id) => <textarea id={id} className="text" rows={3} value={remarks} onChange={(e) => setRemarks(e.target.value)} />}</Field>
        <Field label="Mark on each page" hint="Such as: Synthetic example data">{(id) => <input id={id} value={label} onChange={(e) => setLabel(e.target.value)} />}</Field>
        <ErrorNote error={make.error ?? look.error} />
        <div className="actions"><button type="submit" className="primary" disabled={make.isPending}>{make.isPending ? "The report is made" : "Make the report"}</button><button type="button" disabled={look.isPending} onClick={() => look.mutate(undefined)}>Look at it first</button></div>
      </form>
      {look.data && <SnapshotView snapshot={look.data.snapshot} />}
    </Dialog>
  );
}

function Catalog() {
  const canMake = useCan("exports:read"), canDesign = useCan("reports:author");
  const found = useQuery({ queryKey: ["reporting", "catalog"], queryFn: () => api.get<{ templates: TemplateRow[] }>("/reporting/catalog") });
  const [words, setWords] = useState(""), [audience, setAudience] = useState("");
  const [chosen, setChosen] = useState<TemplateRow | null>(null);
  const [copy, setCopy] = useState<(Partial<ReportDesign> & { name: string }) | null>(null);
  const copied = useChange((t: TemplateRow) => api.get<ReportDesign>(`/reporting/catalog/${t.id}`).then((d) => ({ ...d, name: `${t.title} (copy)` })), [], (d) => setCopy(d));
  const all = found.data?.templates ?? [];
  const audiences = [...new Map(all.map((t) => [t.audience, t.audience_title]))];
  const shown = all.filter((t) => (!audience || t.audience === audience) && `${t.title} ${t.title_bn} ${t.audience_title}`.toLowerCase().includes(words.toLowerCase()));
  return (
    <>
      <div className="search"><input type="search" aria-label="Find a report" placeholder="Find a report" value={words} onChange={(e) => setWords(e.target.value)} />
        <select aria-label="For whom" value={audience} onChange={(e) => setAudience(e.target.value)}><option value="">For everybody</option>{audiences.map(([id, title]) => <option key={id} value={id}>{title}</option>)}</select></div>
      <ErrorNote error={found.error ?? copied.error} />{found.isPending && <Loading />}
      {found.data && <Panel className="flush"><p className="hint inset">{counted(shown.length, "report")}. A whole pack holds all outputs for its readers, and each output can also be made alone.</p>
        <Rows head={["Report", "For", "How often", "Data", ""]} empty="No report has these words." rows={shown.map((t) => ({ key: t.id, cells: [
          <><span>{t.title}</span>{t.is_pack && <span className="tag tag-quiet">whole pack</span>}{t.is_own && <span className="tag tag-quiet">own design</span>}<span className="sub" lang="bn">{t.title_bn}</span></>,
          <span key="a" className="wrap-text">{t.audience_title}</span>, t.every.map((e) => WORDS[e] ?? e).join(", "), t.missing.length ? <Status kind="warn">parts are not for you</Status> : t.data_class,
          <div key="b" className="actions">{canMake && <button type="button" aria-label={`Make ${t.title}`} onClick={() => setChosen(t)}>Make</button>}{canDesign && <button type="button" className="link" aria-label={`Design from it: ${t.title}`} onClick={() => copied.mutate(t)}>Design from it</button>}</div>,
        ] }))} /></Panel>}
      {chosen && <MakeReport template={chosen} onClose={() => setChosen(null)} />}
      {copy && <Designer record={null} begin={copy} onClose={() => setCopy(null)} />}
    </>
  );
}

function Runs() {
  const found = useQuery({ queryKey: ["reporting", "runs"], refetchInterval: 15_000, queryFn: () => api.get<{ runs: ReportRun[]; total: number }>("/reporting/runs") });
  return (
    <Panel className="flush"><ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Report", "Period (UTC)", "Made by", "State"]} empty="No report yet. Choose one in the catalog." rows={found.data.runs.map((r) => ({ key: r.id, cells: [
        <><Link to={`/reporting/${r.id}`}>{r.title}</Link><span className="sub">{[r.parameters.label, r.revision > 1 && `revision ${r.revision}`, r.language === "bn" && "Bengali"].filter(Boolean).join(", ")}</span></>,
        `${formatMoment(r.from_ts)} to ${formatMoment(r.to_ts)}`, r.schedule_id ? `schedule of ${r.made_by}` : r.made_by, <><Status kind={RUN[r.status].kind}>{RUN[r.status].label}</Status>{r.problem && <span className="sub">{r.problem}</span>}</>,
      ] }))} />}</Panel>
  );
}

function Designs() {
  const canDesign = useCan("reports:author");
  const found = useQuery({ queryKey: ["reporting", "designs"], queryFn: () => api.get<Stored<ReportDesign>[]>("/reporting/designs") });
  const [open, setOpen] = useState<Stored<ReportDesign> | "new" | null>(null);
  return (
    <Panel className="flush" title="Own designs" actions={canDesign && <button type="button" onClick={() => setOpen("new")}>New design</button>}>
      <ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Design", "Parts", "Data", "Changed by", "Version"]} empty="No design yet. Take a report of the catalog as a beginning, or start with an empty one." rows={found.data.map((d) => ({ key: d.id, cells: [
        <>{canDesign ? <button type="button" className="link" onClick={() => setOpen(d)}>{d.name}</button> : d.name}<span className="sub">{d.data.about}</span></>, d.data.parts.length, d.data.data_class, d.updated_by, d.version] }))} />}
      {open && <Designer record={open === "new" ? null : open} onClose={() => setOpen(null)} />}
    </Panel>
  );
}

const CADENCES = ["shift", "daily", "weekly", "monthly", "quarterly", "annual", "incident", "threshold"];
function Schedules() {
  const canPlan = useCan("reports:write");
  const found = useQuery({ queryKey: ["reporting", "schedules"], queryFn: () => api.get<(Stored<ReportSchedule> & { periods: { key?: string; status?: string; due?: string }[] })[]>("/reporting/schedules") });
  const catalog = useQuery({ queryKey: ["reporting", "catalog"], queryFn: () => api.get<{ templates: TemplateRow[] }>("/reporting/catalog") });
  const metrics = useQuery({ queryKey: ["reporting", "metrics"], staleTime: Infinity, queryFn: () => api.get<{ metrics: MetricInfo[] }>("/reporting/metrics") });
  const [open, setOpen] = useState<Stored<ReportSchedule> | "new" | null>(null);
  const remove = useChange((id: string) => api.delete(`/reporting/schedules/${id}`), ["reporting"]);
  const title = (id: string) => catalog.data?.templates.find((t) => t.id === id)?.title ?? id;
  const record = open === "new" ? null : open;
  const limit = record?.data.threshold as { metric?: string; value?: number; hours?: number } | null | undefined;
  return (
    <Panel className="flush" title="Schedules" actions={canPlan && <button type="button" onClick={() => setOpen("new")}>New schedule</button>}>
      <p className="hint inset">A report is made with the rights of its owner, looked at each time. Its reader gets a link, and the link asks for the own sign-in.</p>
      <ErrorNote error={found.error ?? remove.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Schedule", "Report", "When", "Recipients", "State", ""]} empty="No schedule yet." rows={found.data.map((s) => ({ key: s.id, cells: [
        canPlan ? <button key="n" type="button" className="link" onClick={() => setOpen(s)}>{s.name}</button> : s.name, title(s.data.template), `${WORDS[s.data.cadence] ?? s.data.cadence}, ${String(s.data.hour).padStart(2, "0")}:${String(s.data.minute).padStart(2, "0")}`,
        s.data.recipients.join(", ") || "nobody", s.data.is_enabled ? <Status kind="good">On</Status> : <Status kind="idle">Off</Status>, canPlan ? <ConfirmButton key="d" label="Delete" confirm="Delete this schedule" onConfirm={() => remove.mutate(s.id)} /> : ""] }))} />}
      {open && <FormDialog title={record ? record.name : "New schedule"} onClose={() => setOpen(null)} submit="Save" keys={["reporting"]}
        initial={record ? { ...record.data, name: record.name, metric: limit?.metric, above: limit?.value, hours: limit?.hours } : { hour: 6, minute: 0, wait_minutes: 15, language: "en", forms: ["pdf"], needs_approval: true, is_enabled: true, recipients: [], cadence: "daily" }}
        fields={[
          { name: "name", label: "Name", required: true }, { name: "template", label: "Report", kind: "select", options: (catalog.data?.templates ?? []).map((t) => ({ value: t.id, label: `${t.title}${t.is_pack ? " (whole pack)" : ""}` })) },
          { name: "cadence", label: "How often", kind: "select", options: CADENCES.map((c) => ({ value: c, label: WORDS[c] ?? c })) },
          { name: "hour", label: "Hour", kind: "number", min: 0, max: 23, hint: "In the time zone of the calendar" }, { name: "minute", label: "Minute", kind: "number", min: 0, max: 59 },
          { name: "wait_minutes", label: "Minutes to wait for events that come late", kind: "number", min: 0, max: 1440 },
          { name: "language", label: "Language", kind: "select", options: [{ value: "en", label: "English" }, { value: "bn", label: "Bengali" }] },
          { name: "forms", label: "Formats", kind: "lines", hint: "pdf, docx, xlsx, csv, html, json or zip, one on each line" }, { name: "recipients", label: "Recipients", kind: "lines", hint: "One address on each line" },
          { name: "needs_approval", label: "Recipients hear of it only after somebody approved it", kind: "check" },
          { name: "metric", label: "Metric of the threshold", kind: "select", options: [{ value: "", label: "none" }, ...(metrics.data?.metrics ?? []).map((m) => ({ value: m.id, label: m.title }))] },
          { name: "above", label: "From this value on", kind: "number" }, { name: "hours", label: "Hours that the threshold looks at", kind: "number", min: 1 }, { name: "is_enabled", label: "On", kind: "check" },
        ]}
        save={({ metric, above, hours, ...v }) => {
          const body = { ...v, threshold: v.cadence === "threshold" ? { metric, value: above, ...(hours ? { hours } : {}) } : null, ...(record ? { version: record.version } : {}) };
          return record ? api.put(`/reporting/schedules/${record.id}`, body) : api.post("/reporting/schedules", body);
        }} />}
    </Panel>
  );
}

function Mine() {
  const found = useQuery({ queryKey: ["reporting", "mine"], queryFn: () => api.get<{ id: string; form: string; expires_at: string; uses_left: number; made_by: string; title: string; status: RunState; from_ts: string; to_ts: string }[]>("/reporting/mine") });
  return (
    <Panel className="flush" title="Reports for you"><ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Report", "Period (UTC)", "From", "Ends (UTC)", "Times left", ""]} empty="Nobody sent you a report." rows={found.data.map((l) => ({ key: l.id, cells: [
        l.title, `${formatMoment(l.from_ts)} to ${formatMoment(l.to_ts)}`, l.made_by, formatDateTime(l.expires_at), l.uses_left, <DownloadButton key="d" path={`/reporting/links/${l.id}`} name={`report.${l.form}`}>Get it ({l.form})</DownloadButton>] }))} />}</Panel>
  );
}

function Metrics() {
  const found = useQuery({ queryKey: ["reporting", "metrics"], staleTime: Infinity, queryFn: () => api.get<{ version: string; metrics: MetricInfo[] }>("/reporting/metrics") });
  return (
    <Panel className="flush" title="Metric dictionary"><p className="hint inset">A dashboard and a report that name the same metric count it the same way.</p><ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Metric", "Formula", "What is counted", "Left out", "Unit", "Owner"]} empty="None." rows={found.data.metrics.map((m) => ({ key: m.id, cells: [<>{m.title}<span className="sub"><code>{m.id}</code></span></>,
        <span key="f" className="wrap-text">{m.numerator ? `${m.numerator} ÷ ${m.denominator}` : m.formula}{m.milestone && <span className="sub">{m.milestone}</span>}</span>, <span key="p" className="wrap-text">{m.population}</span>, <span key="x" className="wrap-text">{m.exclude}</span>, `${m.unit}${m.clock === "business" ? ", working time" : ""}`, m.owner] }))} />}</Panel>
  );
}

const WEEK = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
function Settings() {
  const canPlan = useCan("reports:write"), isAdmin = useCan("users:manage");
  const calendar = useQuery({ queryKey: ["reporting", "calendar"], queryFn: () => api.get<Calendar>("/reporting/calendar") });
  const policy = useQuery({ queryKey: ["reporting", "policy"], queryFn: () => api.get<{ recipients: string[]; max_hours: number; watermark: boolean }>("/reporting/policy") });
  const numbers = (v: unknown) => (v as string[]).map(Number);
  return (
    <div className="columns">
      <Panel title="Working days and shifts"><ErrorNote error={calendar.error} />
        {calendar.data && (canPlan ? <SpecForm keys={["reporting"]} submit="Save the calendar" initial={{ ...calendar.data, days: calendar.data.days.map((d) => WEEK[d]), shifts: calendar.data.shifts.map(String) }}
          fields={[{ name: "timezone", label: "Time zone", hint: "Such as Asia/Dhaka" }, { name: "days", label: "Working days", kind: "lines", rows: 7 }, { name: "holidays", label: "Holidays", kind: "lines", hint: "2027-02-21, one on each line" }, { name: "shifts", label: "Hours in which shifts begin", kind: "lines" },
            { name: "week_starts", label: "The week begins on", kind: "select", options: WEEK.map((d, i) => ({ value: String(i), label: d })) }]}
          save={(v) => api.put("/reporting/calendar", { ...v, days: (v.days as string[]).map((d) => WEEK.indexOf(d)).filter((d) => d >= 0), shifts: numbers(v.shifts), week_starts: Number(v.week_starts) })} />
          : <p>{calendar.data.timezone}, {calendar.data.days.map((d) => WEEK[d]).join(", ")}</p>)}
      </Panel>
      <Panel title="Who may get reports"><ErrorNote error={policy.error} />
        {policy.data && (isAdmin ? <SpecForm keys={["reporting"]} submit="Save the rule" initial={policy.data as unknown as Record<string, unknown>}
          fields={[{ name: "recipients", label: "Allowed recipients", kind: "lines", hint: "An address, or @bank.example for a domain. Empty: every account." }, { name: "max_hours", label: "Hours that a link lives at most", kind: "number", min: 1, max: 720 }, { name: "watermark", label: "Name the reader on each page", kind: "check" }]}
          save={(v) => api.put("/reporting/policy", v)} /> : <p>{policy.data.recipients.join(", ") || "Every account"}</p>)}
      </Panel>
    </div>
  );
}

const TABS = [{ value: "catalog", label: "Catalog" }, { value: "runs", label: "Made reports" }, { value: "mine", label: "For me" }, { value: "designs", label: "Own designs" }, { value: "schedules", label: "Schedules" }, { value: "metrics", label: "Metrics" }, { value: "settings", label: "Settings" }] as const;
export default function Reporting() {
  const [tab, setTab] = useState<(typeof TABS)[number]["value"]>("catalog");
  return (
    <>
      <header className="page-head"><h1>Reporting</h1></header>
      <Tabs label="Part of reporting" value={tab} options={[...TABS]} onChange={setTab} />
      {tab === "catalog" && <Catalog />}{tab === "runs" && <Runs />}{tab === "mine" && <Mine />}{tab === "designs" && <Designs />}{tab === "schedules" && <Schedules />}{tab === "metrics" && <Metrics />}{tab === "settings" && <Settings />}
    </>
  );
}
