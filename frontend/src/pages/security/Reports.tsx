import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";

import { api } from "../../api";
import { RangePicker } from "../../components/FilterBar";
import { ConfirmButton, DownloadButton } from "../../components/soc";
import { Empty, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../../components/ui";
import { formatDateTime, formatDay, presetRange } from "../../format";
import { useCan } from "../../session";
import { REPORT_KINDS, type ReportInfo, type Schedule } from "../../soc";
import type { Preset } from "../../types";
import { Controls } from "./Controls";
import Report from "./Report";
import { ServiceLevels } from "./ServiceLevels";

function Saved() {
  const client = useQueryClient();
  const canExport = useCan("exports:read");
  const canWrite = useCan("reports:write");
  const [kind, setKind] = useState("executive");
  const [preset, setPreset] = useState<Preset>("last_7d");
  const [range, setRange] = useState(() => presetRange("last_7d"));
  const reports = useQuery({ queryKey: ["reports"], queryFn: () => api.get<ReportInfo[]>("/reports") });
  const reload = () => client.invalidateQueries({ queryKey: ["reports"] });
  const make = useMutation({ mutationFn: () => api.post<ReportInfo>("/reports", { kind, range }), onSuccess: reload });
  const remove = useMutation({ mutationFn: (id: string) => api.delete(`/reports/${id}`), onSuccess: reload });
  return (
    <>
      {canExport && (
        <Panel title="New report">
          <form onSubmit={(event: FormEvent) => {
            event.preventDefault();
            make.mutate();
          }}>
            <div className="form-row">
              <Field label="Report">
                {(id) => <select id={id} value={kind} onChange={(e) => setKind(e.target.value)}>{Object.entries(REPORT_KINDS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>}
              </Field>
            </div>
            <RangePicker preset={preset} range={range} onPreset={(v) => { setPreset(v); setRange(presetRange(v)); }} onRange={(v) => { setPreset("custom"); setRange(v); }} />
            <ErrorNote error={make.error} />
            <div><button type="submit" className="primary" disabled={make.isPending}>{make.isPending ? "Writing" : "Write report"}</button></div>
          </form>
        </Panel>
      )}
      <ErrorNote error={reports.error ?? remove.error} />
      <section className="panel flush">
        {reports.isPending && <Loading />}
        {reports.data?.length === 0 && <Empty>No reports yet.</Empty>}
        {reports.data && reports.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Report</th><th>Period</th><th>Written (UTC)</th><th>By</th><th>Files</th>{canWrite && <th />}</tr></thead>
              <tbody>
                {reports.data.map((r) => (
                  <tr key={r.id}>
                    <td className="wrap">{r.title}</td>
                    <td>{formatDay(r.starts_at)} to {formatDay(r.ends_at)}</td>
                    <td>{formatDateTime(r.created_at)}</td>
                    <td>{r.created_by}</td>
                    <td><span className="techniques">
                      <DownloadButton path={`/reports/${r.id}.pdf`} name={`${r.kind}-${r.ends_at.slice(0, 10)}.pdf`}>PDF</DownloadButton>
                      <DownloadButton path={`/reports/${r.id}.csv`} name={`${r.kind}-${r.ends_at.slice(0, 10)}.csv`}>CSV</DownloadButton>
                    </span></td>
                    {canWrite && <td><ConfirmButton label="Delete" confirm="Delete for good" busy={remove.isPending} onConfirm={() => remove.mutate(r.id)} /></td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function Schedules() {
  const client = useQueryClient();
  const canWrite = useCan("reports:write");
  const [form, setForm] = useState({ name: "", kind: "executive", period: "weekly", hour: 6, is_enabled: true });
  const schedules = useQuery({ queryKey: ["reports", "schedules"], queryFn: () => api.get<Schedule[]>("/reports/schedules") });
  const reload = () => client.invalidateQueries({ queryKey: ["reports", "schedules"] });
  const save = useMutation({ mutationFn: (body: object) => api.put("/reports/schedules", body), onSuccess: () => { setForm({ ...form, name: "" }); void reload(); } });
  const remove = useMutation({ mutationFn: (id: string) => api.delete(`/reports/schedules/${id}`), onSuccess: reload });
  return (
    <>
      {canWrite && (
        <Panel title="New schedule">
          <form onSubmit={(event: FormEvent) => {
            event.preventDefault();
            save.mutate(form);
          }}>
            <div className="form-row">
              <Field label="Name">{(id) => <input id={id} required minLength={2} maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
              <Field label="Report">
                {(id) => <select id={id} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>{Object.entries(REPORT_KINDS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>}
              </Field>
              <Field label="Every">
                {(id) => (
                  <select id={id} value={form.period} onChange={(e) => setForm({ ...form, period: e.target.value })}>
                    <option value="daily">Day</option>
                    <option value="weekly">Monday</option>
                    <option value="monthly">First of the month</option>
                  </select>
                )}
              </Field>
              <Field label="Hour (UTC)">{(id) => <input id={id} type="number" min={0} max={23} required value={form.hour} onChange={(e) => setForm({ ...form, hour: Number(e.target.value) })} />}</Field>
            </div>
            <ErrorNote error={save.error} />
            <div><button type="submit" className="primary" disabled={save.isPending}>Save schedule</button></div>
          </form>
        </Panel>
      )}
      <ErrorNote error={schedules.error ?? remove.error} />
      <section className="panel flush">
        {schedules.data?.length === 0 && <Empty>No schedules yet. A scheduled report covers the last full day, week or month.</Empty>}
        {schedules.data && schedules.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Report</th><th>State</th><th>Next (UTC)</th>{canWrite && <th />}</tr></thead>
              <tbody>
                {schedules.data.map((s) => (
                  <tr key={s.id}>
                    <td>{s.name}</td><td>{REPORT_KINDS[s.kind]}, {s.period}</td>
                    <td><Status kind={s.is_enabled ? "good" : "idle"}>{s.is_enabled ? "On" : "Off"}</Status></td>
                    <td>{formatDateTime(s.next_run)}</td>
                    {canWrite && (
                      <td className="actions">
                        <button type="button" onClick={() => save.mutate({ name: s.name, kind: s.kind, period: s.period, hour: s.hour, is_enabled: !s.is_enabled })}>{s.is_enabled ? "Turn off" : "Turn on"}</button>
                        <ConfirmButton label="Delete" confirm="Delete schedule" busy={remove.isPending} onConfirm={() => remove.mutate(s.id)} />
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

export default function Reports() {
  const [params, setParams] = useSearchParams();
  const canRead = useCan("reports:read");
  const canCases = useCan("cases:read");
  const tab = params.get("tab") ?? "period";
  const options = [{ value: "period", label: "Figures" }, ...(canCases ? [{ value: "times", label: "Service levels" }] : []), ...(canRead ? [{ value: "saved", label: "Saved reports" }, { value: "schedules", label: "Schedules" }, { value: "controls", label: "Controls" }] : [])];
  return (
    <>
      <div className="no-print"><Tabs label="Reports" value={tab} options={options} onChange={(value) => setParams({ tab: value })} /></div>
      {tab === "saved" ? <><h1>Saved reports</h1><Saved /></> : tab === "schedules" ? <><h1>Schedules</h1><Schedules /></> : tab === "times" ? <><h1>Service levels</h1><ServiceLevels /></> : tab === "controls" ? <><h1>Controls</h1><Controls /></> : <Report />}
    </>
  );
}
