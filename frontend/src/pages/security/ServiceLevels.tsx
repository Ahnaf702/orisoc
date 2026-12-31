import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { Rows } from "../../components/soc";
import { ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime } from "../../format";
import { useCan } from "../../session";

type Step = "acknowledge" | "triage" | "contain" | "recover" | "close";
type State = "done" | "late" | "running" | "overdue" | "paused" | "no_target" | "missing";
interface Timer { step: Step; target: number; minutes: number | null; state: State; at: string | null }
interface Pause { reason: string; started_at: string; started_by: string; ended_at: string | null }
interface Levels {
  is_enabled: boolean;
  calendar: { timezone: string; days: number[]; start: string; end: string; holidays: string[] };
  around_the_clock: string[];
  targets: Record<string, Record<Step, number>>;
}
interface ReportRow { severity: string; step: Step; cases: number; done: number; in_time: number; late: number; running: number; missing: number; target: number; median: number | null; p90: number | null }

const STEPS: Record<Step, string> = { acknowledge: "Taken by somebody", triage: "Assessed", contain: "Contained", recover: "Recovered", close: "Closed" };
const STATES: Record<State, { kind: "good" | "bad" | "warn" | "idle"; label: string }> = {
  done: { kind: "good", label: "Done" }, late: { kind: "bad", label: "Done late" }, running: { kind: "warn", label: "Running" }, overdue: { kind: "bad", label: "Late" },
  paused: { kind: "idle", label: "Paused" }, no_target: { kind: "idle", label: "No target" }, missing: { kind: "idle", label: "Not written down" },
};
const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const EMPTY: Record<Step, number> = { acknowledge: 0, triage: 0, contain: 0, recover: 0, close: 0 };

export function span(minutes: number | null): string {
  if (minutes === null) return "";
  if (minutes < 60) return `${minutes} min`;
  if (minutes < 2880) return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
  return `${Math.round(minutes / 144) / 10} days`;
}

export function CaseTimers({ id, isClosed }: { id: string; isClosed: boolean }) {
  const client = useQueryClient();
  const canWork = useCan("cases:write");
  const [reason, setReason] = useState("");
  const found = useQuery({ queryKey: ["case", id, "times"], queryFn: () => api.get<{ is_enabled: boolean; timers: Timer[]; pauses: Pause[] }>(`/cases/${id}/service-levels`), refetchInterval: 60_000 });
  const act = useMutation({
    mutationFn: ({ path, body }: { path: string; body?: object }) => api.post(`/cases/${id}/${path}`, body),
    onSuccess: () => {
      setReason("");
      void client.invalidateQueries({ queryKey: ["case", id] });
    },
  });
  if (!found.data) return <ErrorNote error={found.error} />;
  const { timers, pauses } = found.data;
  const pause = pauses.find((p) => !p.ended_at);
  return (
    <Panel title="Times" className="flush">
      <Rows head={["Step", "Counted time", "Target", "State", ""]} empty="" rows={timers.map((t) => ({ key: t.step, cells: [
        STEPS[t.step], span(t.minutes), t.target ? span(t.target) : "none", <Status key="s" kind={STATES[t.state].kind}>{STATES[t.state].label}</Status>,
        canWork && !isClosed && !t.at && ["triage", "contain", "recover"].includes(t.step) && <button key="d" type="button" className="link" disabled={act.isPending} onClick={() => act.mutate({ path: `steps/${t.step}` })}>Done now</button>,
      ] }))} />
      {pauses.map((p) => <p key={p.started_at} className="hint inset">Paused from {formatDateTime(p.started_at)}{p.ended_at ? ` to ${formatDateTime(p.ended_at)}` : ""} UTC: {p.reason}</p>)}
      <ErrorNote error={act.error} />
      {canWork && !isClosed && (pause
        ? <p className="inset inset-bottom"><button type="button" disabled={act.isPending} onClick={() => act.mutate({ path: "resume" })}>Go on</button></p>
        : (
          <form className="actions inset inset-bottom" onSubmit={(event: FormEvent) => {
            event.preventDefault();
            act.mutate({ path: "pause", body: { reason } });
          }}>
            <input aria-label="Why does it wait?" className="grow" placeholder="Why does it wait?" required minLength={3} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
            <button type="submit" disabled={act.isPending}>Pause the time</button>
          </form>
        ))}
    </Panel>
  );
}

function SettingsForm({ levels }: { levels: Levels }) {
  const client = useQueryClient();
  const canEdit = useCan("reports:write");
  const [form, setForm] = useState(levels);
  const save = useMutation({ mutationFn: () => api.put("/service-levels", form), onSuccess: () => void client.invalidateQueries({ queryKey: ["service-levels"] }) });
  const target = (severity: string, step: Step, value: number) => setForm({ ...form, targets: { ...form.targets, [severity]: { ...EMPTY, ...form.targets[severity], [step]: value } } });
  const toggle = <T,>(list: T[], item: T) => (list.includes(item) ? list.filter((x) => x !== item) : [...list, item]);
  return (
    <Panel title="Targets in minutes">
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <fieldset disabled={!canEdit}>
          <label className="check"><input type="checkbox" checked={form.is_enabled} onChange={(e) => setForm({ ...form, is_enabled: e.target.checked })} />Send a message when a case is late</label>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Severity</th>{Object.values(STEPS).map((s) => <th key={s} className="num">{s}</th>)}<th>Around the clock</th></tr></thead>
              <tbody>{SEVERITIES.map((s) => (
                <tr key={s}>
                  <td>{s}</td>
                  {(Object.keys(STEPS) as Step[]).map((step) => <td key={step} className="num"><input aria-label={`${s}: ${STEPS[step]}`} type="number" min={0} max={525600} value={form.targets[s]?.[step] ?? 0} onChange={(e) => target(s, step, Number(e.target.value))} /></td>)}
                  <td><input aria-label={`${s}: around the clock`} type="checkbox" checked={form.around_the_clock.includes(s)} onChange={() => setForm({ ...form, around_the_clock: toggle(form.around_the_clock, s) })} /></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
          <p className="hint">0 is no target. For the other severities only the working time counts.</p>
          <div className="form-row">
            <Field label="Time zone">{(id) => <input id={id} required placeholder="Asia/Dhaka" value={form.calendar.timezone} onChange={(e) => setForm({ ...form, calendar: { ...form.calendar, timezone: e.target.value } })} />}</Field>
            <Field label="Work starts">{(id) => <input id={id} type="time" required value={form.calendar.start.slice(0, 5)} onChange={(e) => setForm({ ...form, calendar: { ...form.calendar, start: e.target.value } })} />}</Field>
            <Field label="Work ends">{(id) => <input id={id} type="time" required value={form.calendar.end.slice(0, 5)} onChange={(e) => setForm({ ...form, calendar: { ...form.calendar, end: e.target.value } })} />}</Field>
          </div>
          <div className="actions" role="group" aria-label="Working days">{DAYS.map((day, i) => <label key={day} className="check"><input type="checkbox" checked={form.calendar.days.includes(i)} onChange={() => setForm({ ...form, calendar: { ...form.calendar, days: toggle(form.calendar.days, i).sort() } })} />{day}</label>)}</div>
          <Field label="Holidays" hint="Days such as 2027-03-26, with commas">{(id) => <input id={id} defaultValue={form.calendar.holidays.join(", ")} onBlur={(e) => setForm({ ...form, calendar: { ...form.calendar, holidays: e.target.value.split(/[\s,]+/).filter(Boolean) } })} />}</Field>
        </fieldset>
        <ErrorNote error={save.error} />
        {canEdit && <div className="actions"><button type="submit" className="primary" disabled={save.isPending}>Save targets</button>{save.isSuccess && <Status kind="good">Saved</Status>}</div>}
      </form>
    </Panel>
  );
}

export function ServiceLevels() {
  const [days, setDays] = useState(30);
  const levels = useQuery({ queryKey: ["service-levels"], queryFn: () => api.get<Levels>("/service-levels") });
  const report = useQuery({
    queryKey: ["service-levels", "report", days],
    queryFn: () => {
      const end = new Date();
      return api.get<{ cases: number; rows: ReportRow[]; late: (Timer & { case_id: string; number: number; title: string; severity: string; assignee: string })[] }>(`/service-levels/report?start=${new Date(end.getTime() - days * 86_400_000).toISOString()}&end=${end.toISOString()}`);
    },
  });
  return (
    <>
      <Panel title="How long cases take" className="flush" actions={<select aria-label="Period" value={days} onChange={(e) => setDays(Number(e.target.value))}><option value={7}>7 days</option><option value={30}>30 days</option><option value={90}>90 days</option></select>}>
        <ErrorNote error={report.error} />
        {report.isPending && <Loading />}
        {report.data && <Rows head={["Severity", "Step", "Cases", "Measured", "Median", "90 of 100", "Target", "Late", "Running", "Not written down"]} numeric={[2, 3, 7, 8, 9]} empty="No cases were opened in this period." rows={report.data.rows.map((r) => ({ key: r.severity + r.step, cells: [
          r.severity, STEPS[r.step], r.cases, r.done, span(r.median), span(r.p90), r.target ? span(r.target) : "none", r.late, r.running, r.missing,
        ] }))} />}
        <p className="hint inset inset-bottom">Median and 90 of 100 come only from the measured cases. Steps that nobody wrote down are not guessed.</p>
      </Panel>
      {!!report.data?.late.length && (
        <Panel title="Late" className="flush">
          <Rows head={["Case", "Severity", "Step", "Counted time", "Target", "Assigned to"]} empty="" rows={report.data.late.map((l) => ({ key: l.case_id + l.step, cells: [<Link key="c" to={`/cases/${l.case_id}`}>#{l.number} {l.title}</Link>, l.severity, STEPS[l.step], span(l.minutes), span(l.target), l.assignee || "nobody"] }))} />
        </Panel>
      )}
      <ErrorNote error={levels.error} />
      {levels.data && <SettingsForm levels={levels.data} />}
    </>
  );
}
