import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api, download, queryString } from "../../api";
import { BarList } from "../../components/charts";
import { RangePicker } from "../../components/FilterBar";
import { SeverityMark } from "../../components/security";
import { Empty, ErrorNote, Loading, Panel } from "../../components/ui";
import { formatDateTime, formatDay, formatNumber, presetRange } from "../../format";
import { duration, SEVERITIES, STATUS_LABELS, STATUSES, type Count, type SocReport } from "../../security";
import { useCan, useSession } from "../../session";
import type { Preset, TimeRange } from "../../types";
import { Change } from "./Overview";

/** Every day of the period, so that quiet days are visible too. */
export function allDays(rows: Count[], range: TimeRange): Count[] {
  const known = new Map(rows.map((r) => [r.name, r.count]));
  const days: Count[] = [];
  const day = new Date(`${range.start.slice(0, 10)}T00:00:00Z`);
  while (day.toISOString() < range.end && days.length < 400) {
    const name = day.toISOString().slice(0, 10);
    days.push({ name, count: known.get(name) ?? 0 });
    day.setUTCDate(day.getUTCDate() + 1);
  }
  return days;
}

function Days({ rows }: { rows: Count[] }) {
  const largest = Math.max(...rows.map((r) => r.count), 1);
  return (
    <ol className="days">
      {rows.map((r) => (
        <li key={r.name}>
          <span>{formatDay(`${r.name}T00:00:00Z`)}</span>
          <span>{r.count > 0 && <span className="bar" style={{ width: `${(100 * r.count) / largest}%` }} />}</span>
          <strong>{r.count}</strong>
        </li>
      ))}
    </ol>
  );
}

export default function Report() {
  const { user } = useSession();
  const canExport = useCan("exports:read");
  const [preset, setPreset] = useState<Preset>("last_7d");
  const [range, setRange] = useState<TimeRange>(() => presetRange("last_7d"));
  const report = useQuery({
    queryKey: ["report", range],
    queryFn: () => api.get<SocReport>(`/soc/report?${queryString(range, {})}`),
    placeholderData: keepPreviousData,
  });
  const exporting = useMutation({
    mutationFn: () => download(`/soc/report?${queryString(range, {}, { format: "csv" })}`, `soc-report-${range.start.slice(0, 10)}.csv`),
  });
  const data = report.data;
  const list = (title: string, heading: string, rows: Count[], value = "Alerts") => (
    <Panel title={title}>
      {rows.length === 0 ? <Empty>None in this period</Empty> : (
        <BarList heading={heading} valueHeading={value} unit="count" rows={rows.map((r) => ({ name: r.name, value: r.count }))} />
      )}
    </Panel>
  );
  const figures = data && [
    { label: "Alerts", figure: data.figures.alerts }, { label: "Events", figure: data.figures.events },
    { label: "Failed logons", figure: data.figures.failed_logons }, { label: "Blocked connections", figure: data.figures.blocked },
  ];
  return (
    <>
      <header className="page-head">
        <h1>Security report</h1>
        <div className="actions no-print">
          {canExport && <button type="button" disabled={exporting.isPending} onClick={() => exporting.mutate()}>Export CSV</button>}
          <button type="button" className="primary" disabled={!data} onClick={() => window.print()}>Print or save as PDF</button>
        </div>
      </header>
      <div className="no-print">
        <RangePicker preset={preset} range={range}
          onPreset={(value) => { setPreset(value); setRange(presetRange(value)); }}
          onRange={(value) => { setPreset("custom"); setRange(value); }} />
      </div>
      <ErrorNote error={report.error ?? exporting.error} retry={() => void report.refetch()} />
      {report.isPending && <Loading height={400} />}
      {data && figures && (
        <div className="stack" aria-busy={report.isPlaceholderData}>
          <p>{formatDateTime(data.range.start)} to {formatDateTime(data.range.end)} UTC, prepared for {user.display_name}</p>
          <section className="panel kpis four" aria-label="Figures">
            {figures.map(({ label, figure }) => (
              <div className="kpi" key={label}>
                <p className="kpi-label">{label}</p>
                <p className="kpi-value">{formatNumber(figure?.value ?? 0)}</p>
                <p className="delta"><Change value={figure?.value ?? 0} previous={figure?.previous ?? 0} /></p>
              </div>
            ))}
          </section>
          <div className="flow">
            <Panel title="Response">
              <dl className="details wide">
                <div><dt>Average time until someone took an alert</dt><dd>{duration(data.minutes_to_acknowledge)}</dd></div>
                <div><dt>Average time until an alert was closed</dt><dd>{duration(data.minutes_to_close)}</dd></div>
                <div><dt>False positives among closed alerts</dt><dd>{data.false_positive_percent === null ? "No data" : `${formatNumber(data.false_positive_percent)}%`}</dd></div>
                {STATUSES.map((s) => <div key={s}><dt>{STATUS_LABELS[s]}</dt><dd>{formatNumber(data.alerts_by_status[s] ?? 0)}</dd></div>)}
              </dl>
            </Panel>
            <Panel title="Alerts by severity">
              <dl className="details wide">
                {SEVERITIES.map((s) => <div key={s}><dt><SeverityMark severity={s} /></dt><dd>{formatNumber(data.alerts_by_severity[s] ?? 0)}</dd></div>)}
              </dl>
            </Panel>
            {list("Alerts by rule", "Rule", data.alerts_by_rule)}
            <Panel title="Alerts by day">{data.alerts_by_day.length ? <Days rows={allDays(data.alerts_by_day, data.range)} /> : <Empty>None in this period</Empty>}</Panel>
            {data.hosts.length > 0 && list("Hosts with the most alerts", "Host", data.hosts)}
            {data.users.length > 0 && list("Users with the most alerts", "User", data.users)}
            {list("Techniques", "MITRE ATT&CK", data.techniques)}
            {list("Events by category", "Category", data.events_by_category, "Events")}
            {list("Events by log source", "Source", data.sources, "Events")}
          </div>
        </div>
      )}
    </>
  );
}
