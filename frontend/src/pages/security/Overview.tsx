import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { api, queryString } from "../../api";
import { BarList, TrendChart } from "../../components/charts";
import { AlertTable, OpenAlerts } from "../../components/security";
import { Empty, ErrorNote, Loading, Panel, Tabs } from "../../components/ui";
import { formatNumber, presetRange } from "../../format";
import { ago, fieldQuery, foldSeries, logLink, type AlertPage, type Count, type SocOverview } from "../../security";
import { useCan } from "../../session";

const PERIODS = [
  { value: "last_24h", label: "24 hours" },
  { value: "last_7d", label: "7 days" },
  { value: "last_30d", label: "30 days" },
] as const;
type Period = (typeof PERIODS)[number]["value"];

const FIGURES: { key: string; label: string; query: string }[] = [
  { key: "events", label: "Events", query: "" },
  { key: "failed_logons", label: "Failed logons", query: "action:logon outcome:failure" },
  { key: "blocked", label: "Blocked connections", query: "action:connection_denied" },
  { key: "threats", label: "Threats found by sensors", query: "action:threat_detected" },
  { key: "indicator_matches", label: "Known indicators", query: "threat_indicator:*" },
  { key: "unparsed", label: "Not parsed", query: "parse_status:failed" },
];

export function Change({ value, previous }: { value: number; previous: number }) {
  if (value === previous) return <>Same as before</>;
  if (previous === 0) return <>None in the period before</>;
  const difference = value - previous;
  return <>{`${formatNumber(Math.abs(difference))} ${difference > 0 ? "more" : "fewer"} than before`}</>;
}

export default function SecurityOverview() {
  const [period, setPeriod] = useState<Period>("last_24h");
  const canSearch = useCan("logs:read");
  const canAlerts = useCan("alerts:read");
  const navigate = useNavigate();
  const overview = useQuery({
    queryKey: ["soc", period],
    queryFn: () => api.get<SocOverview>(`/soc/overview?${queryString(presetRange(period), {})}`),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });
  const latest = useQuery({
    queryKey: ["alerts", "open"],
    queryFn: () => api.get<AlertPage>("/alerts?status=new&status=investigating&page_size=6"),
    enabled: canAlerts,
    refetchInterval: 60_000,
  });
  const data = overview.data;
  const list = (title: string, heading: string, rows: Count[], field: string, extra = "") => (
    <Panel key={title} title={title}>
      {rows.length === 0 ? <Empty>None in this period</Empty> : (
        <BarList heading={heading} valueHeading="Events" unit="count"
          rows={rows.map((r) => ({ name: r.name, value: r.count }))}
          onSelect={canSearch && field
            ? (name) => void navigate(logLink(`${fieldQuery(field, name)} ${extra}`.trim(), data?.range))
            : undefined} />
      )}
    </Panel>
  );
  return (
    <>
      <header className="page-head">
        <h1>Security</h1>
        <Tabs label="Period" value={period} options={[...PERIODS]} onChange={setPeriod} />
      </header>
      <ErrorNote error={overview.error} retry={() => void overview.refetch()} />
      {overview.isPending && <Loading height={400} />}
      {data && (
        <>
          <Panel title="Open alerts" actions={canAlerts && <Link to="/alerts">All alerts</Link>}>
            <OpenAlerts counts={data.open_alerts} linked={canAlerts} />
            {data.oldest_open_critical && (
              <p className="hint">The oldest open critical alert was raised {ago(data.oldest_open_critical).toLowerCase()}.</p>
            )}
          </Panel>
          {canAlerts && latest.data && latest.data.alerts.length > 0 && (
            <Panel title="Latest open alerts" className="flush">
              <AlertTable alerts={latest.data.alerts} compact />
            </Panel>
          )}
          <section className="panel kpis" aria-label="Figures" aria-busy={overview.isPlaceholderData}>
            {FIGURES.map(({ key, label, query }) => {
              const figure = data.figures[key] ?? { value: 0, previous: 0, change_percent: null };
              const number = formatNumber(figure.value);
              return (
                <div className="kpi" key={key}>
                  <p className="kpi-label">{label}</p>
                  <p className="kpi-value">
                    {canSearch ? <Link to={logLink(query, data.range)}>{number}</Link> : number}
                  </p>
                  <p className="delta"><Change value={figure.value} previous={figure.previous} /></p>
                </div>
              );
            })}
          </section>
          <Panel title="Events by category">
            {data.activity.buckets.length === 0 || Object.keys(data.activity.series).length === 0
              ? <Empty>No events in this period. Add a log source to start.</Empty>
              : (
                <TrendChart scope="soc-activity" label="Events" unit="count" interval={data.activity.interval}
                  buckets={data.activity.buckets} series={foldSeries(data.activity.series)} />
              )}
          </Panel>
          <div className="flow three">
            {canSearch && (
              <>
                {list("Failed logons by address", "Source address", data.failed_logon_sources, "src_ip", "action:logon outcome:failure")}
                {list("Failed logons by user", "User", data.failed_logon_users, "user", "action:logon outcome:failure")}
                {list("Blocked connections", "Source address", data.blocked_sources, "src_ip", "action:connection_denied")}
                {list("Known indicators seen", "Indicator", data.threat_hosts, "threat_indicator")}
              </>
            )}
            <Panel title="Techniques in alerts">
              {data.techniques.length === 0 ? <Empty>None in this period</Empty> : (
                <BarList heading="MITRE ATT&CK" valueHeading="Alerts" unit="count"
                  rows={data.techniques.map((r) => ({ name: r.name, value: r.count }))} />
              )}
            </Panel>
            {list("Log sources", "Source", data.sources, "source_name")}
          </div>
        </>
      )}
    </>
  );
}
