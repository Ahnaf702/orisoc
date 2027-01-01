import { Link, useNavigate } from "react-router-dom";

import { BarList, TrendChart } from "../../components/charts";
import { LinkGraph } from "../../components/soc";
import { DatasetTable, MetricValue, NoData } from "../../components/tables";
import { Status } from "../../components/ui";
import type { Widget, WidgetData } from "../../console";
import { formatNumber } from "../../format";
import { fieldQuery, logLink } from "../../security";

/** Where a widget without a search of its own leads to. */
const PAGE: Partial<Record<Widget["type"], [string, string]>> = {
  cases: ["/cases", "Open cases"], sla: ["/cases", "Open cases"], sources: ["/sources", "Open sources"], mitre: ["/detections", "Open detections"], topology: ["/network", "Open network"],
};
const join = (...parts: (string | undefined)[]) => {
  const all = parts.filter((p): p is string => Boolean(p?.trim()));
  return all.length > 1 ? all.map((p) => `( ${p} )`).join(" ") : all[0] ?? "";
};

/** Numbers by hour and day as shades of one color, and the numbers themselves for everybody who asks for them. */
function Heat({ data }: { data: WidgetData }) {
  const grid = data.grid ?? [], columns = data.columns ?? [];
  const largest = Math.max(1, ...grid.flat());
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Events by hour and day">
      <table className="heat">
        <thead><tr><th>Day (UTC)</th>{columns.map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
        <tbody>{grid.map((line, i) => (
          <tr key={i}><th scope="row">{String(data.rows?.[i])}</th>{line.map((n, j) => (
            <td key={j} title={`${String(data.rows?.[i])} ${columns[j] ?? ""}:00, ${formatNumber(n)}`} style={{ "--heat-share": `${Math.round((88 * n) / largest)}%` } as React.CSSProperties}><span className="hidden-text">{n}</span></td>
          ))}</tr>
        ))}</tbody>
      </table>
      <p className="hint">Darkest: {formatNumber(largest)} in one hour of the week.</p>
    </div>
  );
}

const WORKS: Record<string, { kind: "good" | "warn" | "bad" | "idle"; label: string }> = {
  live: { kind: "good", label: "works" }, degraded: { kind: "warn", label: "partly" }, failing: { kind: "bad", label: "fails" }, no_data: { kind: "warn", label: "without data" }, off: { kind: "idle", label: "off" }, none: { kind: "idle", label: "none" },
};
function Mitre({ data }: { data: WidgetData }) {
  return (
    <ul className="mitre">
      {(data.tactics ?? []).map((t) => {
        const count = (state: string) => t.techniques.filter((x) => x.state === state).length;
        const states = [...new Set(t.techniques.map((x) => x.state))];
        return <li key={t.id}><strong>{t.name}</strong>{t.techniques.length === 0 ? <span className="quiet-text">no rule</span> : states.map((s) => <Status key={s} kind={WORKS[s]?.kind ?? "idle"}>{count(s)} {WORKS[s]?.label ?? s}</Status>)}</li>;
      })}
    </ul>
  );
}

function Graph({ data }: { data: WidgetData }) {
  const links = data.links ?? [];
  if (!links.length) return <NoData status="nothing" note={data.note} />;
  const range = { start: data.start, end: data.end };
  const nodes = (side: "source" | "target") => [...new Set(links.map((l) => l[side]))].slice(0, 12).map((name) => ({
    id: `${side}:${name}`, label: name, kind: side, weight: 1, isBad: links.some((l) => l[side] === name && l.threat > 0), to: logLink(fieldQuery(side === "source" ? "src_ip" : "dst_ip", name), range),
  }));
  return <LinkGraph label="Connections between addresses. Each name opens its events." columns={[{ title: "From", nodes: nodes("source") }, { title: "To", nodes: nodes("target") }]}
    links={links.map((l) => ({ from: `source:${l.source}`, to: `target:${l.target}`, weight: l.connections, isBad: l.threat > 0, text: `${l.source} to ${l.target}, ${formatNumber(l.connections)} connections` }))} />;
}

/** One widget with its data. The search it came from opens with the same words and the same time. */
export function WidgetView({ widget, data, onRange }: { widget: Widget; data: WidgetData; onRange?: (start: string, end: string) => void }) {
  const go = useNavigate();
  if (widget.type === "text") return <p className="prose pre">{widget.text}</p>;
  const range = { start: data.start, end: data.end };
  const page = PAGE[widget.type];
  const open = data.search !== undefined && data.status !== "denied" ? <Link to={logLink(data.search, range)}>Open the search</Link> : page && <Link to={page[0]}>{page[1]}</Link>;
  const gone = data.status !== "ok";
  let body;
  if (data.metric) body = <><MetricValue metric={data.metric} unit={data.unit ?? ""} /><details className="formula"><summary>How it is counted</summary><p className="hint">{data.formula}</p></details></>;
  else if (gone) body = <NoData status={data.status} note={data.note} />;
  else if (widget.type === "kpi") {
    const before = data.before ?? 0, total = data.total ?? 0;
    body = <div className="metric"><strong>{formatNumber(total)}</strong><span className="hint">before: {formatNumber(before)}</span></div>;
  } else if (widget.type === "series" || widget.type === "stacked") {
    body = data.series?.length ? (
      <TrendChart scope={widget.id} label={widget.title} unit="count" interval={data.interval ?? "hour"} buckets={data.buckets ?? []} series={data.series} stacked={widget.type === "stacked"}
        height={Math.max(120, widget.h * 64 - 100)} onRange={onRange} />
    ) : <NoData status="nothing" note={data.note} />;
  } else if (widget.type === "heatmap") body = <Heat data={data} />;
  else if (widget.type === "mitre") body = <Mitre data={data} />;
  else if (widget.type === "topology") body = <Graph data={data} />;
  else if (data.values) {
    body = <BarList heading={data.field ?? ""} valueHeading="Events" unit="count" rows={data.values.map(([name, value]) => ({ name, value }))}
      onSelect={(name) => void go(logLink(join(data.search, fieldQuery(data.field ?? "user", name)), range))} />;
  } else if (widget.type === "distribution" && data.columns) {
    const at = data.rows?.[0]?.findIndex((v) => typeof v === "number") ?? 1;
    body = data.rows?.length ? <><BarList heading={data.columns[0] ?? ""} valueHeading={data.columns[at] ?? ""} unit="count" rows={data.rows.map((r) => ({ name: String(r[0]), value: r[at] as number | null }))} />{data.note && <p className="hint">{data.note}</p>}</> : <NoData status="nothing" note={data.note} />;
  } else body = <DatasetTable table={{ ...data, id: data.dataset }} />;
  return (
    <div className="widget-body" tabIndex={0} role="group" aria-label={`Content of ${widget.title}`}>
      {data.warn && <p><Status kind="warn">Worth a look</Status></p>}
      {body}
      {open && <p className="widget-foot">{open}</p>}
    </div>
  );
}
