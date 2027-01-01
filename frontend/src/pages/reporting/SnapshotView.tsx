import { useQuery } from "@tanstack/react-query";

import { api } from "../../api";
import { BarList } from "../../components/charts";
import { DatasetTable, MetricValue } from "../../components/tables";
import type { Measured, MetricInfo, Snapshot, TableState } from "../../console";
import { formatDateTime } from "../../format";

type Part = Snapshot["parts"][number] & { values?: Measured[]; columns?: string[]; rows?: unknown[][]; status?: TableState; note?: string; dataset?: string; source?: string; total?: number };

/** The parts of a report as they were counted. Every format is written from the same snapshot. */
export function SnapshotView({ snapshot, bengali = false }: { snapshot: Snapshot; bengali?: boolean }) {
  const metrics = useQuery({ queryKey: ["reporting", "metrics"], staleTime: Infinity, queryFn: () => api.get<{ metrics: MetricInfo[] }>("/reporting/metrics") });
  const known = new Map(metrics.data?.metrics.map((m) => [m.id, m]));
  return (
    <div className="snapshot stack">
      <p className="hint">{formatDateTime(snapshot.from)} to {formatDateTime(snapshot.to)} UTC. {snapshot.coverage.text}</p>
      {snapshot.label && <p className="note note-warn">{snapshot.label}</p>}
      {snapshot.excluded.length > 0 && <p className="note note-warn">Left out, because a right was missing: {snapshot.excluded.join(", ")}</p>}
      {(snapshot.parts as Part[]).filter((p) => p.kind !== "page").map((p) => {
        const title = (bengali && p.title_bn) || p.title;
        const first = p.rows?.[0]?.findIndex((v) => typeof v === "number") ?? -1;
        return (
          <section key={p.ref} id={p.ref} className="panel">
            <h3>{title} <span className="ref">{p.ref}</span></h3>
            {p.text && <p className="prose pre">{p.text}</p>}
            {p.kind === "metrics" && <div className="metrics">{p.values?.map((v) => <div key={v.id}><span className="kpi-label">{known.get(v.id)?.title ?? v.id.replaceAll("_", " ")}</span><MetricValue small metric={v} unit={known.get(v.id)?.unit ?? ""} /></div>)}</div>}
            {p.kind === "chart" && p.status === "ok" && first > 0 && p.rows && p.rows.length > 0 && <BarList heading={p.columns?.[0] ?? ""} valueHeading={p.columns?.[first] ?? ""} unit="count" rows={p.rows.slice(0, 20).map((r) => ({ name: String(r[0]), value: r[first] as number | null }))} />}
            {(p.kind === "table" || p.kind === "chart") && <DatasetTable height={420} table={{ id: p.dataset, columns: p.columns, rows: p.rows, status: p.status ?? "ok", note: p.note ?? "" }} />}
            {p.source && <p className="hint">Source: {p.source}</p>}
          </section>
        );
      })}
    </div>
  );
}
