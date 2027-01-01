import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { TABLE_STATE, type Measured, type TableState } from "../console";
import { formatMoment, formatNumber } from "../format";
import { SEVERITIES, type Severity } from "../security";
import { SeverityMark } from "./security";
import { Status } from "./ui";

const MOMENT = /^\d{4}-\d\d-\d\dT\d\d:\d\d/;

/** One value of any dataset. Nothing is written as "no data", and never as a zero. */
export function Value({ value, column = "" }: { value: unknown; column?: string }): ReactNode {
  if (value === null || value === undefined) return <span className="quiet-text">no data</span>;
  if (typeof value === "number") return formatNumber(value);
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "string") {
    if (column === "Severity" && (SEVERITIES as readonly string[]).includes(value)) return <SeverityMark severity={value as Severity} />;
    return MOMENT.test(value) ? formatMoment(value) : value;
  }
  if (Array.isArray(value)) return value.map(String).join(", ");
  return JSON.stringify(value);
}

/** Where a row leads to. The column with the id itself is not worth reading. */
const TARGET: Record<string, string> = { alert_queue: "/alerts/", urgent_unassigned: "/alerts/" };

export function DatasetTable({ table, height }: { table: { id?: string; columns?: string[]; rows?: unknown[][]; status: TableState; note: string }; height?: number | string }) {
  const columns = table.columns ?? [], rows = table.rows ?? [];
  const id = columns.indexOf("Id");
  const target = id >= 0 ? TARGET[table.id ?? ""] : undefined;
  const shown = columns.map((_, i) => i).filter((i) => !(target && i === id));
  if (table.status !== "ok" || rows.length === 0) return <NoData status={table.status === "ok" ? "nothing" : table.status} note={table.note} />;
  return (
    <>
      <div className="table-wrap" style={{ maxHeight: height }} tabIndex={0} role="region" aria-label="Table">
        <table>
          <thead><tr>{shown.map((i) => <th key={i} className={typeof rows[0]?.[i] === "number" ? "num" : undefined}>{columns[i]}</th>)}</tr></thead>
          <tbody>
            {rows.map((row, n) => (
              <tr key={n}>{shown.map((i, first) => {
                const cell = <Value value={row[i]} column={columns[i]} />;
                return <td key={i} className={typeof row[i] === "number" ? "num" : typeof row[i] === "string" && row[i].length > 40 ? "wrap" : undefined}>{first === 0 && target ? <Link to={target + String(row[id])}>{cell}</Link> : cell}</td>;
              })}</tr>
            ))}
          </tbody>
        </table>
      </div>
      {table.note && <p className="hint">{table.note}</p>}
    </>
  );
}

export function NoData({ status, note }: { status: TableState; note: string }) {
  const text = TABLE_STATE[status];
  return (
    <div className="empty">
      {status === "nothing" ? <span>{text}</span> : <Status kind={status === "denied" ? "idle" : "warn"}>{text}</Status>}
      {note && note !== text && <span className="hint">{note}</span>}
    </div>
  );
}

const WORDS: Record<string, string> = { not_looked_at: "not looked at yet", still_open: "still open" };
export const withUnit = (value: number, unit: string) => (unit === "percent" ? `${formatNumber(value)}%` : unit === "count" ? formatNumber(value) : `${formatNumber(value)} ${unit}`);
/** The value of a metric and what belongs beside it, such as what was left out. */
export function MetricValue({ metric, unit, small = false }: { metric: Measured; unit: string; small?: boolean }) {
  const beside = Object.entries(metric.beside).filter(([, n]) => n > 0);
  return (
    <div className={small ? "metric metric-small" : "metric"}>
      {metric.value === null ? <p className="metric-none">{metric.status === "denied" ? "You do not have the right for this" : metric.status === "unknown" ? "Not known" : "No data"}</p> : <strong>{withUnit(metric.value, unit)}</strong>}
      <span className="hint">
        {[
          metric.before !== null && metric.value !== null ? `before: ${withUnit(metric.before, unit)}` : "",
          metric.numerator !== null && metric.denominator !== null ? `${formatNumber(metric.numerator)} of ${formatNumber(metric.denominator)}` : "",
          metric.p95 !== null ? `95 of 100 within ${withUnit(metric.p95, unit)}` : "", metric.count !== null && metric.p95 !== null ? `${formatNumber(metric.count)} measured` : "",
          ...beside.map(([name, n]) => `${formatNumber(n)} ${WORDS[name] ?? name.replaceAll("_", " ")}`), metric.note,
        ].filter(Boolean).join(", ")}
      </span>
    </div>
  );
}
