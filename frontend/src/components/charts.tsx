import { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ReferenceArea,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { seriesColors } from "../colors";
import { formatBucket, formatNumber, formatValue } from "../format";
import type { Interval, Unit } from "../types";

export interface ChartSeries {
  name: string;
  values: (number | null)[];
}

interface TooltipRow {
  dataKey?: unknown;
  value?: unknown;
}

function ChartTooltip(props: {
  active?: boolean;
  label?: unknown;
  payload?: readonly TooltipRow[];
  names: string[];
  colors: Record<string, string>;
  unit: Unit;
  interval: Interval;
}) {
  if (!props.active || !props.payload?.length) return null;
  const rows = props.payload
    .map((p) => ({ name: props.names[Number(String(p.dataKey).slice(1))] ?? "", value: p.value as number | null }))
    .sort((a, b) => (b.value ?? -Infinity) - (a.value ?? -Infinity));
  return (
    <div className="tooltip">
      <p>{formatBucket(String(props.label), props.interval, true)} UTC</p>
      {rows.map((row) => (
        <div key={row.name} className="tooltip-row">
          <span className="key" style={{ background: props.colors[row.name] }} />
          <span>{row.name}</span>
          <strong>{formatValue(row.value, props.unit)}</strong>
        </div>
      ))}
    </div>
  );
}

export function TrendChart(props: {
  scope: string;
  label: string;
  unit: Unit;
  interval: Interval;
  buckets: string[];
  series: ChartSeries[];
  height?: number | `${number}%`;
  /** Bars on top of each other, for parts of a whole. */
  stacked?: boolean;
  /** Somebody marked a part of the time with the pointer. */
  onRange?: (first: string, last: string) => void;
}) {
  const [asTable, setAsTable] = useState(false);
  const [marked, setMarked] = useState<[string, string] | null>(null);
  const names = props.series.map((s) => s.name);
  const colors = seriesColors(props.scope, names);
  const data = props.buckets.map((bucket, i) => ({
    bucket,
    ...Object.fromEntries(props.series.map((s, j) => [`s${j}`, s.values[i] ?? null])),
  }));
  const Chart = props.stacked ? BarChart : LineChart;
  const at = (e: { activeLabel?: string | number }) => (e.activeLabel === undefined ? "" : String(e.activeLabel));
  const marking = props.onRange ? {
    onMouseDown: (e: { activeLabel?: string | number }) => setMarked(at(e) ? [at(e), at(e)] : null),
    onMouseMove: (e: { activeLabel?: string | number }) => setMarked((m) => (m && at(e) ? [m[0], at(e)] : m)),
    onMouseLeave: () => setMarked(null),
    onMouseUp: () => {
      if (marked && marked[0] !== marked[1]) props.onRange?.(...([...marked].sort() as [string, string]));
      setMarked(null);
    },
  } : {};
  return (
    <figure className="chart">
      <div className="chart-bar">
        {props.series.length > 1 ? (
          <ul className="legend">
            {names.map((name) => (
              <li key={name}>
                <span className="key" style={{ background: colors[name] }} />
                {name}
              </li>
            ))}
          </ul>
        ) : (
          <span />
        )}
        <button type="button" className="link" onClick={() => setAsTable(!asTable)}>
          {asTable ? "Show chart" : "Show table"}
        </button>
      </div>
      {asTable ? (
        <div className="table-wrap" style={{ maxHeight: 320 }}>
          <table>
            <thead>
              <tr>
                <th>Time (UTC)</th>
                {names.map((name) => (
                  <th key={name} className="num">{name}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {props.buckets.map((bucket, i) => (
                <tr key={bucket}>
                  <td>{formatBucket(bucket, props.interval, true)}</td>
                  {props.series.map((s) => (
                    <td key={s.name} className="num">{formatValue(s.values[i], props.unit)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div role="img" aria-label={`${props.label} over time. The table view has the values.`}>
          <ResponsiveContainer width="100%" height={props.height ?? 260}>
            <Chart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 0 }} {...marking}>
              <CartesianGrid vertical={false} stroke="var(--grid)" />
              <XAxis
                dataKey="bucket"
                tickFormatter={(v: string) => formatBucket(v, props.interval)}
                tick={{ fill: "var(--ink-2)", fontSize: 12 }}
                axisLine={{ stroke: "var(--axis)" }}
                tickLine={false}
                minTickGap={36}
              />
              <YAxis
                width={58}
                tickFormatter={(v: number) => formatValue(v, props.unit, true)}
                tick={{ fill: "var(--ink-2)", fontSize: 12 }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                isAnimationActive={false}
                cursor={props.stacked ? { fill: "var(--wash)" } : { stroke: "var(--axis)" }}
                content={(p) => (
                  <ChartTooltip
                    active={p.active}
                    label={p.label}
                    payload={p.payload}
                    names={names}
                    colors={colors}
                    unit={props.unit}
                    interval={props.interval}
                  />
                )}
              />
              {marked && <ReferenceArea x1={marked[0]} x2={marked[1]} fill="var(--accent)" fillOpacity={0.16} />}
              {props.series.map((s, j) => props.stacked ? (
                <Bar key={s.name} dataKey={`s${j}`} stackId="all" fill={colors[s.name]} stroke="var(--surface)" strokeWidth={1} maxBarSize={28} isAnimationActive={false} />
              ) : (
                <Line
                  key={s.name}
                  dataKey={`s${j}`}
                  stroke={colors[s.name]}
                  strokeWidth={2}
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  dot={props.buckets.length === 1 ? { r: 4 } : false}
                  activeDot={{ r: 5, stroke: "var(--surface)", strokeWidth: 2 }}
                  isAnimationActive={false}
                />
              ))}
            </Chart>
          </ResponsiveContainer>
        </div>
      )}
    </figure>
  );
}

/** Ranked bars drawn as a table, so names and values are always readable text. */
export function BarList(props: {
  heading: string;
  valueHeading: string;
  unit: Unit;
  rows: { name: string; value: number | null; extra?: string }[];
  onSelect?: (name: string) => void;
}) {
  const largest = Math.max(...props.rows.map((r) => Math.abs(r.value ?? 0)), 0) || 1;
  return (
    <table className="bars">
      <thead>
        <tr>
          <th>{props.heading}</th>
          <th className="num">{props.valueHeading}</th>
        </tr>
      </thead>
      <tbody>
        {props.rows.map((row) => (
          <tr key={row.name} title={row.extra}>
            <td>
              {props.onSelect ? (
                <button type="button" className="bar-name" onClick={() => props.onSelect?.(row.name)}>
                  {row.name}
                </button>
              ) : (
                <span className="bar-name">{row.name}</span>
              )}
              <span
                className="bar"
                style={{ width: `${(100 * Math.abs(row.value ?? 0)) / largest}%` }}
              />
            </td>
            <td className="num">{formatValue(row.value, props.unit)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Sparkline({ values }: { values: (number | null)[] }) {
  const known = values.filter((v): v is number => v !== null);
  if (known.length < 2) return <svg className="spark" aria-hidden="true" />;
  const low = Math.min(...known);
  const spread = Math.max(...known) - low || 1;
  const path = values
    .map((value, i) => {
      if (value === null) return "";
      const x = (100 * i) / (values.length - 1);
      const y = 26 - (24 * (value - low)) / spread;
      // Start a new segment after a gap, so missing values stay missing.
      return `${(values[i - 1] ?? null) === null ? "M" : "L"}${x.toFixed(2)} ${y.toFixed(2)}`;
    })
    .join("");
  return (
    <svg className="spark" viewBox="0 0 100 28" preserveAspectRatio="none" aria-hidden="true">
      <path d={path} fill="none" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export function DataTable({ columns, rows }: { columns: string[]; rows: unknown[][] }) {
  return (
    <div className="table-wrap" style={{ maxHeight: 360 }}>
      <table>
        <thead>
          <tr>
            {columns.map((c, i) => (
              <th key={c} className={typeof rows[0]?.[i] === "number" ? "num" : undefined}>{c}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {row.map((cell, j) => (
                <td key={j} className={typeof cell === "number" ? "num" : undefined}>
                  {typeof cell === "number" ? formatNumber(cell) : cell === null ? "" : String(cell)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
