import { useQuery } from "@tanstack/react-query";

import { api } from "../../api";
import { Field } from "../../components/ui";
import { KINDS, type DatasetInfo, type Kind, type MetricInfo, type Widget } from "../../console";

const LOGS: Kind[] = ["series", "stacked", "heatmap", "geo"];
/** The size that a new widget of this kind begins with. */
const SIZE: Partial<Record<Kind, [number, number]>> = { kpi: [3, 2], text: [4, 2], table: [8, 5], heatmap: [8, 5], topology: [8, 6], mitre: [6, 6] };

export const blank = (type: Kind): Omit<Widget, "id" | "x" | "y"> => {
  const [w, h] = SIZE[type] ?? [6, 4];
  return {
    type, title: KINDS[type], w, h, metric: type === "kpi" ? "alerts_open" : "", dataset: type === "table" ? "alert_queue" : type === "distribution" ? "alerts_by_rule" : "", query: LOGS.includes(type) ? "" : null,
    field: type === "stacked" ? "action" : type === "geo" ? "src_country" : "", hours: 0, refresh: 60, rows: 20, warn_at: null, text: type === "text" ? "Write something here." : "",
  };
};

/** What one widget shows. Each change is seen at once, and can be undone. */
export function WidgetForm({ widget, onChange }: { widget: Widget; onChange: (change: Partial<Widget>, key?: string) => void }) {
  const metrics = useQuery({ queryKey: ["reporting", "metrics"], staleTime: Infinity, queryFn: () => api.get<{ metrics: MetricInfo[] }>("/reporting/metrics") });
  const datasets = useQuery({ queryKey: ["reporting", "datasets"], staleTime: Infinity, queryFn: () => api.get<DatasetInfo[]>("/reporting/datasets") });
  const w = widget;
  const number = (label: string, name: "hours" | "refresh" | "rows" | "w" | "h", min: number, max: number, hint?: string) => (
    <Field label={label} hint={hint}>{(id) => <input id={id} type="number" min={min} max={max} value={w[name]} onChange={(e) => e.target.value !== "" && onChange({ [name]: Math.min(max, Math.max(min, Math.round(Number(e.target.value)))) }, `${w.id}.${name}`)} />}</Field>
  );
  const bySearch = w.query !== null;
  const canChoose = w.type === "kpi" || w.type === "distribution";
  return (
    <form onSubmit={(e) => e.preventDefault()}>
      <Field label="Title">{(id) => <input id={id} required maxLength={120} value={w.title} onChange={(e) => onChange({ title: e.target.value }, `${w.id}.title`)} />}</Field>
      {canChoose && (
        <Field label="Comes from">{(id) => (
          <select id={id} value={bySearch ? "search" : "known"} onChange={(e) => onChange(e.target.value === "search"
            ? { query: "", metric: "", dataset: "", field: w.type === "distribution" ? "user" : "" } : { query: null, field: "", ...(w.type === "kpi" ? { metric: "alerts_open" } : { dataset: "alerts_by_rule" }) })}>
            <option value="known">{w.type === "kpi" ? "A metric with a fixed definition" : "A list of OriSOC"}</option><option value="search">A search in the logs</option>
          </select>
        )}</Field>
      )}
      {w.type === "kpi" && !bySearch && (
        <Field label="Metric" hint={metrics.data?.metrics.find((m) => m.id === w.metric)?.formula}>{(id) => (
          <select id={id} value={w.metric} onChange={(e) => onChange({ metric: e.target.value, title: metrics.data?.metrics.find((m) => m.id === e.target.value)?.title ?? w.title })}>
            {!metrics.data && <option>{w.metric}</option>}{metrics.data?.metrics.map((m) => <option key={m.id} value={m.id}>{m.title}</option>)}
          </select>
        )}</Field>
      )}
      {(w.type === "table" || (w.type === "distribution" && !bySearch)) && (
        <Field label="List" hint={datasets.data?.find((d) => d.id === w.dataset)?.limits}>{(id) => (
          <select id={id} value={w.dataset} onChange={(e) => onChange({ dataset: e.target.value, title: datasets.data?.find((d) => d.id === e.target.value)?.title ?? w.title })}>
            {!datasets.data && <option>{w.dataset}</option>}{datasets.data?.filter((d) => !d.is_for_case).map((d) => <option key={d.id} value={d.id}>{d.title}{d.may_read ? "" : " (not for you)"}</option>)}
          </select>
        )}</Field>
      )}
      {bySearch && <Field label="Search" hint="Added to the search of the board. Empty: all events.">{(id) => <input id={id} className="query" spellCheck={false} placeholder="action:logon outcome:failure" value={w.query ?? ""} onChange={(e) => onChange({ query: e.target.value }, `${w.id}.query`)} />}</Field>}
      {(w.type === "stacked" || w.type === "geo" || (w.type === "distribution" && bySearch)) && <Field label="Field">{(id) => <input id={id} required spellCheck={false} value={w.field} onChange={(e) => onChange({ field: e.target.value }, `${w.id}.field`)} />}</Field>}
      {w.type === "text" && <Field label="Text">{(id) => <textarea id={id} className="text" rows={6} maxLength={5000} value={w.text} onChange={(e) => onChange({ text: e.target.value }, `${w.id}.text`)} />}</Field>}
      {w.type !== "text" && <div className="form-row">
        {number("Hours", "hours", 0, 9600, "0: the time of the board")}
        {number("Load again after, seconds", "refresh", 15, 3600)}
        {["table", "distribution", "geo", "topology", "cases", "sla", "sources"].includes(w.type) && number("Rows", "rows", 1, 200)}
        {w.type === "kpi" && <Field label="Mark it from" hint="Empty: never">{(id) => <input id={id} type="number" step="any" value={w.warn_at ?? ""} onChange={(e) => onChange({ warn_at: e.target.value === "" ? null : Number(e.target.value) }, `${w.id}.warn`)} />}</Field>}
      </div>}
      <div className="form-row">{number("Columns wide", "w", 1, 12)}{number("Rows high", "h", 1, 20)}</div>
    </form>
  );
}
