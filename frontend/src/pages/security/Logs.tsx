import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";

import { api, ApiError, download } from "../../api";
import { BarList } from "../../components/charts";
import { RangePicker } from "../../components/FilterBar";
import { SpecForm, useChange } from "../../components/forms";
import { EventTable } from "../../components/LogTable";
import { Empty, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import { counted, formatBucket, formatNumber, presetRange } from "../../format";
import { fieldQuery, type LogField, type LogPage } from "../../security";
import { useCan } from "../../session";
import type { Preset, TimeRange } from "../../types";

const EXAMPLES = [
  { query: "action:logon outcome:failure", text: "Failed logons" },
  { query: "src_ip:10.0.0.0/8 dst_port:3389", text: "Remote desktop from inside" },
  { query: "threat_indicator:*", text: "Traffic to known indicators" },
  { query: 'severity>=high -source_type:cef', text: "High severity, without one source type" },
  { query: '"useradd" host:web*', text: "A word in the original text, on some hosts" },
];

function Histogram({ data, onSelect }: { data: LogPage["histogram"]; onSelect: (range: TimeRange) => void }) {
  const [hover, setHover] = useState<number | null>(null);
  const largest = Math.max(...data.counts, 1);
  const count = data.buckets.length;
  const select = (index: number) => {
    const [first, second] = data.buckets;
    const start = data.buckets[index];
    if (!first || !start) return;
    const step = second ? Date.parse(second) - Date.parse(first) : 3_600_000;
    onSelect({ start, end: data.buckets[index + 1] ?? new Date(Date.parse(start) + step).toISOString() });
  };
  const at = (event: { clientX: number; currentTarget: SVGSVGElement }) => {
    const box = event.currentTarget.getBoundingClientRect();
    return Math.min(count - 1, Math.max(0, Math.floor(((event.clientX - box.left) / box.width) * count)));
  };
  return (
    <div className="strip histogram">
      <svg viewBox={`0 0 ${count} 40`} preserveAspectRatio="none" role="img" aria-label="Events over time"
        onPointerMove={(e) => setHover(at(e))} onPointerLeave={() => setHover(null)}
        onClick={(e) => select(at(e))}>
        {data.counts.map((value, i) => {
          const height = value ? Math.max(1.2, (38 * value) / largest) : 0;
          return <rect key={i} className={i === hover ? "strip-bar strip-on" : "strip-bar"} x={i + 0.1} width={0.8}
            y={40 - height} height={height} />;
        })}
      </svg>
      <p>
        {hover !== null && data.buckets[hover]
          ? `${formatBucket(data.buckets[hover], data.interval, true)}: ${formatNumber(data.counts[hover] ?? 0)} events`
          : "Events over time. Select a bar to look at that period."}
      </p>
    </div>
  );
}

function FieldCounts({ query, range, onSelect }: { query: string; range: TimeRange; onSelect: (term: string) => void }) {
  const [field, setField] = useState("src_ip");
  const fields = useQuery({ queryKey: ["log-fields"], queryFn: () => api.get<LogField[]>("/logs/fields"), staleTime: Infinity });
  const values = useQuery({
    queryKey: ["log-values", query, range, field],
    queryFn: () => api.post<{ values: [string, number][] }>(`/logs/values?field=${field}&limit=8`, { range, query }),
    placeholderData: keepPreviousData,
  });
  return (
    <Panel title="Most common values" actions={
      <select aria-label="Field" value={field} onChange={(e) => setField(e.target.value)}>
        {(fields.data ?? [{ name: "src_ip", groupable: true }]).filter((f) => f.groupable).map((f) => (
          <option key={f.name} value={f.name}>{f.name}</option>
        ))}
      </select>
    }>
      <ErrorNote error={values.error} />
      {values.data?.values.length === 0 && <Empty>No event has this field</Empty>}
      {values.data && values.data.values.length > 0 && (
        <BarList heading={field} valueHeading="Events" unit="count"
          rows={values.data.values.map(([name, value]) => ({ name, value }))}
          onSelect={(name) => onSelect(fieldQuery(field, name))} />
      )}
    </Panel>
  );
}

function Help() {
  const fields = useQuery({ queryKey: ["log-fields"], queryFn: () => api.get<LogField[]>("/logs/fields"), staleTime: Infinity });
  return (
    <details className="sql">
      <summary>How to search</summary>
      <div className="help">
        <p>Terms are joined with and. Use a comma for or, a minus to exclude, a star for any text, and quotes around spaces.</p>
        <dl className="details">
          {EXAMPLES.map((e) => <div key={e.query}><dt>{e.text}</dt><dd><code>{e.query}</code></dd></div>)}
        </dl>
        <h3>Fields</h3>
        <dl className="details fields">
          {fields.data?.map((f) => <div key={f.name}><dt><code>{f.name}</code></dt><dd>{f.description}</dd></div>)}
        </dl>
      </div>
    </details>
  );
}

interface Asked { id: string; query: string; from_ts: string; to_ts: string; records: number; reason: string; status: string; requested_at: string }

/** An export that needs a second person: ask here, and get the file when somebody agreed. */
function ExportRequests({ query, range, isAsked }: { query: string; range: TimeRange; isAsked: boolean }) {
  const canExport = useCan("exports:read");
  const mine = useQuery({ queryKey: ["own-exports"], enabled: canExport, queryFn: () => api.get<Asked[]>("/logs/export/requests") });
  const get = useChange((r: Asked) => download(`/logs/export?approval=${r.id}`, "security-events.csv", { query: r.query, range: { start: r.from_ts, end: r.to_ts } }), ["own-exports"]);
  const open = mine.data?.filter((r) => r.status === "waiting" || r.status === "approved") ?? [];
  if (!isAsked && open.length === 0) return null;
  return (
    <Panel title="Exports with an approval">
      <ErrorNote error={get.error} />
      {open.map((r) => <p key={r.id}>{counted(r.records, "event")}: {r.reason} {r.status === "approved" ? <button type="button" disabled={get.isPending} onClick={() => get.mutate(r)}>Get the file</button> : <Status kind="warn">Waits for a second person</Status>}</p>)}
      {isAsked && <SpecForm submit="Ask for this export" keys={["own-exports"]} fields={[{ name: "reason", label: "What you need the file for", required: true }]} save={(v) => api.post("/logs/export/requests", { ...v, query: { query, range } })} />}
    </Panel>
  );
}

export default function Logs() {
  const [params, setParams] = useSearchParams();
  const query = params.get("q") ?? "";
  const start = params.get("start");
  const end = params.get("end");
  const [initial] = useState(() => presetRange("last_24h"));
  const [preset, setPreset] = useState<Preset>(start && end ? "custom" : "last_24h");
  const range = start && end && !Number.isNaN(Date.parse(start)) && !Number.isNaN(Date.parse(end))
    ? { start, end } : initial;
  const [draft, setDraft] = useState(query);
  const [seen, setSeen] = useState(query);
  if (seen !== query) {
    // The address changed, for example through the back button or a link.
    setSeen(query);
    setDraft(query);
  }
  const page = Math.max(1, Number(params.get("page")) || 1);
  const go = (next: { q?: string; range?: TimeRange; page?: number }) => {
    const target = next.range ?? range;
    const values = new URLSearchParams({ q: next.q ?? query, start: target.start, end: target.end });
    if (next.page && next.page > 1) values.set("page", String(next.page));
    setParams(values);
  };
  const add = (term: string) => go({ q: `${query} ${term}`.trim() });

  const body = { range, query, page, page_size: 50 };
  const logs = useQuery({
    queryKey: ["logs", body],
    queryFn: () => api.post<LogPage>("/logs/search", body),
    placeholderData: keepPreviousData,
  });
  const exporting = useMutation({ mutationFn: () => download("/logs/export", "security-events.csv", { range, query }) });
  const data = logs.data;
  return (
    <>
      <header className="page-head">
        <h1>Logs</h1>
        <button type="button" disabled={exporting.isPending || !data?.total} onClick={() => exporting.mutate()}>
          {exporting.isPending ? "Exporting" : "Export CSV"}
        </button>
      </header>
      <form className="search" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        if (preset === "custom" || preset === "last_90d") go({ q: draft.trim() });
        else go({ q: draft.trim(), range: presetRange(preset) }); // include events that arrived since
      }}>
        <input type="search" className="query" aria-label="Search" spellCheck={false} autoCapitalize="off" maxLength={2000}
          placeholder="action:logon outcome:failure src_ip:203.0.113.0/24" value={draft}
          onChange={(e) => setDraft(e.target.value)} />
        <button type="submit" className="primary">Search</button>
      </form>
      <RangePicker preset={preset} range={range}
        onPreset={(value) => {
          setPreset(value);
          go({ range: presetRange(value) });
        }}
        onRange={(value) => {
          setPreset("custom");
          go({ range: value });
        }} />
      <Help />
      <ErrorNote error={logs.error ?? exporting.error} retry={() => void logs.refetch()} />
      <ExportRequests query={query} range={range} isAsked={exporting.error instanceof ApiError && exporting.error.code === "approval_required"} />
      {logs.isPending && <Loading height={300} />}
      {data && !logs.isError && (
        <>
          <Panel>
            <Histogram data={data.histogram} onSelect={(value) => {
              setPreset("custom");
              go({ range: value });
            }} />
          </Panel>
          <div className="with-side" aria-busy={logs.isPlaceholderData}>
            <div className="stack">
              <section className="panel flush">
                {data.rows.length === 0
                  ? <Empty>No events match. Try a longer period or fewer terms.</Empty>
                  : <EventTable rows={data.rows} onFilter={add} />}
              </section>
              {data.total > 0 && (
                <div className="pager">
                  <span>
                    {counted(data.total, "event")}. Page {data.page} of {formatNumber(data.last_page)}. {" "}
                    {formatNumber(data.rows_read)} rows read in {formatNumber(Math.round(data.elapsed_ms))} ms
                  </span>
                  <div className="actions">
                    <button type="button" disabled={page <= 1} onClick={() => go({ page: page - 1 })}>Previous</button>
                    <button type="button" disabled={page >= data.last_page} onClick={() => go({ page: page + 1 })}>Next</button>
                  </div>
                </div>
              )}
            </div>
            <div className="stack"><FieldCounts query={query} range={range} onSelect={add} /></div>
          </div>
        </>
      )}
    </>
  );
}
