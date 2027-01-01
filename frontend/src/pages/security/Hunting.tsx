import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { api, download } from "../../api";
import { RangePicker } from "../../components/FilterBar";
import { EventTable } from "../../components/LogTable";
import { SeverityMark, Techniques } from "../../components/security";
import { AnalysisView, LinkGraph, Rows, Score, type GraphNode } from "../../components/soc";
import { Empty, ErrorNote, Field, Loading, Panel, Tabs } from "../../components/ui";
import { counted, formatMoment, formatNumber, presetRange } from "../../format";
import { fieldQuery, logLink, quote, type LogField, type LogPage, type Severity } from "../../security";
import type { Cluster } from "../../ops";
import { useCan } from "../../session";
import { Join } from "../governance/Notebooks";
import { buildQuery, type Analysis, type SavedSearch, type Template, type Term } from "../../soc";
import type { Preset, TimeRange } from "../../types";
import { LongSearches } from "./LongSearch";

type View = "events" | "timeline" | "connections" | "windows" | "statistics" | "clusters" | "subject" | "report" | "join";
const VIEWS: { value: View; label: string }[] = [
  { value: "events", label: "Events" }, { value: "timeline", label: "Timeline" },
  { value: "connections", label: "Connections" }, { value: "windows", label: "Busiest periods" },
  { value: "statistics", label: "Rare and common" }, { value: "clusters", label: "Similar events" },
  { value: "subject", label: "One subject" }, { value: "report", label: "Text of a report" }, { value: "join", label: "Two searches" },
];
interface Hunt {
  query: string;
  range: TimeRange;
}

function useFields(): string[] {
  const fields = useQuery({ queryKey: ["log-fields"], queryFn: () => api.get<LogField[]>("/logs/fields"), staleTime: Infinity });
  return (fields.data ?? []).filter((f) => f.groupable).map((f) => f.name);
}

/** Rows of field, comparison and value. The result is ordinary search text that can be edited. */
export function Builder({ fields, onUse }: { fields: string[]; onUse: (query: string) => void }) {
  const [terms, setTerms] = useState<Term[]>([{ field: "action", how: "is", value: "" }]);
  const set = (index: number, change: Partial<Term>) => setTerms(terms.map((t, i) => (i === index ? { ...t, ...change } : t)));
  const query = buildQuery(terms, quote);
  return (
    <details className="sql">
      <summary>Build a search</summary>
      <form className="help" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        onUse(query);
      }}>
        {terms.map((term, i) => (
          <div className="search" key={i}>
            <select aria-label={`Field ${i + 1}`} value={term.field} onChange={(e) => set(i, { field: e.target.value })}>
              {[...new Set([...fields, "message", "command_line", "url", term.field])].map((f) => <option key={f}>{f}</option>)}
            </select>
            <select aria-label={`Comparison ${i + 1}`} value={term.how} onChange={(e) => set(i, { how: e.target.value as Term["how"] })}>
              <option value="is">is</option>
              <option value="not">is not</option>
              <option value="contains">contains</option>
              <option value="starts">starts with</option>
            </select>
            <input aria-label={`Value ${i + 1}`} className="grow" placeholder="Several values with a comma between them" value={term.value} onChange={(e) => set(i, { value: e.target.value })} />
            <button type="button" className="link" disabled={terms.length === 1} onClick={() => setTerms(terms.filter((_, j) => j !== i))}>Remove</button>
          </div>
        ))}
        <p><code>{query || "Everything"}</code></p>
        <div className="actions">
          <button type="button" onClick={() => setTerms([...terms, { field: "user", how: "is", value: "" }])}>Add a condition</button>
          <button type="submit" className="primary" disabled={!query}>Use this search</button>
        </div>
      </form>
    </details>
  );
}

function Events({ hunt, onAdd }: { hunt: Hunt; onAdd: (term: string) => void }) {
  const [page, setPage] = useState(1);
  const body = { ...hunt, page, page_size: 50 };
  const logs = useQuery({ queryKey: ["logs", body], queryFn: () => api.post<LogPage>("/logs/search", body), placeholderData: keepPreviousData });
  const exporting = useMutation({ mutationFn: () => download("/logs/export", "hunt.csv", hunt) });
  const data = logs.data;
  return (
    <>
      <ErrorNote error={logs.error ?? exporting.error} />
      {logs.isPending && <Loading height={240} />}
      {data && (
        <section className="panel flush" aria-busy={logs.isPlaceholderData}>
          {data.rows.length === 0 ? <Empty>No events match.</Empty> : <EventTable rows={data.rows} onFilter={onAdd} />}
          <div className="pager">
            <span>{counted(data.total, "event")}. {formatNumber(data.rows_read)} rows read in {formatNumber(Math.round(data.elapsed_ms))} ms</span>
            <div className="actions">
              <button type="button" disabled={!data.total || exporting.isPending} onClick={() => exporting.mutate()}>Export CSV</button>
              <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
              <button type="button" disabled={page >= data.last_page} onClick={() => setPage(page + 1)}>Next</button>
            </div>
          </div>
        </section>
      )}
    </>
  );
}

interface Moment {
  event_id: string;
  timestamp: string;
  source_name: string;
  severity: Severity;
  message: string;
}
function Timeline({ hunt }: { hunt: Hunt }) {
  const line = useQuery({ queryKey: ["hunt-timeline", hunt], queryFn: () => api.post<Moment[]>("/hunts/timeline", hunt) });
  if (line.isPending) return <Loading height={240} />;
  if (line.isError) return <ErrorNote error={line.error} />;
  if (line.data.length === 0) return <Empty>No events match.</Empty>;
  return (
    <Panel title="In the order in which it happened" className="flush">
      <ol className="timeline">
        {line.data.map((m) => (
          <li key={m.event_id}>
            <span className="when">{formatMoment(m.timestamp)}</span>
            <span><Link to={logLink(`event_id:${m.event_id}`, hunt.range)}>{m.message}</Link><span className="sub">{m.source_name}</span></span>
            <SeverityMark severity={m.severity} short />
          </li>
        ))}
      </ol>
      {line.data.length >= 300 && <p className="hint inset-bottom">The first {line.data.length} events. Narrow the search to see the rest.</p>}
    </Panel>
  );
}

const COLUMNS: Record<string, { title: string; field: string }> = {
  address: { title: "Addresses", field: "src_ip" }, user: { title: "Users", field: "user" },
  host: { title: "Hosts", field: "host" }, process: { title: "Programs", field: "process" },
  domain: { title: "Domains", field: "domain" },
};
interface Correlation {
  nodes: { kind: string; name: string; events: number }[];
  edges: { from: { kind: string; name: string }; to: { kind: string; name: string }; events: number }[];
  is_complete: boolean;
}
function Connections({ hunt }: { hunt: Hunt }) {
  const found = useQuery({ queryKey: ["hunt-graph", hunt], queryFn: () => api.post<Correlation>("/hunts/correlate", hunt) });
  if (found.isPending) return <Loading height={240} />;
  if (found.isError) return <ErrorNote error={found.error} />;
  if (found.data.nodes.length === 0) return <Empty>No events match, or they name no address, user or host.</Empty>;
  const node = (n: Correlation["nodes"][number]): GraphNode => ({
    id: `${n.kind}:${n.name}`, label: n.name, kind: n.kind, weight: n.events,
    to: logLink(`${hunt.query} ${fieldQuery(COLUMNS[n.kind]?.field ?? "host", n.name)}`.trim(), hunt.range),
  });
  const kinds = [...new Set(found.data.nodes.map((n) => n.kind))].sort((a, b) => Object.keys(COLUMNS).indexOf(a) - Object.keys(COLUMNS).indexOf(b));
  return (
    <Panel title="What appears together in the same events">
      <LinkGraph label="Links between addresses, users and hosts"
        columns={kinds.map((kind) => ({ title: COLUMNS[kind]?.title ?? kind, nodes: found.data.nodes.filter((n) => n.kind === kind).slice(0, 18).map(node) }))}
        links={found.data.edges.map((e) => ({
          from: `${e.from.kind}:${e.from.name}`, to: `${e.to.kind}:${e.to.name}`, weight: e.events,
          text: `${e.from.name} and ${e.to.name}: ${counted(e.events, "event")}`,
        }))} />
      {!found.data.is_complete && <p className="hint">Only the strongest links are drawn. Narrow the search to see others.</p>}
      <details className="sql">
        <summary>The same links as a list</summary>
        <Rows head={["From", "To", "Events"]} numeric={[2]} empty="No links"
          rows={found.data.edges.map((e) => ({ key: `${e.from.name}>${e.to.name}${e.to.kind}`, cells: [e.from.name, e.to.name, e.events] }))} />
      </details>
    </Panel>
  );
}

function FieldPick({ label, value, fields, onChange }: { label: string; value: string; fields: string[]; onChange: (v: string) => void }) {
  return (
    <Field label={label}>
      {(id) => (
        <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
          {[...new Set([value, ...fields])].map((f) => <option key={f}>{f}</option>)}
        </select>
      )}
    </Field>
  );
}

function Windows({ hunt, fields }: { hunt: Hunt; fields: string[] }) {
  const [form, setForm] = useState({ group: "src_ip", minutes: 10, metric: "count", of: "user", threshold: 10 });
  const body = { ...hunt, ...form, of: form.metric === "distinct" ? form.of : "" };
  const run = useQuery({
    queryKey: ["hunt-windows", body], placeholderData: keepPreviousData,
    queryFn: () => api.post<{ value: string; most: number; starts: string; minutes: number }[]>("/hunts/windows", body),
  });
  return (
    <Panel title="The busiest rolling period of each value">
      <div className="form-row">
        <FieldPick label="For each" value={form.group} fields={fields} onChange={(group) => setForm({ ...form, group })} />
        <Field label="Count">
          {(id) => (
            <select id={id} value={form.metric} onChange={(e) => setForm({ ...form, metric: e.target.value })}>
              <option value="count">Events</option>
              <option value="distinct">Different values of</option>
            </select>
          )}
        </Field>
        {form.metric === "distinct" && <FieldPick label="Field" value={form.of} fields={fields} onChange={(of) => setForm({ ...form, of })} />}
        <Field label="Within, minutes">{(id) => <input id={id} type="number" min={1} max={1440} value={form.minutes} onChange={(e) => setForm({ ...form, minutes: Math.max(1, Number(e.target.value)) })} />}</Field>
        <Field label="At least">{(id) => <input id={id} type="number" min={1} value={form.threshold} onChange={(e) => setForm({ ...form, threshold: Math.max(1, Number(e.target.value)) })} />}</Field>
      </div>
      <ErrorNote error={run.error} />
      {run.data && (
        <Rows head={[form.group, form.metric === "count" ? "Events" : "Different values", "From (UTC)"]} numeric={[1]} empty="No period reaches this number."
          rows={run.data.map((w) => ({
            key: w.value,
            cells: [
              <Link key="v" to={logLink(`${hunt.query} ${fieldQuery(form.group, w.value)}`.trim(), {
                start: w.starts, end: new Date(Date.parse(w.starts) + w.minutes * 60_000).toISOString(),
              })}>{w.value}</Link>, w.most, formatMoment(w.starts),
            ],
          }))} />
      )}
    </Panel>
  );
}

interface Stat {
  k: string;
  n: number;
  hosts: number;
  users: number;
  first: string;
  last: string;
}
function Statistics({ hunt, fields }: { hunt: Hunt; fields: string[] }) {
  const [group, setGroup] = useState("process");
  const run = useQuery({
    queryKey: ["hunt-statistics", hunt, group], placeholderData: keepPreviousData,
    queryFn: () => api.post<{ values: number; median: number; often: Stat[]; rare: Stat[] }>("/hunts/statistics", { ...hunt, group }),
  });
  const table = (rows: Stat[]) => (
    <Rows head={[group, "Events", "Hosts", "First seen (UTC)"]} numeric={[1, 2]} empty="No events have this field."
      rows={rows.map((s) => ({ key: s.k, cells: [<Link key="k" to={logLink(`${hunt.query} ${fieldQuery(group, s.k)}`.trim(), hunt.range)}>{s.k}</Link>, s.n, s.hosts, formatMoment(s.first)] }))} />
  );
  return (
    <>
      <Panel>
        <div className="form-row"><FieldPick label="Compare the values of" value={group} fields={fields} onChange={setGroup} /></div>
        {run.data && <p>{counted(run.data.values, "value")}. Half of them have {formatNumber(run.data.median)} events or fewer.</p>}
        <ErrorNote error={run.error} />
      </Panel>
      {run.data && (
        <div className="columns">
          <Panel title="Seldom" className="flush">{table(run.data.rare)}</Panel>
          <Panel title="Most often" className="flush">{table(run.data.often)}</Panel>
        </div>
      )}
    </>
  );
}

/** Events whose text follows the same pattern are one group. Unusual groups come first. */
function Clusters({ hunt }: { hunt: Hunt }) {
  const result = useQuery({
    queryKey: ["hunt-clusters", hunt],
    queryFn: () => api.post<{ clusters: Cluster[]; events: number; patterns: number; is_complete: boolean }>("/hunts/clusters", hunt),
    placeholderData: keepPreviousData,
  });
  return (
    <Panel title="Similar events" className="flush">
      {result.data && <p className="hint inset">{counted(result.data.events, "event")} with {counted(result.data.patterns, "pattern")}. The score tells how unusual a group is, and not that it is bad.</p>}
      <ErrorNote error={result.error} />
      {result.isPending && <Loading />}
      {result.data && <Rows head={["Score", "Pattern", "Why", "Events", "Computers", "Accounts"]} numeric={[3, 4, 5]} empty="No events match."
        rows={result.data.clusters.map((c, i) => ({ key: String(i), cells: [
          <Score key="s" value={c.score} />, <Link key="t" className="wrap-text" to={logLink(c.query, hunt.range)} title={c.examples.join("\n")}>{c.title}</Link>,
          <span key="w" className="wrap-text">{c.reasons.join("; ") || "Usual"}</span>, c.events, c.host_count, c.user_count] }))} />}
    </Panel>
  );
}

const KINDS: Record<string, string> = { ip: "Addresses", domain: "Domains", url: "Web addresses", hash: "File hashes", email: "Mail addresses", cve: "Vulnerabilities" };
/** Finds the indicators in a pasted report. Nothing is stored until somebody uses them. */
function FromReport() {
  const [text, setText] = useState("");
  const run = useMutation({ mutationFn: () => api.post<Record<string, string[]>>("/hunts/extract", { text }) });
  const groups = Object.entries(run.data ?? {}).filter(([, values]) => values.length > 0);
  return (
    <Panel title="Indicators in a text">
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        run.mutate();
      }}>
        <Field label="Text" hint="A report, a mail or a list. Values such as hxxp://bad[.]example are read too.">
          {(id) => <textarea id={id} className="text" rows={8} required maxLength={200000} value={text} onChange={(e) => setText(e.target.value)} />}
        </Field>
        <ErrorNote error={run.error} />
        <button type="submit" className="primary" disabled={run.isPending}>Find indicators</button>
      </form>
      {run.data && groups.length === 0 && <Empty>The text names no addresses, domains or hashes.</Empty>}
      {groups.map(([kind, values]) => (
        <section key={kind} className="stack">
          <h3>{KINDS[kind] ?? kind}</h3>
          <ul className="picks">
            {values.map((v) => <li key={v}><Link to={logLink(quote(v), presetRange("last_30d"))}><code>{v}</code></Link></li>)}
          </ul>
        </section>
      ))}
      {groups.length > 0 && <p className="hint">Each value opens a search in the events of 30 days. Add them under Threat intelligence to get an alert next time.</p>}
    </Panel>
  );
}

function Subject() {
  const [params] = useSearchParams();
  const [kind, setKind] = useState(params.get("kind") ?? "address");
  const [value, setValue] = useState(params.get("value") ?? "");
  const [days, setDays] = useState(7);
  const canAsk = useCan("assistant:use");
  const run = useMutation({ mutationFn: () => api.post<Analysis>("/hunts/analyze", { kind, value, days }) });
  if (!canAsk) return <Empty>Your role cannot use the assistant.</Empty>;
  return (
    <Panel title="What is known about one subject">
      <form className="search" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        run.mutate();
      }}>
        <select aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="address">Address</option>
          <option value="user">Account</option>
          <option value="host">Computer</option>
          <option value="indicator">Indicator</option>
        </select>
        <input className="grow" aria-label="Name or value" required spellCheck={false} value={value} onChange={(e) => setValue(e.target.value)} />
        <select aria-label="Period" value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[1, 7, 30, 90].map((d) => <option key={d} value={d}>{counted(d, "day")}</option>)}
        </select>
        <button type="submit" className="primary" disabled={run.isPending}>{run.isPending ? "Analyzing" : "Analyze"}</button>
      </form>
      <ErrorNote error={run.error} />
      {run.data && <AnalysisView analysis={run.data} />}
    </Panel>
  );
}

function Library({ hunt, onUse }: { hunt: Hunt; onUse: (query: string) => void }) {
  const client = useQueryClient();
  const [tab, setTab] = useState<"templates" | "saved" | "history">("templates");
  const [name, setName] = useState("");
  const [shared, setShared] = useState(false);
  const templates = useQuery({ queryKey: ["hunt-templates"], queryFn: () => api.get<Template[]>("/hunts/templates"), staleTime: Infinity });
  const saved = useQuery({ queryKey: ["hunt-saved"], queryFn: () => api.get<SavedSearch[]>("/hunts/saved") });
  const history = useQuery({ queryKey: ["hunt-history"], queryFn: () => api.get<{ query: string; ran_at: string; matches: number }[]>("/hunts/history"), enabled: tab === "history" });
  const reload = () => void client.invalidateQueries({ queryKey: ["hunt-saved"] });
  const save = useMutation({
    mutationFn: () => api.post("/hunts/saved", { name, query: hunt.query, is_shared: shared }),
    onSuccess: () => {
      setName("");
      reload();
    },
  });
  const remove = useMutation({ mutationFn: (id: string) => api.delete(`/hunts/saved/${id}`), onSuccess: reload });
  const groups = [...new Set((templates.data ?? []).map((t) => t.group))];
  return (
    <Panel title="Searches">
      <Tabs label="Searches" value={tab} onChange={setTab} options={[
        { value: "templates", label: "Templates" }, { value: "saved", label: "Saved" }, { value: "history", label: "Recent" },
      ]} />
      {tab === "templates" && groups.map((group) => (
        <div key={group}>
          <h3>{group}</h3>
          <ul className="picks">
            {templates.data?.filter((t) => t.group === group).map((t) => (
              <li key={t.title}>
                <button type="button" className="link" onClick={() => onUse(t.query)}>{t.title}</button>
                <span className="sub">{t.question} {t.mitre.length > 0 && <Techniques ids={t.mitre} />}</span>
              </li>
            ))}
          </ul>
        </div>
      ))}
      {tab === "saved" && (
        <>
          <form onSubmit={(event: FormEvent) => {
            event.preventDefault();
            save.mutate();
          }}>
            <Field label="Save the current search as">{(id) => <input id={id} required minLength={2} maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
            <label className="check"><input type="checkbox" checked={shared} onChange={(e) => setShared(e.target.checked)} />Share with everyone here</label>
            <ErrorNote error={save.error ?? remove.error} />
            <button type="submit" disabled={!hunt.query || save.isPending}>Save</button>
          </form>
          <ul className="picks">
            {saved.data?.map((s) => (
              <li key={s.id}>
                <button type="button" className="link" onClick={() => onUse(s.query)}>{s.name}</button>
                <span className="sub">{s.is_shared ? `Shared by ${s.owner}. ` : ""}<button type="button" className="link" onClick={() => remove.mutate(s.id)}>Delete</button></span>
              </li>
            ))}
          </ul>
        </>
      )}
      {tab === "history" && (
        <ul className="picks">
          {history.data?.length === 0 && <Empty>Your searches will be listed here.</Empty>}
          {history.data?.map((h) => (
            <li key={h.ran_at + h.query}>
              <button type="button" className="link" onClick={() => onUse(h.query)}><code>{h.query || "Everything"}</code></button>
              <span className="sub">{formatMoment(h.ran_at)}</span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

export default function Hunting() {
  const [params, setParams] = useSearchParams();
  const client = useQueryClient();
  const fields = useFields();
  const asked = params.get("view") as View | null;
  const [view, setView] = useState<View>(asked && VIEWS.some((v) => v.value === asked) ? asked : "events");
  const [preset, setPreset] = useState<Preset>("last_24h");
  const [hunt, setHunt] = useState<Hunt>(() => ({ query: params.get("q") ?? "", range: presetRange("last_24h") }));
  const [draft, setDraft] = useState(hunt.query);
  const run = (query: string, range = preset === "custom" ? hunt.range : presetRange(preset)) => {
    const next = { query: query.trim(), range };
    setDraft(next.query);
    setHunt(next);
    setParams({ q: next.query, view }, { replace: true });
    if (next.query) {
      void api.post("/hunts/history", next).then(() => client.invalidateQueries({ queryKey: ["hunt-history"] })).catch(() => undefined);
    }
  };
  const key = JSON.stringify(hunt);
  return (
    <>
      <header className="page-head"><h1>Hunting</h1></header>
      <form className="search" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        run(draft);
      }}>
        <input type="search" className="query" aria-label="Search" spellCheck={false} autoCapitalize="off" maxLength={2000}
          placeholder="process:powershell.exe command_line:*-enc*" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <button type="submit" className="primary">Search</button>
      </form>
      {draft.includes("...") && <p className="note note-warn">Replace the three dots with a value, then search.</p>}
      <RangePicker preset={preset} range={hunt.range}
        onPreset={(value) => {
          setPreset(value);
          setHunt({ ...hunt, range: presetRange(value) });
        }}
        onRange={(range) => {
          setPreset("custom");
          setHunt({ ...hunt, range });
        }} />
      <Builder fields={fields} onUse={(query) => run(query)} />
      <Tabs label="View" value={view} options={VIEWS} onChange={setView} />
      <div className="with-side">
        <div className="stack">
          {view === "events" && <Events key={key} hunt={hunt} onAdd={(term) => run(`${hunt.query} ${term}`)} />}
          {view === "timeline" && <Timeline hunt={hunt} />}
          {view === "connections" && <Connections hunt={hunt} />}
          {view === "windows" && <Windows hunt={hunt} fields={fields} />}
          {view === "statistics" && <Statistics hunt={hunt} fields={fields} />}
          {view === "clusters" && <Clusters hunt={hunt} />}
          {view === "subject" && <Subject />}
          {view === "report" && <FromReport />}
          {view === "join" && <Join range={hunt.range} />}
        </div>
        <Library hunt={hunt} onUse={(query) => (query.includes("...") ? setDraft(query) : run(query))} />
      </div>
      <LongSearches query={hunt.query} range={hunt.range} />
    </>
  );
}

