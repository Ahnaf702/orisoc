import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { api } from "../../api";
import { TrendChart } from "../../components/charts";
import { LogLink } from "../../components/security";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../../components/ui";
import { counted, formatDateTime, formatMoment, formatNumber } from "../../format";
import {
  KNOWS, PROBLEMS, STATES, SUPPORT, VERIFIED,
  type Catalog, type CatalogEntry, type Credential, type EntryDetail, type Instance, type IntegrationOverview,
  type Normalizer, type Problem, type Support,
} from "../../ops";
import { ago, fieldQuery, type SourceInput } from "../../security";
import { useCan } from "../../session";
import type { InputInfo, InputKind } from "../../soc";
import { Outside } from "../governance/Outside";
import { InputDialog, type InputStart } from "./Inputs";
import { NEW_SOURCE, SourceDialog } from "./Sources";

type View = "health" | "catalog" | "problems" | "credentials" | "formats" | "outside";
const VIEWS: { value: View; label: string }[] = [
  { value: "health", label: "Health" }, { value: "catalog", label: "Catalog" }, { value: "problems", label: "Problems" },
  { value: "credentials", label: "Credentials" }, { value: "formats", label: "Normalizers" }, { value: "outside", label: "Desks and computers" },
];
const delay = (seconds: number | null) => seconds === null ? "" : seconds < 90 ? `${formatNumber(Math.round(seconds))} s` : `${formatNumber(Math.round(seconds / 60))} min`;

export function SupportMark({ status }: { status: Support }) {
  return <Status kind={SUPPORT[status].kind}>{SUPPORT[status].label}</Status>;
}

// --- health ---------------------------------------------------------------------------------

function Health({ onProblems }: { onProblems: (name: string) => void }) {
  const overview = useQuery({ queryKey: ["integrations", "overview"], queryFn: () => api.get<IntegrationOverview>("/integrations/overview"), refetchInterval: 15_000 });
  const list = useQuery({ queryKey: ["integrations"], queryFn: () => api.get<Instance[]>("/integrations"), refetchInterval: 15_000 });
  const [open, setOpen] = useState<InputInfo | null>(null);
  const inputs = useQuery({ queryKey: ["inputs"], queryFn: () => api.get<InputInfo[]>("/inputs") });
  const kinds = useQuery({ queryKey: ["inputs", "catalog"], queryFn: () => api.get<InputKind[]>("/inputs/catalog"), staleTime: Infinity });
  const o = overview.data;
  const problems = o ? Object.entries(o.problems_24h).filter(([, n]) => n > 0) : [];
  const figures: [string, string, string?][] = o ? [
    ["Set up", formatNumber(o.total)],
    ["Working", formatNumber(o.states.active)],
    ["Not working", formatNumber(o.states.failed + o.states.silent), `${o.states.failed} failed, ${o.states.silent} silent`],
    ["Not in use", formatNumber(o.states.off + o.states.waiting), `${o.states.off} off, ${o.states.waiting} without data yet`],
    ["Events a second", formatNumber(o.events_per_second), `${formatNumber(o.events_24h)} in 24 hours`],
    ["Not understood", formatNumber(o.unparsed_24h), `in 24 hours, and ${formatNumber(o.partial_hour)} only partly in the last hour`],
  ] : [];
  return (
    <>
      <ErrorNote error={overview.error ?? list.error} retry={() => void list.refetch()} />
      <section className="panel kpis" aria-label="All integrations">
        {!o && <Loading />}
        {figures.map(([label, value, note]) => (
          <div className="kpi" key={label}>
            <p className="kpi-label">{label}</p>
            <p className="kpi-value">{value}</p>
            {note && <p className="delta">{note}</p>}
          </div>
        ))}
      </section>
      <div className="lead">
        <Panel title="Events in 24 hours">
          {o && o.hours.length > 1 ? (
            <TrendChart scope="integration-events" label="Events" unit="count" interval="hour" height={180} buckets={o.hours.map((h) => h.hour)}
              series={[{ name: "Received", values: o.hours.map((h) => h.events) }, { name: "Not understood", values: o.hours.map((h) => h.unparsed) }]} />
          ) : <Empty>There is not enough data yet.</Empty>}
        </Panel>
        <Panel title="Problems in 24 hours">
          {problems.length === 0 && <p>None.</p>}
          <dl className="now">
            {problems.map(([kind, n]) => <div key={kind}><dt>{PROBLEMS[kind] ?? kind}</dt><dd>{formatNumber(n)}</dd></div>)}
          </dl>
          {o && o.slowest_delay_seconds !== null && <p className="hint">The slowest source is {delay(o.slowest_delay_seconds)} behind its events.</p>}
        </Panel>
      </div>
      <Panel title="Integrations" className="flush">
        {list.isPending && <Loading height={200} />}
        {list.data?.length === 0 && <Empty>Nothing is connected yet. Choose a product in the catalog.</Empty>}
        {list.data && list.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Product</th><th>How it connects</th><th>State</th><th className="num">Events, 24 h</th><th className="num">Per second</th><th className="num">Not understood</th><th className="num">Delay</th><th>Last success</th><th /></tr></thead>
              <tbody>
                {list.data.map((i) => {
                  const input = i.kind === "input" ? inputs.data?.find((x) => x.id === i.id) : undefined;
                  return (
                    <tr key={i.id}>
                      <td>{input ? <button type="button" className="link" onClick={() => setOpen(input)}>{i.name}</button> : i.kind === "source" ? <Link to="/sources">{i.name}</Link> : i.name}</td>
                      <td>{i.product || <span className="quiet-text">Not said</span>}</td>
                      <td>{i.way_title}</td>
                      <td>
                        <Status kind={i.health === "warning" && i.state === "active" ? "warn" : STATES[i.state].kind}>{i.health === "warning" && i.state === "active" ? "Partly understood" : STATES[i.state].label}</Status>
                        {i.error && <span className="sub wrap-text">{PROBLEMS[i.error_kind] ?? "Problem"}: {i.error}</span>}
                      </td>
                      <td className="num">{i.events_24h ? <LogLink query={fieldQuery("source_name", i.name)}>{formatNumber(i.events_24h)}</LogLink> : 0}</td>
                      <td className="num">{formatNumber(i.events_per_second)}</td>
                      <td className="num">{i.unparsed_24h ? <LogLink query={`${fieldQuery("source_name", i.name)} parse_status:failed`}>{formatNumber(i.unparsed_24h)}</LogLink> : 0}</td>
                      <td className="num">{delay(i.delay_seconds)}</td>
                      <td>{ago(i.last_success)}</td>
                      <td>{i.kind === "input" && <button type="button" className="link" onClick={() => onProblems(i.name)}>Problems</button>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {open && kinds.data && <InputDialog input={open} catalog={kinds.data} onClose={() => setOpen(null)} />}
    </>
  );
}

function Problems({ subject, onSubject }: { subject: string; onSubject: (name: string) => void }) {
  const list = useQuery({ queryKey: ["integrations", "problems", subject], queryFn: () => api.get<Problem[]>(`/integrations/problems?subject=${encodeURIComponent(subject)}`), refetchInterval: 15_000 });
  return (
    <Panel title={subject ? `Problems of ${subject}` : "Problems"} className="flush" actions={subject && <button type="button" onClick={() => onSubject("")}>Show all</button>}>
      <p className="hint inset">What went wrong while collecting, for 30 days. The same problem within an hour is one line.</p>
      <ErrorNote error={list.error} />
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Last time (UTC)", "Integration", "Kind", "What happened", "Times"]} numeric={[4]} empty="No problems."
        rows={list.data.map((p, i) => ({ key: String(i), cells: [formatMoment(p.ts), p.subject, PROBLEMS[p.kind] ?? p.kind, <span key="m" className="wrap-text">{p.message}</span>, p.repeated] }))} />}
    </Panel>
  );
}

// --- catalog --------------------------------------------------------------------------------

/** Connects a product: with a preset, with an input, or with a log source. */
function Connect({ detail, onClose }: { detail: EntryDetail; onClose: () => void }) {
  const { entry, preset } = detail;
  const canSource = useCan("sources:write");
  const canInput = useCan("tenants:manage");
  const kinds = useQuery({ queryKey: ["inputs", "catalog"], queryFn: () => api.get<InputKind[]>("/inputs/catalog"), staleTime: Infinity });
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [credential, setCredential] = useState("");
  const [secret, setSecret] = useState("");
  const [start, setStart] = useState<InputStart | null>(null);
  const [source, setSource] = useState<SourceInput | null>(null);
  const client = useQueryClient();
  const name = `${entry.vendor} ${entry.product}`.slice(0, 80);
  const parser = entry.normalizers[0] ?? "auto";
  const fill = useMutation({
    mutationFn: async () => {
      if (secret) {
        await api.put(`/credentials/${encodeURIComponent(credential)}`, { value: secret, description: name });
        void client.invalidateQueries({ queryKey: ["credentials"] });
      }
      return api.post<{ kind: string; settings: Record<string, unknown> }>(`/integrations/presets/${preset?.id ?? ""}/settings`, { answers, credential });
    },
    onSuccess: (filled) => setStart({ name, integration: entry.id, ...filled }),
  });
  if (start && kinds.data) return <InputDialog input={null} start={start} catalog={kinds.data} onClose={onClose} />;
  if (source) return <SourceDialog source={null} draft={source} onClose={onClose} />;
  const direct = detail.ways.filter((w) => !(w.way === "rest" && preset));
  return (
    <Dialog side title={name} onClose={onClose}>
      <p><SupportMark status={entry.status} /> <span className="quiet-text">{KNOWS[entry.support]}. {VERIFIED[entry.verified]}</span></p>
      {entry.note && <p>{entry.note}</p>}
      {entry.support === "planned" && <p className="note note-warn">This does not work yet.</p>}
      {detail.configured.length > 0 && <p className="note">Connected as {detail.configured.map((c) => c.name).join(", ")}.</p>}
      {preset && canInput && (
        <form onSubmit={(event: FormEvent) => {
          event.preventDefault();
          fill.mutate();
        }}>
          <h3>{preset.title}</h3>
          <p className="hint">{preset.needs}. <a href={preset.docs} target="_blank" rel="noreferrer">Documentation of the vendor</a></p>
          {Object.entries(preset.ask).map(([key, label]) => (
            <Field key={key} label={label}>{(id) => <input id={id} required maxLength={500} spellCheck={false} value={answers[key] ?? ""} onChange={(e) => setAnswers({ ...answers, [key]: e.target.value })} />}</Field>
          ))}
          {preset.secret && (
            <div className="form-row">
              <Field label="Name of the credential" hint="A new one, or one that is stored already">{(id) => <input id={id} required maxLength={100} pattern="[A-Za-z0-9][A-Za-z0-9_.\-]*" spellCheck={false} value={credential} onChange={(e) => setCredential(e.target.value)} />}</Field>
              <Field label={preset.secret} hint="Encrypted, and never shown again. Leave it empty for a stored one.">{(id) => <input id={id} type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} />}</Field>
            </div>
          )}
          <ErrorNote error={fill.error} />
          <button type="submit" className="primary" disabled={fill.isPending || !kinds.data}>Continue to the settings</button>
        </form>
      )}
      {direct.length > 0 && entry.support !== "planned" && (
        <section className="stack">
          <h3>{preset ? "Other ways" : "Ways to connect"}</h3>
          <ul className="picks">
            {direct.map((w) => (
              <li key={w.way}>
                {w.title}{" "}
                {w.input && canInput && kinds.data && (
                  <button type="button" className="link" onClick={() => setStart({ name, integration: entry.id, kind: w.input, settings: parser === "auto" ? {} : { parser } })}>Set up</button>
                )}
                {!w.input && canSource && ["syslog", "https", "webhook", "wec"].includes(w.way) && (
                  <button type="button" className="link" onClick={() => setSource({ ...NEW_SOURCE, name, integration: entry.id, parser, transport: w.way === "syslog" ? "syslog" : "http" })}>Set up</button>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
      {!canInput && !canSource && <p className="hint">An administrator can connect this product.</p>}
      {detail.normalizers.map((n) => <NormalizerView key={n.name} normalizer={n} />)}
    </Dialog>
  );
}

function CatalogView() {
  const [search, setSearch] = useState("");
  const [filters, setFilters] = useState({ category: "", way: "", status: "" });
  const [most, setMost] = useState(60);
  const [open, setOpen] = useState("");
  const catalog = useQuery({ queryKey: ["integrations", "catalog"], queryFn: () => api.get<Catalog>("/integrations/catalog"), staleTime: Infinity });
  const detail = useQuery({ queryKey: ["integrations", "catalog", open], queryFn: () => api.get<EntryDetail>(`/integrations/catalog/${open}`), enabled: open !== "" });
  if (!catalog.data) return catalog.error ? <ErrorNote error={catalog.error} /> : <Loading height={300} />;
  const { entries, numbers, categories, ways, statuses } = catalog.data;
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const fits = (e: CatalogEntry) => words.every((w) => `${e.vendor} ${e.product} ${e.format} ${e.note}`.toLowerCase().includes(w))
    && (!filters.category || e.category === filters.category) && (!filters.way || e.via.includes(filters.way)) && (!filters.status || e.status === filters.status);
  const found = entries.filter(fits);
  const pick = (name: keyof typeof filters, label: string, options: Record<string, string>) => (
    <select aria-label={label} value={filters[name]} onChange={(e) => {
      setFilters({ ...filters, [name]: e.target.value });
      setMost(60);
    }}>
      <option value="">{label}</option>
      {Object.entries(options).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
    </select>
  );
  return (
    <>
      <p className="hint">
        {numbers.entries} products of {numbers.vendors} vendors: {numbers.status.tested} tested with the software itself or as an open standard, {numbers.status.limited} with an own format that was tested with sample
        records or a simulated server, {numbers.status.generic} through a shared format or protocol, and {numbers.status.planned} planned.
      </p>
      <div className="search">
        <input type="search" aria-label="Find a product" placeholder="Vendor, product or format" value={search} onChange={(e) => {
          setSearch(e.target.value);
          setMost(60);
        }} />
        {pick("category", "All categories", categories)}
        {pick("way", "All protocols", ways)}
        {pick("status", "All states", statuses)}
      </div>
      <section className="panel flush">
        {found.length === 0 && <Empty>No product fits. The shared formats, such as CEF, JSON or key and value, and the custom parsers work for others.</Empty>}
        {found.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Vendor</th><th>Product</th><th>State</th><th>Category</th><th>How it connects</th><th>Format</th></tr></thead>
              <tbody>
                {found.slice(0, most).map((e) => (
                  <tr key={e.id}>
                    <td>{e.vendor}</td>
                    <td><button type="button" className="link" onClick={() => setOpen(e.id)}>{e.product}</button></td>
                    <td title={VERIFIED[e.verified]}><SupportMark status={e.status} /></td>
                    <td>{categories[e.category]}</td>
                    <td>{e.via.map((w) => (ways[w] ?? w).split(" ")[0]).join(", ")}</td>
                    <td>{e.format}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {found.length > most && <div className="pager"><span>{most} of {counted(found.length, "product")}</span><button type="button" onClick={() => setMost(most + 100)}>Show more</button></div>}
      </section>
      <ErrorNote error={detail.error} />
      {open && detail.data && <Connect key={open} detail={detail.data} onClose={() => setOpen("")} />}
    </>
  );
}

// --- credentials and normalizers --------------------------------------------------------------

function CredentialDialog({ credential, onClose }: { credential: Credential | null; onClose: () => void }) {
  const client = useQueryClient();
  const [name, setName] = useState(credential?.name ?? "");
  const [description, setDescription] = useState(credential?.description ?? "");
  const [value, setValue] = useState("");
  const done = () => {
    void client.invalidateQueries({ queryKey: ["credentials"] });
    onClose();
  };
  const save = useMutation({ mutationFn: () => api.put(`/credentials/${encodeURIComponent(name)}`, { value, description }), onSuccess: done });
  const remove = useMutation({ mutationFn: () => api.delete(`/credentials/${encodeURIComponent(name)}`), onSuccess: done });
  return (
    <Dialog title={credential ? credential.name : "New credential"} onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        {!credential && <Field label="Name" hint="Letters, digits, dots, dashes and underscores">{(id) => <input id={id} required maxLength={100} pattern="[A-Za-z0-9][A-Za-z0-9_.\-]*" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />}</Field>}
        <Field label="What it is for">{(id) => <input id={id} maxLength={200} value={description} onChange={(e) => setDescription(e.target.value)} />}</Field>
        <Field label={credential ? "New value" : "Value"} hint="Encrypted before it is stored. Nobody can read it here again.">
          {(id) => <input id={id} type="password" required autoComplete="new-password" value={value} onChange={(e) => setValue(e.target.value)} />}
        </Field>
        <ErrorNote error={save.error ?? remove.error} />
        <div className="actions">
          <button type="submit" className="primary" disabled={save.isPending}>Save credential</button>
          {credential && <ConfirmButton label="Delete" confirm="Delete credential" busy={remove.isPending} onConfirm={() => remove.mutate()} />}
        </div>
      </form>
    </Dialog>
  );
}

function Credentials() {
  const canEdit = useCan("sources:write");
  const [open, setOpen] = useState<Credential | "new" | null>(null);
  const list = useQuery({ queryKey: ["credentials"], queryFn: () => api.get<Credential[]>("/credentials") });
  return (
    <Panel title="Credentials" className="flush" actions={canEdit && <button type="button" onClick={() => setOpen("new")}>Add credential</button>}>
      <p className="hint inset">Passwords, keys and tokens that inputs and language models use. They are encrypted, and only their names are shown.</p>
      <ErrorNote error={list.error} />
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Name", "What it is for", "Used by", "Changed (UTC)"]} empty="No credentials yet."
        rows={list.data.map((c) => ({ key: c.name, cells: [
          canEdit ? <button key="n" type="button" className="link" onClick={() => setOpen(c)}>{c.name}</button> : c.name,
          c.description, c.used_by.join(", ") || "Nothing", formatDateTime(c.updated_at)] }))} />}
      {open && <CredentialDialog credential={open === "new" ? null : open} onClose={() => setOpen(null)} />}
    </Panel>
  );
}

function NormalizerView({ normalizer: n }: { normalizer: Normalizer }) {
  return (
    <details className="sql">
      <summary>{n.title}<span>{n.kind === "built-in" ? "Built in" : "Profile"}, version {n.version}</span></summary>
      <div className="help">
        {n.covers && <p>{n.covers}</p>}
        <pre className="wrap">{n.samples.slice(0, 3).map((s) => (typeof s === "string" ? s : JSON.stringify(s))).join("\n\n")}</pre>
      </div>
    </details>
  );
}

function Normalizers() {
  const [search, setSearch] = useState("");
  const list = useQuery({ queryKey: ["integrations", "normalizers"], queryFn: () => api.get<Normalizer[]>("/integrations/normalizers"), staleTime: Infinity });
  const found = (list.data ?? []).filter((n) => `${n.title} ${n.vendor} ${n.product} ${n.name}`.toLowerCase().includes(search.toLowerCase()));
  return (
    <Panel title="Normalizers" actions={<input type="search" aria-label="Find a normalizer" placeholder="Find" value={search} onChange={(e) => setSearch(e.target.value)} />}>
      <p className="hint">They turn records into events with the same fields. {list.data && `${list.data.filter((n) => n.kind === "built-in").length} are built in and ${list.data.filter((n) => n.kind === "profile").length} are profiles.`} Your own parsers are on the page of the log sources.</p>
      <ErrorNote error={list.error} />
      {list.isPending && <Loading />}
      <div>{found.map((n) => <NormalizerView key={n.name} normalizer={n} />)}</div>
    </Panel>
  );
}

export default function Integrations() {
  const [params, setParams] = useSearchParams();
  const asked = params.get("view") as View | null;
  const view = asked && VIEWS.some((v) => v.value === asked) ? asked : "health";
  const subject = params.get("name") ?? "";
  return (
    <>
      <header className="page-head"><h1>Integrations</h1></header>
      <Tabs label="Show" value={view} options={VIEWS} onChange={(value) => setParams({ view: value }, { replace: true })} />
      {view === "health" && <Health onProblems={(name) => setParams({ view: "problems", name })} />}
      {view === "catalog" && <CatalogView />}
      {view === "problems" && <Problems subject={subject} onSubject={(name) => setParams(name ? { view: "problems", name } : { view: "problems" })} />}
      {view === "credentials" && <Credentials />}
      {view === "formats" && <Normalizers />}
      {view === "outside" && <Outside />}
    </>
  );
}
