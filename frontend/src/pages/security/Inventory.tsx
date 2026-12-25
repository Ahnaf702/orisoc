import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";

import { api } from "../../api";
import { ConfirmButton, Pager, Reasons, Score } from "../../components/soc";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { counted, formatNumber } from "../../format";
import { ago } from "../../security";
import { useCan } from "../../session";
import { ASSET_KINDS, CRITICALITY, type Asset, type AssetInput, type AssetPage, type ImportReport } from "../../soc";

const BLANK: AssetInput = {
  name: "", kind: "server", environment: "it", ip_addresses: [], mac_addresses: [], os: "", hardware: "", owner: "", location: "",
  criticality: 2, tags: [], external_id: "",
};
const list = (text: string) => text.split(/[;,\n]+/).map((v) => v.trim()).filter(Boolean);

export function AssetForm({ asset, onDone }: { asset: Asset | null; onDone: (saved: Asset) => void }) {
  const [form, setForm] = useState<AssetInput>(() => {
    if (!asset) return BLANK;
    return Object.fromEntries(Object.keys(BLANK).map((k) => [k, asset[k as keyof AssetInput]])) as unknown as AssetInput;
  });
  const [ips, setIps] = useState(form.ip_addresses.join(", "));
  const [macs, setMacs] = useState(form.mac_addresses.join(", "));
  const [tags, setTags] = useState(form.tags.join(", "));
  const body = () => ({ ...form, ip_addresses: list(ips), mac_addresses: list(macs), tags: list(tags) });
  const save = useMutation({
    mutationFn: () => (asset ? api.put<Asset>(`/assets/${asset.id}`, body()) : api.post<Asset>("/assets", body())), onSuccess: onDone,
  });
  const text = (label: string, name: "os" | "hardware" | "owner" | "location" | "external_id") => (
    <Field label={label}>{(id) => <input id={id} maxLength={200} value={form[name]} onChange={(e) => setForm({ ...form, [name]: e.target.value })} />}</Field>
  );
  return (
    <form onSubmit={(event: FormEvent) => {
      event.preventDefault();
      save.mutate();
    }}>
      <Field label="Name" hint="As it is written in the logs">{(id) => <input id={id} required maxLength={253} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
      <div className="form-row">
        <Field label="Kind">
          {(id) => (
            <select id={id} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
              {Object.entries(ASSET_KINDS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          )}
        </Field>
        <Field label="Environment">
          {(id) => (
            <select id={id} value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value as "it" | "ot" })}>
              <option value="it">IT</option>
              <option value="ot">OT</option>
            </select>
          )}
        </Field>
        <Field label="Importance">
          {(id) => (
            <select id={id} value={form.criticality} onChange={(e) => setForm({ ...form, criticality: Number(e.target.value) })}>
              {Object.entries(CRITICALITY).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          )}
        </Field>
      </div>
      <Field label="Addresses" hint="With a comma between them">{(id) => <input id={id} value={ips} onChange={(e) => setIps(e.target.value)} />}</Field>
      <Field label="MAC addresses">{(id) => <input id={id} value={macs} onChange={(e) => setMacs(e.target.value)} />}</Field>
      <div className="form-row">{text("Operating system", "os")}{text("Hardware", "hardware")}</div>
      <div className="form-row">{text("Owner", "owner")}{text("Location", "location")}</div>
      <div className="form-row">
        <Field label="Tags">{(id) => <input id={id} value={tags} onChange={(e) => setTags(e.target.value)} />}</Field>
        {text("Number in the CMDB", "external_id")}
      </div>
      <ErrorNote error={save.error} />
      <button type="submit" className="primary" disabled={save.isPending}>Save asset</button>
    </form>
  );
}

function ImportDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [kind, setKind] = useState<"import" | "import-vulnerabilities">("import");
  const [text, setText] = useState("");
  const [source, setSource] = useState("import");
  const send = useMutation({ mutationFn: () => api.postText<ImportReport>(`/assets/${kind}?source=${encodeURIComponent(source)}`, text), onSuccess: onDone });
  return (
    <Dialog title="Import" onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        send.mutate();
      }}>
        <div className="form-row">
          <Field label="What">
            {(id) => (
              <select id={id} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
                <option value="import">Assets</option>
                <option value="import-vulnerabilities">Vulnerabilities</option>
              </select>
            )}
          </Field>
          <Field label="Name of the source">{(id) => <input id={id} required pattern="[A-Za-z0-9_ .\-]{1,60}" value={source} onChange={(e) => setSource(e.target.value)} />}</Field>
        </div>
        <p className="hint">
          {kind === "import"
            ? "CSV with a header line. Columns: name, kind, ip_addresses, os, owner, location, criticality, tags, software, environment. Use a semicolon between several values. Empty columns keep what is known."
            : "CSV with a header line. Columns: asset, cve, title, cvss, exploited. Vulnerabilities of the same source that are missing count as fixed."}
        </p>
        <Field label="File">
          {(id) => <input id={id} type="file" accept=".csv,.json,text/csv,application/json" onChange={(e) => void e.target.files?.[0]?.text().then(setText)} />}
        </Field>
        <Field label="Or paste it here">{(id) => <textarea id={id} rows={6} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
        <ErrorNote error={send.error} />
        <button type="submit" className="primary" disabled={!text.trim() || send.isPending}>Import</button>
      </form>
      {send.data && (
        <div className="report" aria-live="polite">
          <p>{formatNumber(send.data.created)} new, {formatNumber(send.data.updated)} changed, {formatNumber(send.data.unchanged)} the same.</p>
          {send.data.errors.length > 0 && <ul className="bullets">{send.data.errors.map((e) => <li key={e}>{e}</li>)}</ul>}
        </div>
      )}
    </Dialog>
  );
}

const NO_FILTER = { kinds: [] as string[], environment: "", network: "", name_contains: "", tag: "", min_criticality: 1 };
interface Group {
  name: string;
  filter: typeof NO_FILTER;
  members: number;
}

function GroupDialog({ groups, onClose }: { groups: Group[]; onClose: () => void }) {
  const client = useQueryClient();
  const [name, setName] = useState("");
  const [form, setForm] = useState(NO_FILTER);
  const save = useMutation({
    mutationFn: () => api.put(`/assets/groups/${encodeURIComponent(name)}`, form),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["assets"] });
      onClose();
    },
  });
  const remove = useMutation({
    mutationFn: (group: string) => api.delete(`/assets/groups/${encodeURIComponent(group)}`),
    onSuccess: () => client.invalidateQueries({ queryKey: ["assets"] }),
  });
  return (
    <Dialog title="Groups" onClose={onClose}>
      {groups.length > 0 && (
        <ul className="picks">
          {groups.map((g) => <li key={g.name}>{g.name}, {counted(g.members, "asset")} <ConfirmButton label="Delete" confirm="Delete group" busy={remove.isPending} onConfirm={() => remove.mutate(g.name)} /></li>)}
        </ul>
      )}
      <h3>New group</h3>
      <p className="hint">A group is a rule. Assets that fit join by themselves, and all conditions have to be true.</p>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <Field label="Name">{(id) => <input id={id} required minLength={2} maxLength={60} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <div className="form-row">
          <Field label="Kind">
            {(id) => (
              <select id={id} value={form.kinds[0] ?? ""} onChange={(e) => setForm({ ...form, kinds: e.target.value ? [e.target.value] : [] })}>
                <option value="">Any</option>
                {Object.entries(ASSET_KINDS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            )}
          </Field>
          <Field label="Environment">
            {(id) => (
              <select id={id} value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })}>
                <option value="">Any</option>
                <option value="it">IT</option>
                <option value="ot">OT</option>
              </select>
            )}
          </Field>
          <Field label="At least">
            {(id) => (
              <select id={id} value={form.min_criticality} onChange={(e) => setForm({ ...form, min_criticality: Number(e.target.value) })}>
                {Object.entries(CRITICALITY).map(([v, l]) => <option key={v} value={v}>{l} importance</option>)}
              </select>
            )}
          </Field>
        </div>
        <div className="form-row">
          <Field label="Network">{(id) => <input id={id} placeholder="10.0.1.0/24" value={form.network} onChange={(e) => setForm({ ...form, network: e.target.value })} />}</Field>
          <Field label="Name contains">{(id) => <input id={id} value={form.name_contains} onChange={(e) => setForm({ ...form, name_contains: e.target.value })} />}</Field>
          <Field label="Tag">{(id) => <input id={id} value={form.tag} onChange={(e) => setForm({ ...form, tag: e.target.value })} />}</Field>
        </div>
        <ErrorNote error={save.error} />
        <button type="submit" className="primary" disabled={save.isPending}>Save group</button>
      </form>
    </Dialog>
  );
}

export default function Inventory() {
  const canWork = useCan("assets:write");
  const client = useQueryClient();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [dialog, setDialog] = useState<"new" | "import" | "group" | null>(null);
  const [draft, setDraft] = useState(params.get("search") ?? "");
  const get = (name: string) => params.get(name) ?? "";
  const page = Math.max(1, Number(params.get("page")) || 1);
  const change = (name: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(name, value);
    else next.delete(name);
    if (name !== "page") next.delete("page");
    setParams(next);
  };
  const query = new URLSearchParams({ page: String(page), page_size: "50" });
  for (const name of ["search", "group", "kind", "environment", "unconfirmed", "vulnerable"]) if (get(name)) query.set(name, get(name));
  const assets = useQuery({ queryKey: ["assets", query.toString()], queryFn: () => api.get<AssetPage>(`/assets?${query.toString()}`), placeholderData: keepPreviousData });
  const posture = useQuery({ queryKey: ["assets", "posture"], queryFn: () => api.get<Record<string, number>>("/assets/posture") });
  const groups = useQuery({ queryKey: ["assets", "groups"], queryFn: () => api.get<Group[]>("/assets/groups") });
  const reload = () => void client.invalidateQueries({ queryKey: ["assets"] });
  const discover = useMutation({ mutationFn: () => api.post<string[]>("/assets/discover"), onSuccess: reload });
  const data = assets.data;
  return (
    <>
      <header className="page-head">
        <h1>Assets</h1>
        {canWork && (
          <div className="actions">
            <button type="button" disabled={discover.isPending} onClick={() => discover.mutate()}>{discover.isPending ? "Looking" : "Find in logs"}</button>
            <button type="button" onClick={() => setDialog("import")}>Import</button>
            <button type="button" onClick={() => setDialog("group")}>Groups</button>
            <button type="button" className="primary" onClick={() => setDialog("new")}>Add asset</button>
          </div>
        )}
      </header>
      {discover.data && <p className="note">{discover.data.length ? `${counted(discover.data.length, "new asset")}: ${discover.data.slice(0, 8).join(", ")}` : "Nothing new in the logs of the last 24 hours."}</p>}
      {posture.data && (
        <section className="panel kpis" aria-label="Figures">
          {([["Assets", "assets", ""], ["In OT", "ot", "environment=ot"], ["Not confirmed", "unconfirmed", "unconfirmed=1"], ["Without an owner", "without_owner", ""],
            ["Open vulnerabilities", "vulnerabilities", "vulnerable=1"], ["Used by attackers", "exploited", "vulnerable=1"]] as const).map(([label, key, link]) => (
            <div className="kpi" key={key}>
              <p className="kpi-label">{label}</p>
              <p className="kpi-value"><Link to={`/inventory?${link}`}>{formatNumber(posture.data[key] ?? 0)}</Link></p>
            </div>
          ))}
        </section>
      )}
      <form className="search" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        change("search", draft.trim());
      }}>
        <input type="search" aria-label="Search assets" placeholder="Name, address, owner or system" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <select aria-label="Kind" value={get("kind")} onChange={(e) => change("kind", e.target.value)}>
          <option value="">All kinds</option>
          {Object.entries(ASSET_KINDS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select aria-label="Group" value={get("group")} onChange={(e) => change("group", e.target.value)}>
          <option value="">All groups</option>
          {groups.data?.map((g) => <option key={g.name} value={g.name}>{g.name}, {g.members}</option>)}
        </select>
        <button type="submit" className="primary">Search</button>
        {[...params.keys()].some((k) => k !== "page") && <button type="button" className="link" onClick={() => setParams({})}>Show all</button>}
      </form>
      <ErrorNote error={assets.error ?? discover.error} retry={() => void assets.refetch()} />
      <section className="panel flush" aria-busy={assets.isPlaceholderData}>
        {assets.isPending && <Loading height={240} />}
        {data?.assets.length === 0 && <Empty>No assets match. Import a list, or find the computers that send logs.</Empty>}
        {data && data.assets.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Kind</th><th>Risk</th><th>Importance</th><th>Address</th><th>System</th><th>Owner</th><th className="num">Vulnerabilities</th><th>Last seen</th></tr></thead>
              <tbody>
                {data.assets.map((a) => (
                  <tr key={a.id}>
                    <td><Link to={`/inventory/${a.id}`}>{a.name}</Link>{a.environment === "ot" && <span className="tag tag-quiet">OT</span>}</td>
                    <td>{a.is_confirmed ? ASSET_KINDS[a.kind] : <Status kind="warn">Not confirmed</Status>}</td>
                    <td><Score value={a.risk_score} reasons={a.risk_reasons} /></td>
                    <td>{CRITICALITY[a.criticality]}</td>
                    <td>{a.ip_addresses[0]}{a.ip_addresses.length > 1 && ` and ${a.ip_addresses.length - 1} more`}</td>
                    <td>{a.os}</td>
                    <td>{a.owner || <span className="quiet-text">Nobody</span>}</td>
                    <td className="num">{a.open_vulnerabilities || ""}{a.exploited > 0 && <span className="tag">{a.exploited} exploited</span>}</td>
                    <td>{ago(a.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {data && <Pager total={data.total} page={page} size={data.page_size} noun="asset" onPage={(p) => change("page", String(p))} />}
      {dialog === "new" && <Dialog title="Add asset" onClose={() => setDialog(null)}><AssetForm asset={null} onDone={(a) => void navigate(`/inventory/${a.id}`)} /></Dialog>}
      {dialog === "import" && <ImportDialog onClose={() => setDialog(null)} onDone={reload} />}
      {dialog === "group" && <GroupDialog groups={groups.data ?? []} onClose={() => setDialog(null)} />}
    </>
  );
}

export function RiskPanel({ asset }: { asset: Asset }) {
  return (
    <Panel title="Risk">
      <Score value={asset.risk_score} />
      <Reasons reasons={asset.risk_reasons} />
    </Panel>
  );
}
