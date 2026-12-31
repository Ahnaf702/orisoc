import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { api } from "../../api";
import { AlertTable } from "../../components/security";
import { ActionButton, ConfirmButton, Rows, Score } from "../../components/soc";
import { Dialog, Empty, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime, formatNumber } from "../../format";
import { ago, fieldQuery, logLink, type AlertPage } from "../../security";
import { useCan } from "../../session";
import { ASSET_KINDS, CRITICALITY, type AssetDetail as Detail, type AssetPage } from "../../soc";
import { AssetForm, RiskPanel } from "./Inventory";

const STATES = { open: { kind: "bad", label: "Open" }, accepted: { kind: "warn", label: "Accepted" }, fixed: { kind: "good", label: "Fixed" } } as const;

function LinkForm({ id, onDone }: { id: string; onDone: () => void }) {
  const [name, setName] = useState("");
  const add = useMutation({
    mutationFn: async () => {
      const found = await api.get<AssetPage>(`/assets?search=${encodeURIComponent(name)}`);
      const target = found.assets.find((a) => a.name === name.trim().toLowerCase());
      if (!target) throw new Error("There is no asset with exactly this name.");
      await api.post(`/assets/${id}/dependencies`, { depends_on: target.id });
    },
    onSuccess: () => {
      setName("");
      onDone();
    },
  });
  return (
    <form className="search" onSubmit={(event: FormEvent) => {
      event.preventDefault();
      add.mutate();
    }}>
      <input aria-label="Needs this asset" className="grow" placeholder="Name of an asset it needs" required value={name} onChange={(e) => setName(e.target.value)} />
      <button type="submit" disabled={add.isPending}>Add</button>
      <ErrorNote error={add.error} />
    </form>
  );
}

export default function AssetDetail() {
  const { id = "" } = useParams();
  const canWork = useCan("assets:write");
  const canAlerts = useCan("alerts:read");
  const navigate = useNavigate();
  const client = useQueryClient();
  const [editing, setEditing] = useState(false);
  const detail = useQuery({ queryKey: ["asset", id], queryFn: () => api.get<Detail>(`/assets/${encodeURIComponent(id)}`) });
  const name = detail.data?.asset.name ?? "";
  const alerts = useQuery({
    queryKey: ["alerts", "asset", name], enabled: canAlerts && name !== "",
    queryFn: () => api.get<AlertPage>(`/alerts?status=new&status=investigating&page_size=8&sort=risk&search=${encodeURIComponent(name)}`),
  });
  const reload = () => {
    void client.invalidateQueries({ queryKey: ["asset", id] });
    void client.invalidateQueries({ queryKey: ["assets"] });
  };
  const remove = useMutation({ mutationFn: () => api.delete(`/assets/${id}`), onSuccess: () => { reload(); void navigate("/inventory"); } });
  const mark = useMutation({ mutationFn: (v: { cve: string; status: string }) => api.patch(`/assets/${id}/vulnerabilities/${encodeURIComponent(v.cve)}`, { status: v.status }), onSuccess: reload });
  const unlink = useMutation({ mutationFn: (other: string) => api.delete(`/assets/${id}/dependencies/${other}`), onSuccess: reload });
  if (detail.isPending) return <Loading height={400} />;
  if (detail.isError) return <ErrorNote error={detail.error} />;
  const { asset, software, vulnerabilities, depends_on, used_by, history, groups } = detail.data;
  return (
    <>
      <p><Link to="/inventory">Assets</Link></p>
      <header className="page-head">
        <h1>{asset.name}</h1>
        <div className="actions">
          <ActionButton suggested={{ kind: "isolate_host", target: asset.name }} />
          {canWork && <button type="button" onClick={() => setEditing(true)}>{asset.is_confirmed ? "Edit" : "Confirm"}</button>}
          {canWork && <ConfirmButton label="Delete" confirm="Delete for good" busy={remove.isPending} onConfirm={() => remove.mutate()} />}
        </div>
      </header>
      <p className="alert-facts">
        <Score value={asset.risk_score} />
        <span>{ASSET_KINDS[asset.kind]}, {asset.environment.toUpperCase()}</span>
        <span>{CRITICALITY[asset.criticality]} importance</span>
        {!asset.is_confirmed && <Status kind="warn">Found in {asset.source}, not confirmed</Status>}
        <Link to={logLink(fieldQuery("host", asset.name))}>Events</Link>
        <Link to={`/behavior?kind=host&entity=${encodeURIComponent(asset.name)}`}>Behavior</Link>
        <Link to={`/hunting?view=subject&kind=host&value=${encodeURIComponent(asset.name)}`}>Analyze</Link>
      </p>
      <ErrorNote error={remove.error ?? mark.error ?? unlink.error} />
      <div className="with-side">
        <div className="stack">
          {alerts.data && alerts.data.alerts.length > 0 && <Panel title="Open alerts" className="flush"><AlertTable alerts={alerts.data.alerts} compact /></Panel>}
          <Panel title="Vulnerabilities" className="flush">
            <Rows head={["CVE", "What", "CVSS", "State", "Found"]} numeric={[2]} empty="Neither a scanner nor the installed versions point to a vulnerability."
              rows={vulnerabilities.map((v) => ({
                key: v.cve,
                cells: [
                  v.cve.startsWith("CVE-") ? <a key="c" href={`https://nvd.nist.gov/vuln/detail/${v.cve}`} target="_blank" rel="noreferrer">{v.cve}</a> : v.cve,
                  <span key="t" className="wrap-text">{v.title}{v.exploited && <span className="tag">Used by attackers</span>}{v.origin === "inferred" && <span className="sub wrap-text">Not seen by a scanner, {v.confidence}% sure. {v.evidence}</span>}</span>,
                  v.cvss ?? "",
                  canWork && v.status !== "fixed" ? (
                    <select key="s" aria-label={`State of ${v.cve}`} value={v.status} onChange={(e) => mark.mutate({ cve: v.cve, status: e.target.value })}>
                      <option value="open">Open</option>
                      <option value="accepted">Accepted</option>
                      <option value="fixed">Fixed</option>
                    </select>
                  ) : <Status key="s" kind={STATES[v.status].kind}>{STATES[v.status].label}</Status>,
                  ago(v.found_at),
                ],
              }))} />
          </Panel>
          <Panel title="Software" className="flush">
            <Rows head={["Name", "Version", "Vendor"]} empty="No software is known. Import it in the column software."
              rows={software.map((s) => ({ key: s.name + s.version, cells: [s.name, s.version, s.vendor] }))} />
          </Panel>
          <Panel title="History">
            <ol className="history">
              {history.map((h) => (
                <li key={h.ts + h.actor}><span className="wrap-text">{Object.entries(h.changes).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join("; ")}</span><span className="hint">{h.actor}, {formatDateTime(h.ts)}</span></li>
              ))}
            </ol>
          </Panel>
        </div>
        <div className="stack">
          <RiskPanel asset={asset} />
          <Panel title="Facts">
            <dl className="entities">
              {([["Addresses", asset.ip_addresses.join(", ")], ["MAC", asset.mac_addresses.join(", ")], ["System", asset.os], ["Hardware", asset.hardware], ["Owner", asset.owner],
                ["Location", asset.location], ["Tags", asset.tags.join(", ")], ["Groups", groups.join(", ")], ["CMDB number", asset.external_id], ["Last seen", ago(asset.last_seen)]] as const)
                .filter(([, v]) => v).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
            </dl>
          </Panel>
          <Panel title="Depends on">
            {depends_on.length === 0 && <Empty>Nothing noted.</Empty>}
            <ul className="picks">
              {depends_on.map((d) => (
                <li key={d.id}><Link to={`/inventory/${d.id}`}>{d.name}</Link>{canWork && <button type="button" className="link" onClick={() => unlink.mutate(d.id)}>Remove</button>}</li>
              ))}
            </ul>
            {canWork && <LinkForm id={id} onDone={reload} />}
            {used_by.length > 0 && (
              <>
                <h3>{formatNumber(used_by.length)} need this one</h3>
                <ul className="picks">{used_by.map((d) => <li key={d.id}><Link to={`/inventory/${d.id}`}>{d.name}</Link></li>)}</ul>
              </>
            )}
          </Panel>
        </div>
      </div>
      {editing && (
        <Dialog title={asset.name} onClose={() => setEditing(false)}>
          <AssetForm asset={asset} onDone={() => {
            setEditing(false);
            reload();
          }} />
        </Dialog>
      )}
    </>
  );
}
