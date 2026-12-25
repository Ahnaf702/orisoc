import { skipToken, useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";

import { api } from "../../api";
import { Sparkline, TrendChart } from "../../components/charts";
import { Techniques } from "../../components/security";
import { Rows, Score } from "../../components/soc";
import { Empty, ErrorNote, Loading, Panel, Tabs } from "../../components/ui";
import { formatDay } from "../../format";
import { fieldQuery, logLink } from "../../security";
import { bytes, type Anomaly, type EntityKind, type EntityRisk } from "../../soc";

const KINDS = [
  { value: "", label: "Everything" }, { value: "user", label: "Accounts" }, { value: "host", label: "Computers" },
  { value: "address", label: "Addresses" },
] as const;
const FIELDS: Record<EntityKind, string> = { user: "user", host: "host", address: "src_ip" };
const MEASURES: { key: string; label: string }[] = [
  { key: "logons", label: "Successful logons" }, { key: "logon_failures", label: "Failed logons" },
  { key: "admin_actions", label: "Administrative actions" }, { key: "denied", label: "Denied connections" },
  { key: "peers", label: "Different destinations" }, { key: "processes", label: "Different programs" },
  { key: "bytes_out", label: "Bytes sent" },
];
const MODELS: Record<string, string> = {
  baseline: "compared with its own past", peers: "compared with all others by an isolation forest",
  first_time: "seen for the first time",
};
interface Profile {
  days: Record<string, number | string>[];
  findings: Anomaly[];
}

function Finding({ item }: { item: Anomaly }) {
  const end = new Date(Date.parse(item.last_seen) + 1).toISOString();
  return (
    <li>
      <Score value={item.score} />
      <span>
        {item.explanation}
        <span className="sub">
          {formatDay(item.day)}. Confidence {item.confidence}%, {MODELS[item.model] ?? item.model}.{" "}
          <Link to={logLink(item.query, { start: item.first_seen, end })}>Events</Link> <Techniques ids={item.mitre} />
        </span>
      </span>
    </li>
  );
}

function ProfileView({ kind, entity, onBack }: { kind: EntityKind; entity: string; onBack: () => void }) {
  const profile = useQuery({
    queryKey: ["behavior", "profile", kind, entity],
    queryFn: entity ? () => api.get<Profile>(`/behavior/profile?kind=${kind}&entity=${encodeURIComponent(entity)}`) : skipToken,
  });
  const days = profile.data?.days ?? [];
  const values = (key: string) => days.map((d) => Number(d[key] ?? 0));
  const shown = MEASURES.filter((m) => values(m.key).some((v) => v > 0));
  return (
    <>
      <p><button type="button" className="link" onClick={onBack}>All accounts, computers and addresses</button></p>
      <header className="page-head">
        <h1>{entity}</h1>
        <div className="actions">
          <Link to={`/hunting?view=subject&kind=${kind}&value=${encodeURIComponent(entity)}`}>Analyze</Link>
          <Link to={logLink(fieldQuery(FIELDS[kind], entity))}>Events</Link>
        </div>
      </header>
      <ErrorNote error={profile.error} />
      {profile.isPending && <Loading height={300} />}
      {profile.data && (
        <>
          <Panel title="What was unusual">
            {profile.data.findings.length === 0 ? <Empty>Nothing in the last 30 days.</Empty> : (
              <ul className="findings">{profile.data.findings.map((f) => <Finding key={f.id} item={f} />)}</ul>
            )}
          </Panel>
          {days.length > 0 && (
            <div className="columns">
              {shown.map((m) => (
                <Panel key={m.key} title={m.label}>
                  <TrendChart scope={m.key} label={m.label} unit="count" interval="day" height={150}
                    buckets={days.map((d) => `${String(d.day)}T00:00:00Z`)} series={[{ name: m.label, values: values(m.key) }]} />
                  {m.key === "bytes_out" && <p className="hint">Largest day: {bytes(Math.max(...values(m.key)))}</p>}
                </Panel>
              ))}
            </div>
          )}
        </>
      )}
    </>
  );
}

export default function Behavior() {
  const [params, setParams] = useSearchParams();
  const kind = params.get("kind") ?? "";
  const entity = params.get("entity");
  const entities = useQuery({
    queryKey: ["behavior", "entities", kind], queryFn: () => api.get<EntityRisk[]>(`/behavior/entities?days=7&kind=${kind}`),
  });
  const anomalies = useQuery({
    queryKey: ["behavior", "anomalies", kind], queryFn: () => api.get<Anomaly[]>(`/behavior/anomalies?days=7&kind=${kind}`),
  });
  if (entity && kind) return <ProfileView kind={kind as EntityKind} entity={entity} onBack={() => setParams({})} />;
  const open = (e: { kind: string; entity: string }) => setParams({ kind: e.kind, entity: e.entity });
  return (
    <>
      <header className="page-head">
        <h1>Behavior</h1>
        <Tabs label="Show" value={kind} options={[...KINDS]} onChange={(value) => setParams(value ? { kind: value } : {})} />
      </header>
      <p className="hint prose">Each account, computer and address is compared with its own past days. Unusual is not the same as malicious, and somebody with fewer than five known days is not judged.</p>
      <ErrorNote error={entities.error ?? anomalies.error} />
      {entities.isPending && <Loading height={300} />}
      <div className="columns">
        <Panel title="Highest risk" className="flush">
          {entities.data && (
            <Rows head={["Name", "Risk", "Seven days", "Why"]} empty="Nobody stands out."
              rows={entities.data.slice(0, 30).map((e) => ({
                key: e.kind + e.entity,
                cells: [
                  <button key="n" type="button" className="link" onClick={() => open(e)}>{e.entity}</button>,
                  <Score key="s" value={e.score} />,
                  <span key="t" className="mini"><Sparkline values={e.history.map(([, v]) => v)} /></span>,
                  <span key="r" className="wrap-text">{e.reasons[0]?.replace(/^\d+: /, "")}</span>,
                ],
              }))} />
          )}
        </Panel>
        <Panel title="Findings of the last seven days">
          {anomalies.data?.length === 0 && <Empty>Nothing unusual. The analysis runs every hour and needs five days of logs.</Empty>}
          <ul className="findings">
            {anomalies.data?.slice(0, 40).map((f) => (
              <li key={f.id}>
                <Score value={f.score} />
                <span>
                  <button type="button" className="link" onClick={() => open(f)}>{f.entity}</button>
                  <span className="sub">{f.explanation} Confidence {f.confidence}%.</span>
                </span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </>
  );
}

