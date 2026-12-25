import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { api, queryString } from "../../api";
import { TrendChart } from "../../components/charts";
import { LinkGraph, Rows, Score } from "../../components/soc";
import { Empty, ErrorNote, Loading, Panel, Tabs } from "../../components/ui";
import { counted, formatMoment, formatNumber, presetRange } from "../../format";
import { ago, fieldQuery, logLink } from "../../security";
import { bytes, type NetworkOverview, type Relations } from "../../soc";
import type { TimeRange } from "../../types";

const PERIODS = [
  { value: "last_1h", label: "Hour" }, { value: "last_24h", label: "24 hours" }, { value: "last_7d", label: "7 days" },
] as const;

function RelationGraph({ range }: { range: TimeRange }) {
  const [address, setAddress] = useState("");
  const [draft, setDraft] = useState("");
  const relations = useQuery({
    queryKey: ["network", "relations", range, address], placeholderData: keepPreviousData,
    queryFn: () => api.get<Relations>(`/network/relations?${queryString(range, {}, { address })}`),
  });
  const links = relations.data?.links.slice(0, 40) ?? [];
  const names = relations.data?.names ?? {};
  const label = (ip: string) => (names[ip] ? `${names[ip]}  ${ip}` : ip);
  const side = (pick: "source" | "target") => {
    const seen = new Map<string, { weight: number; isBad: boolean }>();
    for (const link of links) {
      const known = seen.get(link[pick]) ?? { weight: 0, isBad: false };
      seen.set(link[pick], { weight: known.weight + link.connections, isBad: known.isBad || (pick === "target" && link.threat > 0) });
    }
    return [...seen].slice(0, 20).map(([ip, v]) => ({
      id: `${pick}:${ip}`, label: label(ip), kind: pick, weight: v.weight, isBad: v.isBad,
      to: logLink(`category:network ${fieldQuery(pick === "source" ? "src_ip" : "dst_ip", ip)}`, range),
    }));
  };
  return (
    <Panel title="Who talks to whom" actions={
      <form className="search" onSubmit={(e) => {
        e.preventDefault();
        setAddress(draft.trim());
      }}>
        <input type="search" aria-label="Address" placeholder="Only this address" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <button type="submit">Show</button>
      </form>
    }>
      <ErrorNote error={relations.error} />
      {relations.data && links.length === 0 && <Empty>No connections in this period.</Empty>}
      {links.length > 0 && (
        <>
          <LinkGraph label="Connections between addresses" columns={[{ title: "From", nodes: side("source") }, { title: "To", nodes: side("target") }]}
            links={links.map((l) => ({
              from: `source:${l.source}`, to: `target:${l.target}`, weight: l.connections, isBad: l.threat > 0,
              text: `${label(l.source)} to ${label(l.target)}: ${counted(l.connections, "connection")}, ${bytes(l.bytes)}, ports ${l.ports.join(", ")}`,
            }))} />
          <p className="hint">The busiest links. A red one leads to a known indicator.</p>
          <details className="sql">
            <summary>The same links as a list</summary>
            <Rows head={["From", "To", "Connections", "Bytes", "Ports"]} numeric={[2, 3]} empty="No links"
              rows={links.map((l) => ({ key: `${l.source}>${l.target}`, cells: [label(l.source), label(l.target), l.connections, bytes(l.bytes), l.ports.join(", ")] }))} />
          </details>
        </>
      )}
    </Panel>
  );
}

export default function Network() {
  const [period, setPeriod] = useState<(typeof PERIODS)[number]["value"]>("last_24h");
  const [range, setRange] = useState(() => presetRange("last_24h"));
  const navigate = useNavigate();
  const overview = useQuery({
    queryKey: ["network", range], queryFn: () => api.get<NetworkOverview>(`/network/overview?${queryString(range, {})}`),
    placeholderData: keepPreviousData,
  });
  const data = overview.data;
  const link = (field: string, value: string, more = "") => (
    <Link to={logLink(`category:network ${fieldQuery(field, value)}${more}`, range)}>{value}</Link>
  );
  return (
    <>
      <header className="page-head">
        <h1>Network</h1>
        <Tabs label="Period" value={period} options={[...PERIODS]} onChange={(value) => {
          setPeriod(value);
          setRange(presetRange(value));
        }} />
      </header>
      <ErrorNote error={overview.error} retry={() => void overview.refetch()} />
      {overview.isPending && <Loading height={400} />}
      {data && (
        <div className="stack" aria-busy={overview.isPlaceholderData}>
          <section className="panel kpis" aria-label="Figures">
            {([
              ["Connections", formatNumber(data.totals.connections), "category:network"], ["Traffic", bytes(data.totals.bytes), "category:network"],
              ["Active devices", formatNumber(data.totals.devices), "category:network"], ["Outside destinations", formatNumber(data.totals.destinations), "category:network direction:outbound"],
              ["Denied", formatNumber(data.totals.denied), "action:connection_denied"], ["To known indicators", formatNumber(data.totals.known_bad), "category:network threat_indicator:*"],
            ] as const).map(([label, value, query]) => (
              <div className="kpi" key={label}>
                <p className="kpi-label">{label}</p>
                <p className="kpi-value"><Link to={logLink(query, range)}>{value}</Link></p>
              </div>
            ))}
          </section>
          <Panel title="Traffic in megabytes">
            <TrendChart scope="network" label="Traffic" unit="count" interval={data.interval} buckets={data.buckets}
              series={(["outbound", "inbound", "internal"] as const).map((name) => ({ name, values: data.series[name].map((v) => Math.round(v / 10_000) / 100) }))} />
          </Panel>
          <RelationGraph range={range} />
          <div className="columns">
            <Panel title="Scanning" className="flush">
              <Rows head={["Address", "Ports", "Targets", "Denied", "Hour (UTC)"]} numeric={[1, 2, 3]} empty="Nobody tried many ports or addresses in one hour."
                rows={data.scanners.map((s) => ({ key: s.address + s.hour, cells: [link("src_ip", s.address), s.ports, s.targets, s.denied, formatMoment(s.hour)] }))} />
            </Panel>
            <Panel title="Known indicators" className="flush">
              <Rows head={["Indicator", "Score", "Devices", "Connections", "Bytes"]} numeric={[2, 3, 4]} empty="No traffic to or from a known indicator."
                rows={data.known_bad.map((k) => ({ key: k.indicator, cells: [link("threat_indicator", k.indicator), <Score key="s" value={k.score} />, k.devices, k.connections, bytes(k.bytes)] }))} />
            </Panel>
            <Panel title="Risky services across the border" className="flush">
              <Rows head={["Service", "Direction", "Sources", "Targets", "Connections"]} numeric={[2, 3, 4]} empty="None of the services that should stay inside crossed the border."
                rows={data.risky.map((r) => ({ key: `${r.port}${r.direction}`, cells: [
                  <Link key="s" to={logLink(`category:network dst_port:${r.port} direction:${r.direction}`, range)}>{r.service}, port {r.port}</Link>, r.direction, r.sources, r.targets, r.connections,
                ] }))} />
            </Panel>
            <Panel title="New devices" className="flush" actions={<Link to="/inventory?unconfirmed=1">All unconfirmed</Link>}>
              <Rows head={["Name", "Found in", "First seen"]} empty="No new devices."
                rows={data.new_devices.map((d) => ({ key: d.id, cells: [<button key="n" type="button" className="link" onClick={() => void navigate(`/inventory/${d.id}`)}>{d.name}</button>, d.source, ago(d.first_seen)] }))} />
            </Panel>
            <Panel title="Most traffic, by source" className="flush">
              <Rows head={["Address", "Bytes", "Connections", "Peers"]} numeric={[1, 2, 3]} empty="No traffic."
                rows={data.talkers.map((t) => ({ key: t.address, cells: [link("src_ip", t.address), bytes(t.bytes), t.connections, t.peers] }))} />
            </Panel>
            <Panel title="Most traffic, by outside destination" className="flush">
              <Rows head={["Address", "Country", "Bytes", "Devices"]} numeric={[2, 3]} empty="No outbound traffic."
                rows={data.destinations.map((t) => ({ key: t.address, cells: [link("dst_ip", t.address), t.country, bytes(t.bytes), t.peers] }))} />
            </Panel>
            <Panel title="Ports" className="flush">
              <Rows head={["Port", "Connections", "Bytes", "Sources"]} numeric={[0, 1, 2, 3]} empty="No traffic."
                rows={data.ports.map((p) => ({ key: String(p.port), cells: [link("dst_port", String(p.port)), p.connections, bytes(p.bytes), p.sources] }))} />
            </Panel>
            <Panel title="Protocols" className="flush">
              <Rows head={["Protocol", "Connections", "Bytes"]} numeric={[1, 2]} empty="No traffic."
                rows={data.protocols.map((p) => ({ key: p.name, cells: [p.name || "Not named", p.connections, bytes(p.bytes)] }))} />
            </Panel>
          </div>
        </div>
      )}
    </>
  );
}
