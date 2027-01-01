import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { useChange } from "../../components/forms";
import { Rows } from "../../components/soc";
import { ErrorNote, Panel, Status } from "../../components/ui";
import { formatMoment, formatNumber } from "../../format";
import { fieldQuery, logLink } from "../../security";
import { useCan } from "../../session";

interface Source { source: string; state: string; note: string; verdict: string | null; confidence: number | null; summary: string; retrieved_at: string | null; from_cache: boolean; expires_at: string | null; markings: string[]; labels: string[]; license: string; link: string }
interface Known { value: string; type: string; state: string; is_conflicting: boolean; is_internal: boolean; highest_confidence: number | null; sources: Source[]; sightings: { events: number; first: string | null; last: string | null; searched_days: number; note: string; state: string } | null }
const STATE: Record<string, { kind: "good" | "warn" | "bad" | "idle" | "new"; label: string }> = {
  found: { kind: "new", label: "Has a record" }, no_record: { kind: "idle", label: "Has no record" }, stale: { kind: "warn", label: "Old answer" }, denied: { kind: "bad", label: "Refused us" }, quota: { kind: "warn", label: "Limit used up" }, unavailable: { kind: "bad", label: "Cannot be reached" }, not_sent: { kind: "idle", label: "Was not asked" },
};

/** What is known about one value, with the state of each source. No record never means harmless. */
export function WhatIsKnown() {
  const canAsk = useCan("intel:write"), canLook = useCan("logs:read");
  const [value, setValue] = useState(""), [ask, setAsk] = useState(false);
  const look = useChange(() => api.post<Known>("/intel/describe", { value: value.trim(), ask }), []);
  const d = look.data;
  return (
    <Panel title="What is known about a value" className="flush">
      <form className="search inset" onSubmit={(e) => {
        e.preventDefault();
        look.mutate(undefined);
      }}><input type="search" required aria-label="Address, domain, URL or sum of a file" placeholder="203.0.113.45" spellCheck={false} value={value} onChange={(e) => setValue(e.target.value)} />
        {canAsk && <label className="check"><input type="checkbox" checked={ask} onChange={(e) => setAsk(e.target.checked)} />Ask the outside sources too</label>}<button type="submit" disabled={look.isPending}>Look</button></form>
      <p className="hint inset">Without the outside sources, only answers that OriSOC has already are shown. Private addresses and your own domains are never sent out.</p>
      <ErrorNote error={look.error} />
      {d && <><div className="inset stack"><p>{d.is_internal && <Status kind="idle">This is one of your own, so nobody outside is asked. </Status>}{d.is_conflicting && <Status kind="warn">The sources do not agree. Look at each of them.</Status>}</p>
        {d.sightings && <p>{d.sightings.events > 0 ? <>Seen in {formatNumber(d.sightings.events)} events of the last {d.sightings.searched_days} days, from {formatMoment(d.sightings.first ?? "")} to {formatMoment(d.sightings.last ?? "")} UTC. {canLook && <Link to={logLink(fieldQuery(d.type === "domain" ? "domain" : d.type === "hash" ? "file_hash" : d.type === "url" ? "url" : "src_ip", d.value))}>Open the events</Link>}</> : d.sightings.note || `Not seen in the last ${d.sightings.searched_days} days.`}</p>}</div>
        <Rows head={["Source", "State", "What it says", "Trust", "Read (UTC)", "May be passed on"]} empty="No source." rows={d.sources.map((s, i) => ({ key: s.source + String(i), cells: [s.link ? <a key="l" href={s.link} target="_blank" rel="noreferrer">{s.source}</a> : s.source, <Status key="s" kind={STATE[s.state]?.kind ?? "idle"}>{STATE[s.state]?.label ?? s.state}</Status>, <span key="n" className="wrap-text">{[s.verdict, s.summary, s.labels.join(", "), s.note].filter(Boolean).join(". ")}</span>, s.confidence === null ? "not given" : `${s.confidence} of 100`, s.retrieved_at ? `${formatMoment(s.retrieved_at)}${s.from_cache ? ", kept" : ""}` : "", [...s.markings, s.license].filter(Boolean).join(", ")] }))} /></>}
    </Panel>
  );
}
