import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { EventTable } from "../../components/LogTable";
import { SeverityMark } from "../../components/security";
import { Empty, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import { formatNumber } from "../../format";
import { ago, logLink, type AlertPage, type LogPage } from "../../security";
import { useCan } from "../../session";

const EVERY = 3000;

/** The newest events and alerts, read again every three seconds until somebody pauses. */
export default function Live() {
  const [paused, setPaused] = useState(false);
  const [query, setQuery] = useState("");
  const [draft, setDraft] = useState("");
  const canAlerts = useCan("alerts:read");
  const events = useQuery({
    queryKey: ["live", query],
    queryFn: () => {
      const now = Date.now();
      return api.post<LogPage>("/logs/search", {
        range: { start: new Date(now - 15 * 60_000).toISOString(), end: new Date(now + 60_000).toISOString() },
        query, page_size: 60,
      });
    },
    refetchInterval: paused ? false : EVERY, staleTime: 0,
  });
  const alerts = useQuery({
    queryKey: ["alerts", "live"],
    queryFn: () => api.get<AlertPage>("/alerts?status=new&sort=newest&page_size=12"),
    refetchInterval: paused ? false : EVERY, enabled: canAlerts,
  });
  const data = events.data;
  return (
    <>
      <header className="page-head">
        <h1>Live events</h1>
        <div className="actions">
          {paused ? <Status kind="idle">Paused</Status> : <Status kind="good">Every 3 seconds</Status>}
          <button type="button" aria-pressed={paused} onClick={() => setPaused(!paused)}>{paused ? "Continue" : "Pause"}</button>
        </div>
      </header>
      <form className="search" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        setQuery(draft.trim());
      }}>
        <input type="search" className="query" aria-label="Filter" spellCheck={false} maxLength={2000} placeholder="severity>=medium"
          value={draft} onChange={(e) => setDraft(e.target.value)} />
        <button type="submit" className="primary">Filter</button>
      </form>
      <ErrorNote error={events.error} />
      <div className="with-side">
        <section className="panel flush">
          {events.isPending && <Loading height={300} />}
          {data?.rows.length === 0 && <Empty>No events in the last 15 minutes. Check Log sources if you expected some.</Empty>}
          {data && data.rows.length > 0 && (
            <>
              <EventTable rows={data.rows} onFilter={(term) => {
                const next = `${query} ${term}`.trim();
                setDraft(next);
                setQuery(next);
              }} />
              <div className="pager"><span>{formatNumber(data.total)} events in the last 15 minutes. The newest {data.rows.length} are shown.</span><Link to={logLink(query)}>Open in log search</Link></div>
            </>
          )}
        </section>
        {canAlerts && (
          <Panel title="New alerts" actions={<Link to="/alerts">All</Link>}>
            {alerts.data?.alerts.length === 0 && <Empty>No new alerts.</Empty>}
            <ul className="picks">
              {alerts.data?.alerts.map((a) => (
                <li key={a.id}>
                  <Link to={`/alerts/${a.id}`}>{a.title}</Link>
                  <span className="sub"><SeverityMark severity={a.severity} /> {ago(a.created_at)}</span>
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </>
  );
}
