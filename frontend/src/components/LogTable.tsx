import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../api";
import { formatDateTime, formatMoment } from "../format";
import { around, fieldQuery, type Alert, type IntelResult, type LogRow, type Severity } from "../security";
import { useCan } from "../session";
import type { CasePage } from "../soc";
import { IntelResults } from "./IntelResults";
import { LogLink, SeverityMark } from "./security";
import { Dialog, ErrorNote, Loading } from "./ui";

const HIDDEN = new Set(["raw", "fields", "event_id", "retention_days", "message"]);
const LOOKUP = new Set(["src_ip", "dst_ip", "domain", "file_hash", "url", "threat_indicator"]);
const isEmpty = (value: unknown) => value === "" || value === 0 || value === null || value === undefined;

function Lookup({ value }: { value: string }) {
  const lookup = useMutation({
    mutationFn: () => api.post<{ results: IntelResult[]; errors: string[] }>("/intel/lookup", { value }),
  });
  return (
    <>
      <button type="button" className="link" disabled={lookup.isPending} onClick={() => lookup.mutate()}>
        {lookup.isPending ? "Looking up" : "Look up"}
      </button>
      <ErrorNote error={lookup.error} />
      {lookup.data && <IntelResults {...lookup.data} />}
    </>
  );
}

function pretty(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

/** From an event to the alerts that it raised. */
function AlertsOf({ row }: { row: LogRow }) {
  const alerts = useQuery({
    queryKey: ["log", row.event_id, "alerts"],
    queryFn: () => api.get<Alert[]>(`/logs/${row.event_id}/alerts?timestamp=${encodeURIComponent(row.timestamp)}`),
  });
  if (!alerts.data?.length) return null;
  return (
    <div>
      <h3>Alerts from this event</h3>
      <ul className="picks">
        {alerts.data.map((a) => <li key={a.id}><SeverityMark severity={a.severity} /> <Link to={`/alerts/${a.id}`}>{a.title}</Link></li>)}
      </ul>
    </div>
  );
}

/** Copies the event into a case, where it stays after the logs are deleted. */
function KeepInCase({ row }: { row: LogRow }) {
  const cases = useQuery({
    queryKey: ["cases", "active"],
    queryFn: () => api.get<CasePage>("/cases?status=open&status=investigating&status=contained&page_size=50"),
  });
  const [chosen, setChosen] = useState("");
  const keep = useMutation({
    mutationFn: () => api.post(`/cases/${chosen}/evidence`, { kind: "event", event_id: row.event_id, timestamp: row.timestamp }),
  });
  if (!cases.data?.cases.length) return null;
  return (
    <div className="search">
      <select aria-label="Case" value={chosen} onChange={(e) => setChosen(e.target.value)}>
        <option value="">Keep as evidence in a case</option>
        {cases.data.cases.map((c) => <option key={c.id} value={c.id}>#{c.number} {c.title}</option>)}
      </select>
      {chosen && <button type="button" disabled={keep.isPending || keep.isSuccess} onClick={() => keep.mutate()}>{keep.isSuccess ? "Kept" : "Keep"}</button>}
      <ErrorNote error={keep.error} />
    </div>
  );
}

export function EventDialog({ row, onClose, onFilter }: {
  row: LogRow;
  onClose: () => void;
  onFilter?: (term: string) => void;
}) {
  const canLookup = useCan("intel:read");
  const canKeep = useCan("cases:write");
  const canAlerts = useCan("alerts:read");
  const event = useQuery({
    queryKey: ["log", row.event_id],
    queryFn: () => api.get<Record<string, unknown>>(
      `/logs/${row.event_id}?timestamp=${encodeURIComponent(row.timestamp)}`,
    ),
  });
  const extra = Object.entries((event.data?.fields ?? {}) as Record<string, string>);
  const line = (name: string, value: unknown, label = name) => {
    const text = String(value);
    const isTime = name === "timestamp" || name === "received_at";
    return (
      <div key={name}>
        <dt>{label.replaceAll("_", " ")}</dt>
        <dd>
          {isTime ? `${formatDateTime(text)} UTC` : text}
          {!isTime && (
            <span className="field-actions">
              {onFilter && (
                <>
                  <button type="button" className="link" aria-label={`Only ${label} ${text}`}
                    onClick={() => onFilter(fieldQuery(name, text))}>Only this</button>
                  <button type="button" className="link" aria-label={`Without ${label} ${text}`}
                    onClick={() => onFilter(fieldQuery(name, text, true))}>Without</button>
                </>
              )}
              {canLookup && LOOKUP.has(name) && <Lookup value={text} />}
            </span>
          )}
        </dd>
      </div>
    );
  };
  return (
    <Dialog side title={String(row.message || row.action)} onClose={onClose}>
      <ErrorNote error={event.error} retry={() => void event.refetch()} />
      {event.isPending && <Loading />}
      {event.data && (
        <>
          <p className="event-context">
            {(["src_ip", "user", "host"] as const).filter((name) => !isEmpty(event.data[name])).map((name) => (
              <LogLink key={name} query={fieldQuery(name, String(event.data[name]))} range={around(row.timestamp, 1)}>
                {`${String(event.data[name])}, one hour around`}
              </LogLink>
            ))}
          </p>
          {canKeep && <KeepInCase row={row} />}
          {canAlerts && <AlertsOf row={row} />}
          <dl className="details">
            {Object.entries(event.data).filter(([k, v]) => !HIDDEN.has(k) && !isEmpty(v)).map(([k, v]) => line(k, v))}
          </dl>
          {extra.length > 0 && (
            <>
              <h3>Other fields</h3>
              <dl className="details">{extra.map(([k, v]) => line(`fields.${k}`, v, k))}</dl>
            </>
          )}
          <h3>Original record</h3>
          <pre className="wrap">{pretty(String(event.data.raw ?? ""))}</pre>
        </>
      )}
    </Dialog>
  );
}

export function EventTable({ rows, onFilter }: { rows: LogRow[]; onFilter?: (term: string) => void }) {
  const [open, setOpen] = useState<LogRow | null>(null);
  return (
    <>
      <div className="table-wrap">
        <table className="rows">
          <thead>
            <tr>
              <th>Time (UTC)</th><th><span className="hidden-text">Severity</span></th><th>Message</th><th>User</th><th>Source</th>
              <th>Destination</th><th>Host</th><th>Log source</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.event_id} onClick={() => setOpen(row)}>
                <td>
                  <button type="button" className="link" onClick={() => setOpen(row)}>
                    {formatMoment(row.timestamp)}
                  </button>
                </td>
                <td><SeverityMark severity={row.severity as Severity} short /></td>
                <td className="message" title={String(row.message)}>
                  {String(row.message)}
                  {!isEmpty(row.threat_indicator) && <span className="tag">Known indicator</span>}
                </td>
                <td>{String(row.user ?? "")}</td>
                <td>{String(row.src_ip ?? "")}</td>
                <td>{String(row.dst_ip ?? "")}{!isEmpty(row.dst_port) && `:${String(row.dst_port)}`}</td>
                <td>{String(row.host ?? "")}</td>
                <td>{String(row.source_name ?? "")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {open && (
        <EventDialog row={open} onClose={() => setOpen(null)}
          onFilter={onFilter && ((term) => {
            setOpen(null);
            onFilter(term);
          })} />
      )}
    </>
  );
}
