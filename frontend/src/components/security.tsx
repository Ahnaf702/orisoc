import { Link } from "react-router-dom";

import { formatMoment, formatNumber } from "../format";
import { ago, logLink, SEVERITIES, STATUS_LABELS, type Alert, type AlertStatus, type Severity } from "../security";
import { Score } from "./soc";
import { Status } from "./ui";

/** Four steps and the word, so that severity is readable without color. */
export function SeverityMark({ severity, short = false }: { severity: Severity; short?: boolean }) {
  const label = severity.charAt(0).toUpperCase() + severity.slice(1);
  const steps = 4 - SEVERITIES.indexOf(severity);
  return (
    <span className={`severity severity-${severity}`} title={short ? label : undefined}>
      <svg viewBox="0 0 19 12" aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <rect key={i} x={i * 5} y={9 - i * 3} width={4} height={3 + i * 3}
            className={i < steps ? "step-on" : "step-off"} />
        ))}
      </svg>
      <span className={short ? "hidden-text" : undefined}>{label}</span>
    </span>
  );
}

const STATUS_KIND: Record<AlertStatus, "good" | "warn" | "idle" | "new"> = {
  new: "new", investigating: "warn", resolved: "good", false_positive: "idle",
};
export function AlertState({ status }: { status: AlertStatus }) {
  return <Status kind={STATUS_KIND[status]}>{STATUS_LABELS[status]}</Status>;
}

/** Open alerts per severity. Each number opens the matching list. */
export function OpenAlerts({ counts, linked }: { counts: Partial<Record<Severity, number>>; linked: boolean }) {
  return (
    <ul className="open-alerts">
      {SEVERITIES.map((severity) => {
        const count = counts[severity] ?? 0;
        const content = (
          <>
            <strong>{formatNumber(count)}</strong>
            <SeverityMark severity={severity} />
          </>
        );
        return (
          <li key={severity} className={count ? undefined : "none"}>
            {linked ? <Link to={`/alerts?severity=${severity}`}>{content}</Link> : <span>{content}</span>}
          </li>
        );
      })}
    </ul>
  );
}

export function AlertTable({ alerts, compact = false, chosen, onChoose }: { alerts: Alert[]; compact?: boolean; chosen?: string[]; onChoose?: (ids: string[]) => void }) {
  const all = alerts.map((a) => a.id);
  return (
    <div className="table-wrap">
      <table className="alerts">
        <thead>
          <tr>
            {onChoose && <th><input type="checkbox" aria-label="Choose all alerts of this page" checked={chosen?.length === all.length} onChange={(e) => onChoose(e.target.checked ? all : [])} /></th>}
            <th>Severity</th>
            <th>Alert</th>
            <th>Risk</th>
            <th>Status</th>
            {!compact && <th>Assigned to</th>}
            {!compact && <th className="num">Events</th>}
            <th>Last event (UTC)</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.id}>
              {onChoose && <td><input type="checkbox" aria-label={`Choose ${alert.title}`} checked={chosen?.includes(alert.id) ?? false} onChange={(e) => onChoose(e.target.checked ? [...(chosen ?? []), alert.id] : (chosen ?? []).filter((id) => id !== alert.id))} /></td>}
              <td><SeverityMark severity={alert.severity} /></td>
              <td className="wrap">
                <Link to={`/alerts/${alert.id}`}>{alert.title}</Link>
                {alert.threat_score > 0 && <span className="tag">Known indicator</span>}
              </td>
              <td><Score value={alert.risk_score} reasons={alert.risk_reasons} /></td>
              <td><AlertState status={alert.status} /></td>
              {!compact && <td>{alert.assignee || <span className="quiet-text">Nobody</span>}</td>}
              {!compact && <td className="num">{formatNumber(alert.event_count)}</td>}
              <td title={ago(alert.last_seen)}>{formatMoment(alert.last_seen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Techniques({ ids }: { ids: string[] }) {
  return (
    <span className="techniques">
      {ids.map((id) => (
        <a key={id} href={`https://attack.mitre.org/techniques/${id.replace(".", "/")}/`} target="_blank"
          rel="noreferrer">{id}</a>
      ))}
    </span>
  );
}

export function LogLink(props: { query: string; range?: { start: string; end: string }; children: string }) {
  return <Link to={logLink(props.query, props.range)}>{props.children}</Link>;
}
