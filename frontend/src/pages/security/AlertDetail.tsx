import { skipToken, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { api } from "../../api";
import { DataTable } from "../../components/charts";
import { IntelResults } from "../../components/IntelResults";
import { EventTable } from "../../components/LogTable";
import { AlertState, AlertTable, LogLink, SeverityMark, Techniques } from "../../components/security";
import { ActionButton, Reasons, Score } from "../../components/soc";
import { ErrorNote, Loading, Panel } from "../../components/ui";
import { counted, formatDateTime, formatNumber } from "../../format";
import {
  around, evidenceRange, fieldQuery, STATUS_LABELS, STATUSES,
  type Activity, type Alert, type AlertDetail as Detail, type AlertStatus, type IntelResult, type LogPage, type Rule, type Summary,
} from "../../security";
import type { Chain } from "../../ops";
import { useCan } from "../../session";
import type { Case } from "../../soc";
import { Stages } from "./Chains";
import { NewCaseDialog } from "./Cases";

const ENTITY_LABELS: Record<string, string> = {
  src_ip: "Source address", dst_ip: "Destination address", user: "User", target_user: "Changed account",
  host: "Host", domain: "Domain", file_hash: "File hash", process: "Process", rule_name: "Sensor rule",
};
const ACTIVITY_LABELS: Record<Activity["kind"], string> = {
  created: "Alert raised", status: "Status changed", assignee: "Assigned", note: "Note",
  enrichment: "Threat intelligence", summary: "Summary written",
};

function latest(activity: Activity[], kind: Activity["kind"]): Activity | undefined {
  return [...activity].reverse().find((a) => a.kind === kind);
}

export function SummaryView({ entry, busy, onWrite }: {
  entry: Activity | undefined;
  busy: boolean;
  onWrite?: () => void;
}) {
  const summary = entry?.data as unknown as Summary | undefined;
  return (
    <Panel title="Summary" actions={onWrite && (
      <button type="button" disabled={busy} onClick={onWrite}>
        {busy ? "Writing" : entry ? "Write again" : "Write summary"}
      </button>
    )}>
      {!summary && <p className="hint">A summary reads the events behind this alert and shows every query it used.</p>}
      {summary && (
        <>
          <p className="prose">{summary.text}</p>
          <p className="hint">
            {summary.note || (summary.written_by === "model" ? "Written by a language model." : "Written by fixed rules from the results below.")}
            {" "}{entry && formatDateTime(entry.ts)} UTC
          </p>
          {summary.findings.map((finding) => (
            <details className="sql" key={finding.label}>
              <summary>{finding.label}<span>{counted(finding.rows.length, "row")}</span></summary>
              <DataTable columns={finding.columns} rows={finding.rows} />
              <pre>{finding.sql}</pre>
            </details>
          ))}
        </>
      )}
    </Panel>
  );
}

function Evidence({ alert }: { alert: Alert }) {
  const [step, setStep] = useState(0);
  const evidence = alert.evidence[step];
  const events = useQuery({
    queryKey: ["evidence", alert.id, step, evidence],
    queryFn: evidence
      ? () => api.post<LogPage>("/logs/search", {
          range: evidenceRange(evidence), query: evidence.query, descending: false, page_size: 20,
        })
      : skipToken,
  });
  if (!evidence) return null;
  return (
    <Panel title="Events" className="flush"
      actions={<LogLink query={evidence.query} range={evidenceRange(evidence)}>Open in log search</LogLink>}>
      {alert.evidence.length > 1 && (
        <div className="tabs inset" role="group" aria-label="Step">
          {alert.evidence.map((e, i) => (
            <button key={e.label} type="button" aria-pressed={i === step} onClick={() => setStep(i)}>
              {e.label}, {counted(e.count, "event")}
            </button>
          ))}
        </div>
      )}
      <p className="inset"><code>{evidence.query}</code></p>
      <ErrorNote error={events.error} retry={() => void events.refetch()} />
      {events.isPending && <Loading />}
      {events.data && <EventTable rows={events.data.rows} />}
      {events.data && events.data.total > events.data.rows.length && (
        <p className="hint inset-bottom">The first {events.data.rows.length} of {formatNumber(events.data.total)} events.</p>
      )}
    </Panel>
  );
}

function WorkForm({ alert, onDone }: { alert: Alert; onDone: () => void }) {
  const [status, setStatus] = useState<AlertStatus>(alert.status);
  const [assignee, setAssignee] = useState(alert.assignee);
  const [note, setNote] = useState("");
  const people = useQuery({
    queryKey: ["people"],
    queryFn: () => api.get<{ email: string; name: string }[]>("/alerts/people"),
  });
  const save = useMutation({
    mutationFn: () => api.patch(`/alerts/${alert.id}`, {
      ...(status !== alert.status && { status }),
      ...(assignee !== alert.assignee && { assignee }),
      note,
    }),
    onSuccess: () => {
      setNote("");
      onDone();
    },
  });
  const unchanged = status === alert.status && assignee === alert.assignee && !note.trim();
  return (
    <Panel title="Work on this alert">
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <div className="field">
          <label htmlFor="alert-status">Status</label>
          <select id="alert-status" value={status} onChange={(e) => setStatus(e.target.value as AlertStatus)}>
            {STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABELS[s]}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="alert-assignee">Assigned to</label>
          <select id="alert-assignee" value={assignee} onChange={(e) => setAssignee(e.target.value)}>
            <option value="">Nobody</option>
            {people.data?.map((p) => <option key={p.email} value={p.email}>{p.name}</option>)}
            {alert.assignee && !people.data?.some((p) => p.email === alert.assignee) && (
              <option value={alert.assignee}>{alert.assignee}</option>
            )}
          </select>
        </div>
        <div className="field">
          <label htmlFor="alert-note">Note</label>
          <textarea id="alert-note" className="text" rows={3} maxLength={5000} value={note}
            onChange={(e) => setNote(e.target.value)} />
        </div>
        <ErrorNote error={save.error} />
        <button type="submit" className="primary" disabled={unchanged || save.isPending}>
          {save.isPending ? "Saving" : "Save"}
        </button>
      </form>
    </Panel>
  );
}

export default function AlertDetail() {
  const { id = "" } = useParams();
  const client = useQueryClient();
  const canWork = useCan("alerts:write");
  const detail = useQuery({
    queryKey: ["alert", id],
    queryFn: () => api.get<Detail>(`/alerts/${encodeURIComponent(id)}`),
    refetchInterval: 60_000,
  });
  const reload = () => {
    void client.invalidateQueries({ queryKey: ["alert", id] });
    void client.invalidateQueries({ queryKey: ["alerts"] });
  };
  const canCases = useCan("cases:write");
  const [opening, setOpening] = useState(false);
  const inCase = useQuery({
    queryKey: ["alert", id, "case"], enabled: useCan("cases:read"),
    queryFn: () => api.get<Case | null>(`/cases/by-alert/${encodeURIComponent(id)}`),
  });
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => api.get<Rule[]>("/detections"), enabled: useCan("detections:read") });
  const chain = useQuery({ queryKey: ["chains", "of", id], queryFn: () => api.get<Chain | null>(`/chains/by-alert/${encodeURIComponent(id)}`) });
  const canAsk = useCan("assistant:use");
  const go = useNavigate();
  const summarize = useMutation({ mutationFn: () => api.post(`/alerts/${id}/summary`), onSuccess: reload });
  const enrich = useMutation({ mutationFn: () => api.post(`/alerts/${id}/enrich`), onSuccess: reload });

  if (detail.isPending) return <Loading height={400} />;
  if (detail.isError) return <ErrorNote error={detail.error} retry={() => void detail.refetch()} />;
  const { alert, activity, related } = detail.data;
  const lookups = latest(activity, "enrichment");
  const rule = rules.data?.find((r) => r.id === alert.rule_id);
  const outside = alert.entities.src_ip?.[0];
  const target = outside ? { kind: "block_ip", target: outside } : undefined;
  const intel = (lookups?.data ?? {}) as { results?: IntelResult[]; errors?: string[] };
  const response = String(activity.find((a) => a.kind === "created")?.data.response ?? "");
  const notes = activity.filter((a) => a.kind !== "summary" && a.kind !== "enrichment");
  return (
    <>
      <p><Link to="/alerts">Alerts</Link></p>
      <header className="page-head">
        <h1>{alert.title}</h1>
        <div className="actions">
          {canAsk && <button type="button" onClick={() => go(`/assistant?alert=${alert.id}`)}>Ask the assistant</button>}
          <ActionButton alertId={alert.id} suggested={target} />
          {canCases && !inCase.data && <button type="button" className="primary" onClick={() => setOpening(true)}>Open a case</button>}
          {inCase.data && <Link to={`/cases/${inCase.data.id}`}>Case #{inCase.data.number}</Link>}
        </div>
      </header>
      {opening && <NewCaseDialog alerts={[alert.id]} title={alert.title} onClose={() => setOpening(false)} />}
      <p className="alert-facts">
        <SeverityMark severity={alert.severity} />
        <AlertState status={alert.status} />
        <span>{counted(alert.event_count, "event")}</span>
        <span>{formatDateTime(alert.first_seen)} to {formatDateTime(alert.last_seen)} UTC</span>
        {alert.mitre.length > 0 && <Techniques ids={alert.mitre} />}
      </p>
      {chain.data && (
        <Panel title={<>Part of an <Link to={`/chains/${chain.data.id}`}>attack chain</Link></>} actions={<Score value={chain.data.score} />}>
          <Stages chain={chain.data} />
          <p className="hint">{counted(chain.data.alert_ids.length, "alert")} share a user, a computer or an address, and follow each other through these tactics.</p>
        </Panel>
      )}
      <div className="with-side">
        <div className="stack">
          <Panel title="Why this was raised">
            <p className="prose">{alert.description}</p>
            {rule?.investigation && <><h3>How to investigate</h3><p className="prose">{rule.investigation}</p></>}
            {rule?.false_positives && <><h3>Harmless causes</h3><p className="prose">{rule.false_positives}</p></>}
            {response && (
              <>
                <h3>What to do</h3>
                <p className="prose">{response}</p>
              </>
            )}
          </Panel>
          <ErrorNote error={summarize.error} />
          <SummaryView entry={latest(activity, "summary")} busy={summarize.isPending}
            onWrite={canWork ? () => summarize.mutate() : undefined} />
          <Evidence alert={alert} />
          <Panel title="Threat intelligence" actions={canWork && (
            <button type="button" disabled={enrich.isPending} onClick={() => enrich.mutate()}>
              {enrich.isPending ? "Looking up" : lookups ? "Look up again" : "Look up"}
            </button>
          )}>
            <ErrorNote error={enrich.error} />
            {alert.threat_score > 0 && (
              <p>Events in this alert match your indicator list, with a score of {alert.threat_score}.</p>
            )}
            {!lookups && <p className="hint">Outside addresses, domains and file hashes have not been looked up yet.</p>}
            {lookups && <IntelResults results={intel.results ?? []} errors={intel.errors ?? []} />}
          </Panel>
          {related.length > 0 && (
            <Panel title="Related alerts" className="flush"><AlertTable alerts={related} compact /></Panel>
          )}
        </div>
        <div className="stack">
          {canWork && <WorkForm key={`${alert.status}${alert.assignee}`} alert={alert} onDone={reload} />}
          <Panel title="Risk">
            <Score value={alert.risk_score} />
            <Reasons reasons={alert.risk_reasons} />
            <p className="hint">The rule is right about {alert.confidence}% of the time, by its author's estimate.</p>
          </Panel>
          <Panel title="Involved">
            <dl className="entities">
              {Object.entries(alert.entities).map(([name, values]) => (
                <div key={name}>
                  <dt>{ENTITY_LABELS[name] ?? name}</dt>
                  {values.slice(0, 8).map((value) => (
                    <dd key={value}>
                      <LogLink query={fieldQuery(name, value)}
                        range={{ start: around(alert.first_seen, 24).start, end: around(alert.last_seen, 24).end }}>
                        {value}
                      </LogLink>
                    </dd>
                  ))}
                  {values.length > 8 && <dd className="hint">{values.length - 8} more</dd>}
                </div>
              ))}
            </dl>
          </Panel>
          <Panel title="History">
            <ol className="history">
              {notes.map((entry) => (
                <li key={entry.id}>
                  <strong>{ACTIVITY_LABELS[entry.kind]}</strong>
                  <span>{entry.text}</span>
                  <span className="hint">{entry.actor}, {formatDateTime(entry.ts)}</span>
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      </div>
    </>
  );
}
