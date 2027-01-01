import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { api } from "../../api";
import { SeverityMark, Techniques } from "../../components/security";
import { ActionButton, ActionState, AnalysisView, DownloadButton, PersonSelect, Score, Times } from "../../components/soc";
import { Empty, ErrorNote, Field, Loading, Panel } from "../../components/ui";
import { counted, formatDateTime } from "../../format";
import { evidenceLabel, evidenceRange, logLink, SEVERITIES, type Severity } from "../../security";
import type { RelatedCase } from "../../ops";
import { useCan } from "../../session";
import {
  CASE_LABELS, CASE_STATUSES, LEVELS, RESOLUTIONS,
  type Analysis, type Case, type CaseDetail as Detail, type CaseStatus, type Evidence,
} from "../../soc";
import { CaseState } from "./Cases";
import { CaseTimers } from "./ServiceLevels";

import { Keeping, Tasks, Tickets } from "../governance/CaseWork";
import { AskComputer } from "../governance/Outside";

const ACTIVITY: Record<string, string> = {
  created: "Case opened", ticket: "Ticket", task: "Task", archive: "Archived", compartment: "Compartment changed", playbook: "Playbook", alert: "Alert added", alert_removed: "Alert removed", evidence: "Evidence kept", note: "Note",
  status: "Status changed", closed: "Closed", assignee: "Assigned", escalation: "Escalated", analysis: "Analysis written",
  step: "Step reached", pause: "Paused", resume: "Goes on",
  response: "Response action", severity: "Severity changed", title: "Title changed", description: "Description changed",
};

function Related({ id }: { id: string }) {
  const related = useQuery({ queryKey: ["case", id, "related"], queryFn: () => api.get<RelatedCase[]>(`/cases/${id}/related`) });
  if (!related.data?.length) return null;
  return (
    <Panel title="Related cases">
      <ul className="history">
        {related.data.map((r) => (
          <li key={r.case.id}>
            <Link to={`/cases/${r.case.id}`}>#{r.case.number} {r.case.title}</Link>
            <CaseState status={r.case.status} />
            <span className="hint">{r.reasons.slice(0, 3).join("; ")}</span>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function WorkForm({ item, onDone }: { item: Case; onDone: () => void }) {
  const [form, setForm] = useState({
    status: item.status, assignee: item.assignee, escalation: item.escalation, severity: item.severity,
    resolution: item.resolution, closing_note: "", note: "", for_desk: false,
  });
  const save = useMutation({
    mutationFn: () => {
      const change: Record<string, unknown> = {};
      for (const name of ["status", "assignee", "escalation", "severity"] as const) {
        if (form[name] !== item[name]) change[name] = form[name];
      }
      if (form.status === "closed" && item.status !== "closed") {
        change.resolution = form.resolution || null;
        change.closing_note = form.closing_note;
      }
      if (form.note.trim()) Object.assign(change, { note: form.note, ...(form.for_desk && { for_desk: true }) });
      return api.patch(`/cases/${item.id}`, change);
    },
    onSuccess: onDone,
  });
  const closing = form.status === "closed" && item.status !== "closed";
  const isClosed = item.status === "closed";
  return (
    <Panel title="Work on this case">
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <Field label="Status">
          {(id) => (
            <select id={id} value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value as CaseStatus })}>
              {CASE_STATUSES.map((s) => <option key={s} value={s}>{CASE_LABELS[s]}</option>)}
            </select>
          )}
        </Field>
        {closing && (
          <>
            <Field label="What was it?">
              {(id) => (
                <select id={id} required value={form.resolution} onChange={(e) => setForm({ ...form, resolution: e.target.value as Case["resolution"] })}>
                  <option value="">Choose</option>
                  {Object.entries(RESOLUTIONS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                </select>
              )}
            </Field>
            <Field label="Closing note" hint="What happened, and what was done about it">
              {(id) => <textarea id={id} className="text" rows={3} required maxLength={10000} value={form.closing_note} onChange={(e) => setForm({ ...form, closing_note: e.target.value })} />}
            </Field>
          </>
        )}
        {!isClosed && (
          <>
            <Field label="Assigned to">{(id) => <PersonSelect id={id} value={form.assignee} onChange={(assignee) => setForm({ ...form, assignee })} />}</Field>
            <div className="form-row">
              <Field label="Level">
                {(id) => (
                  <select id={id} value={form.escalation} onChange={(e) => setForm({ ...form, escalation: Number(e.target.value) })}>
                    {Object.entries(LEVELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                  </select>
                )}
              </Field>
              <Field label="Severity">
                {(id) => (
                  <select id={id} value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value as Severity })}>
                    {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
                  </select>
                )}
              </Field>
            </div>
          </>
        )}
        <Field label="Note">{(id) => <textarea id={id} className="text" rows={3} maxLength={10000} value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} />}</Field>
        <label className="check"><input type="checkbox" checked={form.for_desk} onChange={(e) => setForm({ ...form, for_desk: e.target.checked })} />Also send this note to the linked ticket</label>
        <ErrorNote error={save.error} />
        <button type="submit" className="primary" disabled={save.isPending}>{closing ? "Close case" : "Save"}</button>
      </form>
    </Panel>
  );
}

function EvidenceList({ items, caseId, canWork, onDone }: { items: Evidence[]; caseId: string; canWork: boolean; onDone: () => void }) {
  const [kind, setKind] = useState<"text" | "link" | "indicator">("text");
  const [value, setValue] = useState("");
  const add = useMutation({
    mutationFn: () => api.post(`/cases/${caseId}/evidence`, { kind, value }),
    onSuccess: () => {
      setValue("");
      onDone();
    },
  });
  return (
    <Panel title="Evidence">
      <p className="hint">A copy that stays after the logs are deleted. The fingerprint shows whether it was changed. Add events from the log search.</p>
      {items.map((e) => (
        <details className="sql" key={e.id}>
          <summary>{e.title}<span>{e.added_by}, {formatDateTime(e.added_at)}</span></summary>
          <pre className="wrap">{e.kind === "event" ? JSON.stringify(e.content, null, 2) : String(e.content.value ?? "")}</pre>
          <p className="hint">SHA-256 <code>{e.sha256}</code></p>
        </details>
      ))}
      {canWork && (
        <form className="search" onSubmit={(event: FormEvent) => {
          event.preventDefault();
          add.mutate();
        }}>
          <select aria-label="Kind of evidence" value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
            <option value="text">Text</option>
            <option value="link">Link</option>
            <option value="indicator">Indicator</option>
          </select>
          <input aria-label="Evidence" className="grow" required maxLength={20000} value={value} onChange={(e) => setValue(e.target.value)} />
          <button type="submit" disabled={add.isPending}>Keep</button>
        </form>
      )}
      <ErrorNote error={add.error} />
    </Panel>
  );
}

export default function CaseDetail() {
  const { id = "" } = useParams();
  const client = useQueryClient();
  const canWork = useCan("cases:write");
  const canAsk = useCan("assistant:use");
  const canReport = useCan("exports:read");
  const go = useNavigate();
  const detail = useQuery({ queryKey: ["case", id], queryFn: () => api.get<Detail>(`/cases/${encodeURIComponent(id)}`), refetchInterval: 60_000 });
  const reload = () => {
    void client.invalidateQueries({ queryKey: ["case", id] });
    void client.invalidateQueries({ queryKey: ["cases"] });
  };
  const analyze = useMutation({ mutationFn: () => api.post<Analysis>(`/cases/${id}/analysis`), onSuccess: reload });
  const report = useMutation({ mutationFn: () => api.post<{ id: string }>(`/cases/${id}/report`) });
  if (detail.isPending) return <Loading height={400} />;
  if (detail.isError) return <ErrorNote error={detail.error} retry={() => void detail.refetch()} />;
  const { case: item, alerts, evidence, activity, actions, timeline } = detail.data;
  const analysis = [...activity].reverse().find((a) => a.kind === "analysis")?.data as unknown as Analysis | undefined;
  const attacker = alerts.map((a) => a.entities.src_ip?.[0]).find(Boolean);
  return (
    <>
      <p><Link to="/cases">Cases</Link></p>
      <header className="page-head">
        <h1>#{item.number} {item.title}</h1>
        <div className="actions">
          {canAsk && <button type="button" onClick={() => go(`/assistant?case=${item.id}`)}>Ask the assistant</button>}
          <ActionButton caseId={item.id} suggested={attacker ? { kind: "block_ip", target: attacker } : undefined} />
          {canReport && (
            <>
              <button type="button" disabled={report.isPending} onClick={() => report.mutate()}>{report.isPending ? "Writing" : "Write report"}</button>
              <DownloadButton path={`/cases/${item.id}/package`} name={`case-${item.number}.zip`}>Evidence package</DownloadButton>
              <DownloadButton path={`/cases/${item.id}/package?redact=true`} name={`case-${item.number}-redacted.zip`}>Without names</DownloadButton>
            </>
          )}
        </div>
      </header>
      <ErrorNote error={report.error} />
      {report.data && (
        <p className="note">The report is ready.
          <DownloadButton path={`/reports/${report.data.id}.pdf`} name={`case-${item.number}.pdf`}>PDF</DownloadButton>
          <DownloadButton path={`/reports/${report.data.id}.csv`} name={`case-${item.number}.csv`}>CSV</DownloadButton>
        </p>
      )}
      <p className="alert-facts">
        <SeverityMark severity={item.severity} />
        <CaseState status={item.status} />
        <Score value={item.risk_score} />
        <span>{LEVELS[item.escalation]}</span>
        <span>{item.assignee || "Nobody"} works on it</span>
        {item.mitre.length > 0 && <Techniques ids={item.mitre} />}
      </p>
      <div className="with-side">
        <div className="stack">
          {(item.description || item.closing_note) && (
            <Panel>
              {item.description && <p className="prose">{item.description}</p>}
              {item.closing_note && <p className="prose"><strong>{item.resolution ? RESOLUTIONS[item.resolution] : "Closed"}.</strong> {item.closing_note}</p>}
            </Panel>
          )}
          <CaseTimers id={item.id} isClosed={item.status === "closed"} />
          <Panel title="What happened" className="flush">
            {timeline.length === 0 ? <Empty>Add alerts or events to see the order of things.</Empty> : (
              <ol className="timeline">
                {timeline.map((entry) => (
                  <li key={`${entry.kind}${String(entry.ref)}${entry.at}`} className={`timeline-${entry.kind}`}>
                    <span className="when"><Times at={entry.at} /></span>
                    <span>
                      {entry.kind === "alert" ? <Link to={`/alerts/${String(entry.ref)}`}>{entry.title}</Link> : entry.title}
                      <span className="sub">
                        {entry.kind === "alert" ? counted(Number(entry.count), "event") : "Kept event"}
                        {entry.until && entry.until !== entry.at && `, until ${formatDateTime(entry.until)}`}
                      </span>
                    </span>
                    <SeverityMark severity={entry.severity as Severity} short />
                  </li>
                ))}
              </ol>
            )}
          </Panel>
          <Panel title="Analysis" actions={canAsk && item.status !== "closed" && (
            <button type="button" disabled={analyze.isPending} onClick={() => analyze.mutate()}>
              {analyze.isPending ? "Analyzing" : analysis ? "Analyze again" : "Analyze"}
            </button>
          )}>
            <ErrorNote error={analyze.error} />
            {analysis ? <AnalysisView analysis={analysis} /> : <p className="hint">Reads the events behind the alerts of this case. It never starts an action.</p>}
          </Panel>
          <Panel title="Events behind the alerts">
            {alerts.length === 0 ? <Empty>This case has no alerts.</Empty> : (
              <ul className="bullets">
                {alerts.flatMap((a) => a.evidence.map((e) => (
                  <li key={a.id + e.label}><Link to={logLink(e.query, evidenceRange(e))}>{a.title}</Link>{" "}<span className="hint">{evidenceLabel(e)}</span></li>
                )))}
              </ul>
            )}
          </Panel>
          <EvidenceList items={evidence} caseId={item.id} canWork={canWork && item.status !== "closed"} onDone={reload} />
        </div>
        <div className="stack">
          {canWork && <WorkForm key={item.updated_at} item={item} onDone={reload} />}
          <Tasks caseId={item.id} isClosed={item.status === "closed"} />
          <Tickets caseId={item.id} />
          <AskComputer caseId={item.id} />
          <Keeping caseId={item.id} compartment={item.compartment ?? ""} />
          <Related id={item.id} />
          <Panel title="Response actions" actions={<Link to="/response">All</Link>}>
            {actions.length === 0 ? <p className="hint">None yet.</p> : (
              <ul className="history">
                {actions.map((a) => (
                  <li key={a.id}><strong>{a.kind.replaceAll("_", " ")}</strong><span>{a.target}</span><ActionState action={a} /></li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="History">
            <ol className="history">
              {[...activity].reverse().map((entry) => (
                <li key={entry.id}>
                  <strong>{ACTIVITY[entry.kind] ?? entry.kind}</strong>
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
