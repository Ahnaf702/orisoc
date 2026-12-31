import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "../../api";
import { LogLink } from "../../components/security";
import { Rows } from "../../components/soc";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime, formatNumber } from "../../format";
import {
  ago, fieldQuery,
  type LogSource, type ParserInfo, type ServiceState, type SourceInput, type UnassignedSender,
} from "../../security";
import { useCan } from "../../session";
import { Inputs, Routing } from "./Inputs";
import { Parsers } from "./Parsers";

const STATES = {
  active: { kind: "good", label: "Receiving" }, waiting: { kind: "idle", label: "No logs yet" },
  silent: { kind: "bad", label: "Silent" }, off: { kind: "idle", label: "Off" },
} as const;
export const NEW_SOURCE: SourceInput = {
  name: "", transport: "syslog", parser: "auto", senders: [], timezone: "UTC", retention_days: 90,
  silent_minutes: 0, is_enabled: true, integration: "", signature_header: "", signature_secret: "",
};

function Key({ value }: { value: string }) {
  const command = `curl -sS "${window.location.origin}/api/v1/logs" \\
  -H "Authorization: Bearer ${value}" \\
  --data-binary '{"message": "It works", "host": "test"}'`;
  const hook = `${window.location.origin}/api/v1/hooks/${value}`;
  return (
    <div className="report">
      <p className="note note-warn">Copy the key now. It is not shown again.</p>
      <pre className="wrap">{value}</pre>
      <h3>Try it</h3>
      <pre>{command}</pre>
      <button type="button" onClick={() => void navigator.clipboard?.writeText(value)}>Copy key</button>
      <h3>For products that send webhooks</h3>
      <p className="hint">Enter this address there. It contains the key, so treat it like a password.</p>
      <pre className="wrap">{hook}</pre>
      <h3>For products that send to an HTTP event collector</h3>
      <pre className="wrap">{`URL    ${window.location.origin}/services/collector\nToken  ${value}`}</pre>
    </div>
  );
}

export function SourceDialog({ source, draft: start, onClose }: { source: LogSource | null; draft: SourceInput; onClose: () => void }) {
  const canEdit = useCan("sources:write");
  const client = useQueryClient();
  const [draft, setDraft] = useState(start);
  const [senders, setSenders] = useState(start.senders.join("\n"));
  const [applyToExisting, setApply] = useState(false);
  const [confirming, setConfirming] = useState<"key" | "delete" | null>(null);
  const [key, setKey] = useState("");
  const parsers = useQuery({ queryKey: ["parsers"], queryFn: () => api.get<ParserInfo[]>("/parsers") });
  const reload = () => {
    void client.invalidateQueries({ queryKey: ["sources"] });
    void client.invalidateQueries({ queryKey: ["unassigned"] });
    void client.invalidateQueries({ queryKey: ["integrations"] });
  };
  const save = useMutation({
    mutationFn: async () => {
      const body = { ...draft, senders: draft.transport === "syslog" ? senders.split(/[\s,]+/).filter(Boolean) : [] };
      if (source) {
        await api.put(`/sources/${source.id}?apply_retention_to_existing=${applyToExisting}`, body);
        return "";
      }
      return (await api.post<{ key: string }>("/sources", body)).key;
    },
    onSuccess: (created) => {
      reload();
      if (created) setKey(created);
      else onClose();
    },
  });
  const rotate = useMutation({
    mutationFn: () => api.post<{ key: string }>(`/sources/${source?.id ?? ""}/key`),
    onSuccess: (result) => {
      setKey(result.key);
      setConfirming(null);
    },
  });
  const remove = useMutation({
    mutationFn: () => api.delete(`/sources/${source?.id ?? ""}`),
    onSuccess: () => {
      reload();
      onClose();
    },
  });
  return (
    <Dialog title={source ? source.name : "Add log source"} onClose={onClose}>
      {key ? <Key value={key} /> : (
        <form onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate();
        }}>
          <fieldset disabled={!canEdit}>
            <Field label="Name">{(id) => <input id={id} required minLength={2} maxLength={80} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />}</Field>
            <Field label="How do the logs arrive?">
              {(id) => (
                <select id={id} disabled={source !== null} value={draft.transport} onChange={(e) => setDraft({ ...draft, transport: e.target.value as SourceInput["transport"] })}>
                  <option value="syslog">Syslog, from servers and network devices</option>
                  <option value="http">HTTPS, from an agent, a forwarder or a webhook with a key</option>
                </select>
              )}
            </Field>
            {draft.transport === "syslog" && (
              <Field label="Sent from" hint="One address or network per line, such as 10.0.0.1 or 10.0.1.0/24">
                {(id) => <textarea id={id} required rows={3} value={senders} onChange={(e) => setSenders(e.target.value)} />}
              </Field>
            )}
            {draft.transport === "http" && (
              <details className="sql">
                <summary>Check the signature of webhooks</summary>
                <div className="form-row help">
                  <Field label="Header with the signature" hint="For example X-Hub-Signature-256">
                    {(id) => <input id={id} maxLength={60} spellCheck={false} value={draft.signature_header} onChange={(e) => setDraft({ ...draft, signature_header: e.target.value })} />}
                  </Field>
                  <Field label="Credential with the secret" hint="HMAC-SHA256 of the body">
                    {(id) => <input id={id} maxLength={100} spellCheck={false} value={draft.signature_secret} onChange={(e) => setDraft({ ...draft, signature_secret: e.target.value })} />}
                  </Field>
                </div>
              </details>
            )}
            <Field label="Format">
              {(id) => (
                <select id={id} value={draft.parser} onChange={(e) => setDraft({ ...draft, parser: e.target.value })}>
                  <option value="auto">Recognize automatically</option>
                  {parsers.data?.map((p) => <option key={p.name} value={p.name}>{p.title}</option>)}
                </select>
              )}
            </Field>
            <div className="form-row">
              <Field label="Time zone" hint="For logs that do not say it">{(id) => <input id={id} required value={draft.timezone} onChange={(e) => setDraft({ ...draft, timezone: e.target.value })} />}</Field>
              <Field label="Keep for, days">{(id) => <input id={id} type="number" min={1} max={3650} required value={draft.retention_days} onChange={(e) => setDraft({ ...draft, retention_days: Number(e.target.value) })} />}</Field>
              <Field label="Alert when silent, minutes" hint="0 is never">{(id) => <input id={id} type="number" min={0} max={43200} required value={draft.silent_minutes} onChange={(e) => setDraft({ ...draft, silent_minutes: Number(e.target.value) })} />}</Field>
            </div>
            {source && draft.retention_days !== source.retention_days && (
              <label className="check">
                <input type="checkbox" checked={applyToExisting} onChange={(e) => setApply(e.target.checked)} />
                Also change events that are stored already
              </label>
            )}
            <label className="check">
              <input type="checkbox" checked={draft.is_enabled} onChange={(e) => setDraft({ ...draft, is_enabled: e.target.checked })} />
              Accept logs from this source
            </label>
          </fieldset>
          <ErrorNote error={save.error ?? rotate.error ?? remove.error} />
          {canEdit && (
            <div className="actions">
              <button type="submit" className="primary" disabled={save.isPending}>{save.isPending ? "Saving" : source ? "Save" : "Add log source"}</button>
              {source?.transport === "http" && (
                <button type="button" onClick={() => (confirming === "key" ? rotate.mutate() : setConfirming("key"))}>
                  {confirming === "key" ? "Replace key, the old one stops" : `New key (now ends in ${source.key_hint})`}
                </button>
              )}
              {source && (
                <button type="button" className="danger" onClick={() => (confirming === "delete" ? remove.mutate() : setConfirming("delete"))}>
                  {confirming === "delete" ? "Delete, events stay" : "Delete"}
                </button>
              )}
            </div>
          )}
        </form>
      )}
    </Dialog>
  );
}

function Collector() {
  const services = useQuery({ queryKey: ["services"], queryFn: () => api.get<ServiceState[]>("/soc/services"), refetchInterval: 15_000 });
  if (!services.data) return null;
  const number = (state: ServiceState, name: string) => Number(state.stats[name] ?? 0);
  return (
    <Panel title="Services">
      {services.data.length === 0 && <Empty>The collector and the detector have not reported yet.</Empty>}
      {services.data.map((s) => (
        <div className="dataset" key={s.service + s.instance}>
          <div>
            <h3>{{ collector: "Syslog collector", detector: "Detection", opencti: "OpenCTI sync", inputs: "Inputs" }[s.service] ?? s.service}</h3>
            <p>
              {s.service === "collector"
                ? `${formatNumber(number(s, "events_per_second"))} events a second, ${formatNumber(number(s, "spooled_batches"))} batches waiting on disk, ${formatNumber(number(s, "dropped"))} dropped`
                : s.service === "inputs" ? `${formatNumber(number(s, "inputs"))} inputs are read`
                  : s.service === "detector" ? `Last run took ${number(s, "run_seconds")} seconds`
                  : s.stats.error ? String(s.stats.error) : `${formatNumber(number(s, "indicators"))} indicators in the last sync`}
            </p>
          </div>
          <Status kind={s.is_healthy ? "good" : "bad"}>{s.is_healthy ? "Running" : `Last seen ${ago(s.last_seen).toLowerCase()}`}</Status>
        </div>
      ))}
    </Panel>
  );
}

interface SourceProblem { source_name: string; source_type: string; kind: string; subject: string; text: string; details: { rules?: string[] }; since: string; resolved_at: string | null }

/** Sources that still send, but not what the rules need. */
function Problems() {
  const problems = useQuery({ queryKey: ["source-problems"], queryFn: () => api.get<SourceProblem[]>("/source-problems"), refetchInterval: 60_000 });
  if (!problems.data?.length) return <ErrorNote error={problems.error} />;
  return (
    <Panel title="Changes in what sources send" className="flush">
      <Rows head={["Source", "What changed", "Rules that depend on it", "Since (UTC)", "State"]} empty="" rows={problems.data.map((p) => ({ key: `${p.source_name}${p.source_type}${p.kind}${p.subject}${p.since}`, cells: [
        p.source_name, p.text, p.details.rules?.length ? <span key="r" className="wrap-text" title={p.details.rules.join(", ")}>{p.details.rules.slice(0, 4).join(", ")}{p.details.rules.length > 4 && ` and ${p.details.rules.length - 4} more`}</span> : "",
        formatDateTime(p.since), p.resolved_at ? <Status key="s" kind="good">Over</Status> : <Status key="s" kind="bad">Open</Status>,
      ] }))} />
    </Panel>
  );
}

export default function Sources() {
  const canEdit = useCan("sources:write");
  const [open, setOpen] = useState<{ source: LogSource | null; draft: SourceInput } | null>(null);
  const sources = useQuery({ queryKey: ["sources"], queryFn: () => api.get<LogSource[]>("/sources"), refetchInterval: 30_000 });
  const unassigned = useQuery({ queryKey: ["unassigned"], queryFn: () => api.get<UnassignedSender[]>("/sources/unassigned"), refetchInterval: 30_000 });
  return (
    <>
      <header className="page-head">
        <h1>Log sources</h1>
        {canEdit && <button type="button" className="primary" onClick={() => setOpen({ source: null, draft: NEW_SOURCE })}>Add log source</button>}
      </header>
      <ErrorNote error={sources.error ?? unassigned.error} retry={() => void sources.refetch()} />
      <Problems />
      {unassigned.data && unassigned.data.length > 0 && (
        <Panel title="Unknown senders" className="flush">
          <p className="hint inset">These logs are stored, but the sender does not belong to a log source yet.</p>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Sender</th><th>Looks like</th><th className="num">Events, 24 hours</th><th>Example</th>{canEdit && <th />}</tr></thead>
              <tbody>
                {unassigned.data.map((u) => (
                  <tr key={u.sender + u.source_type}>
                    <td>{u.sender}</td><td>{u.source_type}</td><td className="num">{formatNumber(u.events)}</td>
                    <td className="raw" title={u.sample}>{u.sample}</td>
                    {canEdit && <td><button type="button" className="link" onClick={() => setOpen({ source: null, draft: { ...NEW_SOURCE, senders: [u.sender] } })}>Add as source</button></td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
      <section className="panel flush">
        {sources.isPending && <Loading height={200} />}
        {sources.data?.length === 0 && <Empty>No log sources yet. Add one, or point a device at the collector.</Empty>}
        {sources.data && sources.data.length > 0 && (
          <div className="table-wrap">
            <table className="rows">
              <thead><tr><th>Source</th><th>State</th><th>Last log</th><th className="num">Events, 24 hours</th><th className="num">Not parsed</th><th>Sent from</th><th className="num">Kept, days</th></tr></thead>
              <tbody>
                {sources.data.map((s) => (
                  <tr key={s.id} onClick={() => setOpen({ source: s, draft: toInput(s) })}>
                    <td><button type="button" className="link" onClick={() => setOpen({ source: s, draft: toInput(s) })}>{s.name}</button></td>
                    <td><Status kind={STATES[s.state].kind}>{STATES[s.state].label}</Status></td>
                    <td>{ago(s.last_received)}</td>
                    <td className="num" onClick={(e) => e.stopPropagation()}><LogLink query={fieldQuery("source_name", s.name)}>{formatNumber(s.events_24h)}</LogLink></td>
                    <td className="num">{s.unparsed_24h ? formatNumber(s.unparsed_24h) : ""}</td>
                    <td>{s.transport === "http" ? "HTTPS with key" : s.senders.slice(0, 2).map((n) => n.replace(/\/(32|128)$/, "")).join(", ") + (s.senders.length > 2 ? ` and ${s.senders.length - 2} more` : "")}</td>
                    <td className="num">{s.retention_days}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <Inputs />
      <Routing />
      <div className="columns"><Collector /><Parsers /></div>
      {open && <SourceDialog {...open} onClose={() => setOpen(null)} />}
    </>
  );
}

function toInput(s: LogSource): SourceInput {
  const { name, transport, parser, senders, timezone, retention_days, silent_minutes, is_enabled, integration, signature_header, signature_secret } = s;
  return { name, transport, parser, senders, timezone, retention_days, silent_minutes, is_enabled, integration, signature_header, signature_secret };
}
