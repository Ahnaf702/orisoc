import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router-dom";

import { api, download } from "../api";
import { counted, formatDateTime, formatMoment, formatNumber } from "../format";
import { around, logLink } from "../security";
import {
  reasonParts, type Action, type ActionCatalog, type Analysis,
} from "../soc";
import { useCan } from "../session";
import { Dialog, ErrorNote, Field, Loading, Status } from "./ui";

/** A score from 0 to 100, as a number and as a length. */
export function Score({ value, reasons }: { value: number; reasons?: string[] }) {
  const level = value >= 80 ? "critical" : value >= 60 ? "high" : value >= 30 ? "medium" : "low";
  return (
    <span className={`score score-${level}`} title={reasons?.join("\n")}>
      <span className="score-value">{Math.round(value)}</span>
      <span className="score-track" aria-hidden="true"><span style={{ width: `${Math.min(100, value)}%` }} /></span>
    </span>
  );
}

export function Reasons({ reasons }: { reasons: string[] }) {
  return (
    <ul className="reasons">
      {reasons.map((reason) => {
        const { points, text } = reasonParts(reason);
        return <li key={reason}><strong>{points}</strong><span>{text}</span></li>;
      })}
    </ul>
  );
}

export function Pager(props: { total: number; page: number; size: number; noun: string; onPage: (page: number) => void }) {
  const last = Math.max(1, Math.ceil(props.total / props.size));
  if (props.total === 0) return null;
  return (
    <div className="pager">
      <span>{counted(props.total, props.noun)}. Page {props.page} of {last}</span>
      <div className="actions">
        <button type="button" disabled={props.page <= 1} onClick={() => props.onPage(props.page - 1)}>Previous</button>
        <button type="button" disabled={props.page >= last} onClick={() => props.onPage(props.page + 1)}>Next</button>
      </div>
    </div>
  );
}

export function PersonSelect({ id, value, onChange }: { id: string; value: string; onChange: (email: string) => void }) {
  const people = useQuery({
    queryKey: ["people"],
    queryFn: () => api.get<{ email: string; name: string }[]>("/alerts/people"),
  });
  return (
    <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">Nobody</option>
      {people.data?.map((p) => <option key={p.email} value={p.email}>{p.name}</option>)}
      {value && !people.data?.some((p) => p.email === value) && <option value={value}>{value}</option>}
    </select>
  );
}

/** Three kinds of statements that are never mixed: what was counted, what it may mean, what to do. */
export function AnalysisView({ analysis }: { analysis: Analysis }) {
  return (
    <div className="analysis">
      <section>
        <h3>Observed</h3>
        <p className="hint">Counted in the stored events. Each line opens its events.</p>
        <ol className="observations">
          {analysis.observations.map((o, i) => (
            <li key={i}>
              <span className="when">{o.at ? formatMoment(o.at) : ""}</span>
              <span>
                {o.text}
                {o.events.length > 0 && (
                  <span className="sub">
                    Event ids{" "}
                    {o.events.map((id, j) => (
                      <span key={id}>{j > 0 && ", "}
                        <Link to={logLink(`event_id:${id}`, o.at ? around(o.at, 48) : undefined)} title={id}><code>{id.slice(0, 8)}</code></Link>
                      </span>
                    ))}
                    {o.query && <>. <Link to={logLink(o.query, o.at ? around(o.at, 24) : undefined)}>Search</Link></>}
                  </span>
                )}
              </span>
            </li>
          ))}
        </ol>
      </section>
      <section>
        <h3>May mean</h3>
        <p className="hint">Nobody has verified these.</p>
        {analysis.hypotheses.length === 0 ? <p>Nothing stands out.</p> : (
          <ul className="bullets">{analysis.hypotheses.map((h) => <li key={h}>{h}</li>)}</ul>
        )}
      </section>
      <section>
        <h3>Next steps to consider</h3>
        {analysis.recommendations.length === 0 ? <p>None.</p> : (
          <ul className="bullets">{analysis.recommendations.map((r) => <li key={r}>{r}</li>)}</ul>
        )}
      </section>
      <p className="hint">
        {analysis.written_by === "model" ? `Written by the language model ${analysis.model}, and checked against the event ids.` : "Written by fixed rules, without a language model."}
        {analysis.note && ` ${analysis.note}`} {analysis.limits.join(" ")}
      </p>
    </div>
  );
}

export interface GraphNode {
  id: string;
  label: string;
  kind: string;
  weight: number;
  isBad?: boolean;
  to?: string;
}
export interface GraphLink {
  from: string;
  to: string;
  weight: number;
  text: string;
  isBad?: boolean;
}

/** Columns of names with lines between them. A list of the same links follows for reading. */
export function LinkGraph({ columns, links, label }: {
  columns: { title: string; nodes: GraphNode[] }[];
  links: GraphLink[];
  label: string;
}) {
  const [active, setActive] = useState("");
  const row = 34;
  const top = 34;
  const width = 1000;
  const shown = columns.filter((c) => c.nodes.length > 0);
  const height = top + row * Math.max(1, ...shown.map((c) => c.nodes.length)) + 6;
  const box = Math.min(230, (width - 90 * (shown.length - 1)) / Math.max(1, shown.length));
  const gap = shown.length > 1 ? (width - box * shown.length) / (shown.length - 1) : 0;
  const place = new Map<string, { x: number; y: number }>();
  shown.forEach((column, i) => {
    const offset = (height - top - column.nodes.length * row) / 2;
    column.nodes.forEach((node, j) => place.set(node.id, { x: i * (box + gap), y: top + offset + j * row + row / 2 }));
  });
  const largest = Math.max(1, ...links.map((l) => l.weight));
  const near = new Set(active ? links.flatMap((l) => (l.from === active || l.to === active ? [l.from, l.to] : [])).concat(active) : []);
  return (
    <figure className="graph">
      <svg viewBox={`0 0 ${width} ${height}`} role="group" aria-label={label} style={{ minWidth: 620 }}>
        {links.map((link) => {
          const a = place.get(link.from);
          const b = place.get(link.to);
          if (!a || !b) return null;
          const [left, right] = a.x <= b.x ? [a, b] : [b, a];
          const same = left.x === right.x;
          const x1 = left.x + box;
          const x2 = same ? x1 : right.x;
          const bend = same ? 46 : Math.max(24, (x2 - x1) / 2);
          const dim = active !== "" && link.from !== active && link.to !== active;
          return (
            <path key={`${link.from}>${link.to}`} className={`edge${link.isBad ? " edge-bad" : ""}${dim ? " dim" : ""}`}
              d={`M${x1} ${left.y}C${x1 + bend} ${left.y} ${same ? x2 + bend : x2 - bend} ${right.y} ${x2} ${right.y}`}
              strokeWidth={1 + 5 * Math.sqrt(link.weight / largest)}>
              <title>{link.text}</title>
            </path>
          );
        })}
        {shown.map((column, i) => (
          <g key={column.title}>
            <text className="graph-title" x={i * (box + gap)} y={16}>{column.title}</text>
            {column.nodes.map((node) => {
              const p = place.get(node.id);
              if (!p) return null;
              const text = node.label.length > 28 ? `${node.label.slice(0, 27)}…` : node.label;
              const content = (
                <g className={`node${node.isBad ? " node-bad" : ""}${active && !near.has(node.id) ? " dim" : ""}`}
                  onPointerEnter={() => setActive(node.id)} onPointerLeave={() => setActive("")}>
                  <rect x={p.x} y={p.y - 13} width={box} height={26} rx={4} />
                  <text x={p.x + 9} y={p.y + 4.5}>{text}</text>
                  <title>{node.label}</title>
                </g>
              );
              return node.to ? <Link key={node.id} to={node.to} aria-label={node.label}>{content}</Link> : <g key={node.id}>{content}</g>;
            })}
          </g>
        ))}
      </svg>
    </figure>
  );
}

const ACTION_KIND: Record<Action["status"], { kind: "good" | "bad" | "warn" | "idle"; label: string }> = {
  waiting: { kind: "warn", label: "Waiting for approval" }, running: { kind: "warn", label: "Running" },
  done: { kind: "good", label: "Done" }, failed: { kind: "bad", label: "Failed" },
  rejected: { kind: "idle", label: "Rejected" }, expired: { kind: "idle", label: "Expired" },
  rolled_back: { kind: "idle", label: "Undone" },
};
export function ActionState({ action }: { action: Pick<Action, "status" | "mode"> }) {
  const state = ACTION_KIND[action.status];
  if (action.mode === "simulation" && action.status === "done") return <Status kind="idle">Simulated</Status>;
  return <Status kind={state.kind}>{state.label}</Status>;
}

const TARGETS: Record<string, string> = {
  host: "Computer", ip: "Address or small network", domain: "Domain", url: "URL", hash: "MD5 or SHA-256",
  user: "Account", text: "Message", case: "Case",
};
const PARAMETERS: Record<string, string> = { program: "Approved program", group: "Group" };

/** Asks for an action. Simulation is the default, and a real action waits for another person. */
export function ActionDialog(props: {
  caseId?: string;
  alertId?: string;
  suggested?: { kind: string; target: string };
  onClose: () => void;
}) {
  const client = useQueryClient();
  const catalog = useQuery({ queryKey: ["response", "catalog"], queryFn: () => api.get<ActionCatalog>("/response/catalog") });
  const [kind, setKind] = useState(props.suggested?.kind ?? "block_ip");
  const [target, setTarget] = useState(props.suggested?.target ?? "");
  const [reason, setReason] = useState("");
  const [adapter, setAdapter] = useState("simulation");
  const [parameters, setParameters] = useState<Record<string, string>>({});
  const chosen = catalog.data?.kinds.find((k) => k.kind === kind);
  const send = useMutation({
    mutationFn: () => api.post<Action>("/response/actions", {
      kind, reason, adapter, target: chosen?.target === "case" ? props.caseId ?? target : target,
      parameters: Object.fromEntries((chosen?.needs ?? []).map((n) => [n, parameters[n] ?? ""])),
      case_id: props.caseId ?? null, alert_id: props.alertId ?? null,
    }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["response"] });
      void client.invalidateQueries({ queryKey: ["case"] });
    },
  });
  if (send.data) {
    return (
      <Dialog title="Response action" onClose={props.onClose}>
        <p><ActionState action={send.data} /></p>
        <p>{send.data.result || "Another person has to approve it under Response before anything happens."}</p>
      </Dialog>
    );
  }
  return (
    <Dialog title="Response action" onClose={props.onClose}>
      <ErrorNote error={catalog.error} />
      {catalog.isPending && <Loading />}
      {catalog.data && (
        <form onSubmit={(event: FormEvent) => {
          event.preventDefault();
          send.mutate();
        }}>
          <p className="note note-warn">
            {adapter === "simulation"
              ? "Simulation: the request is checked and recorded, and nothing is changed anywhere."
              : "This changes something real. It waits until another person approves it."}
          </p>
          <Field label="Action">
            {(id) => (
              <select id={id} value={kind} onChange={(e) => {
                setKind(e.target.value);
                setAdapter("simulation");
              }}>
                {catalog.data.kinds.map((k) => <option key={k.kind} value={k.kind}>{k.title}</option>)}
              </select>
            )}
          </Field>
          {!(chosen?.target === "case" && props.caseId) && (
            <Field label={TARGETS[chosen?.target ?? ""] ?? "Target"}>
              {(id) => <input id={id} required maxLength={2000} spellCheck={false} value={target} onChange={(e) => setTarget(e.target.value)} />}
            </Field>
          )}
          {chosen?.needs.map((need) => (
            <Field key={need} label={PARAMETERS[need] ?? need}>
              {(id) => <input id={id} required maxLength={200} value={parameters[need] ?? ""} onChange={(e) => setParameters({ ...parameters, [need]: e.target.value })} />}
            </Field>
          ))}
          <Field label="Reason" hint="Kept in the audit record">
            {(id) => <textarea id={id} className="text" rows={2} required minLength={5} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />}
          </Field>
          <Field label="Carried out by" hint={catalog.data.mode === "simulation" ? "Real actions are turned off on this server (RESPONSE_MODE)." : undefined}>
            {(id) => (
              <select id={id} value={adapter} onChange={(e) => setAdapter(e.target.value)}>
                <option value="simulation">Nobody, simulate only</option>
                {chosen?.adapters.includes("platform") && <option value="platform">This platform</option>}
                {chosen?.adapters.includes("webhook") && <option value="webhook">The connected response system</option>}
              </select>
            )}
          </Field>
          <ErrorNote error={send.error} />
          <button type="submit" className="primary" disabled={send.isPending}>
            {adapter === "simulation" ? "Simulate" : "Ask for approval"}
          </button>
        </form>
      )}
    </Dialog>
  );
}

export function ActionButton(props: { label?: string; caseId?: string; alertId?: string; suggested?: { kind: string; target: string } }) {
  const [open, setOpen] = useState(false);
  if (!useCan("response:request")) return null;
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>{props.label ?? "Respond"}</button>
      {open && <ActionDialog {...props} onClose={() => setOpen(false)} />}
    </>
  );
}

export function Times({ at, until }: { at: string; until?: string | null }) {
  return <>{formatDateTime(at)}{until && until !== at ? ` to ${formatDateTime(until)}` : ""}</>;
}

/** A small table from rows of cells, for lists that need no sorting or paging. */
export function Rows({ head, rows, empty, numeric = [], label }: {
  head: string[];
  rows: { key: string; cells: ReactNode[] }[];
  empty: string;
  numeric?: number[];
  /** For a table without a link or button: its name, so that the keyboard can scroll it. */
  label?: string;
}) {
  if (rows.length === 0) return <p className="empty">{empty}</p>;
  return (
    <div className="table-wrap" {...(label && { tabIndex: 0, role: "region", "aria-label": label })}>
      <table>
        <thead><tr>{head.map((h, i) => <th key={h} className={numeric.includes(i) ? "num" : undefined}>{h}</th>)}</tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key}>{r.cells.map((cell, i) => <td key={i} className={numeric.includes(i) ? "num" : undefined}>{typeof cell === "number" ? formatNumber(cell) : cell}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** A plain link would not name the tenant that an administrator has opened. */
export function DownloadButton({ path, name, children }: { path: string; name: string; children: ReactNode }) {
  const get = useMutation({ mutationFn: () => download(path, name) });
  return (
    <>
      <button type="button" className="link" disabled={get.isPending} onClick={() => get.mutate()}>{children}</button>
      <ErrorNote error={get.error} />
    </>
  );
}

/** Asks twice before something is lost. */
export function ConfirmButton({ label, confirm, busy, onConfirm }: { label: string; confirm: string; busy?: boolean; onConfirm: () => void }) {
  const [asked, setAsked] = useState(false);
  return (
    <button type="button" className="danger" disabled={busy} onClick={() => (asked ? onConfirm() : setAsked(true))} onBlur={() => setAsked(false)}>
      {asked ? confirm : label}
    </button>
  );
}

