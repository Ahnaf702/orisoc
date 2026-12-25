import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { ActionButton, ActionState } from "../../components/soc";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../../components/ui";
import { counted, formatDateTime } from "../../format";
import { useCan, useSession } from "../../session";
import type { Action, ActionCatalog } from "../../soc";

const STEPS: Record<string, string> = {
  requested: "Asked for", approved: "Approved", rejected: "Rejected", done: "Carried out", failed: "Failed", simulated: "Simulated",
  expired: "Expired", undo_requested: "Undo asked for", rolled_back: "Undone",
};

function ActionView({ id, onClose }: { id: string; onClose: () => void }) {
  const client = useQueryClient();
  const { user } = useSession();
  const canApprove = useCan("response:approve");
  const canRequest = useCan("response:request");
  const [text, setText] = useState("");
  const detail = useQuery({
    queryKey: ["response", "action", id],
    queryFn: () => api.get<{ action: Action; steps: { ts: string; step: string; actor: string; details: Record<string, unknown> }[] }>(`/response/actions/${id}`),
  });
  const done = () => {
    setText("");
    void client.invalidateQueries({ queryKey: ["response"] });
  };
  const decide = useMutation({ mutationFn: (approve: boolean) => api.post(`/response/actions/${id}/decision`, { approve, note: text }), onSuccess: done });
  const undo = useMutation({ mutationFn: () => api.post(`/response/actions/${id}/undo`, { reason: text }), onSuccess: done });
  const action = detail.data?.action;
  return (
    <Dialog side title={action ? `${action.title}: ${action.target}` : "Response action"} onClose={onClose}>
      <ErrorNote error={detail.error} />
      {detail.isPending && <Loading />}
      {action && detail.data && (
        <>
          <ActionState action={action} />
          {action.result && <p>{action.result}</p>}
          <dl className="details">
            <div><dt>Reason</dt><dd>{action.reason}</dd></div>
            <div><dt>Asked for by</dt><dd>{action.requested_by}</dd></div>
            <div><dt>Carried out by</dt><dd>{{ simulation: "Nobody, simulated", platform: "This platform", webhook: "Connected response system" }[action.adapter] ?? action.adapter}</dd></div>
            {Object.entries(action.parameters).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{String(v)}</dd></div>)}
            {action.case_id && <div><dt>Case</dt><dd><Link to={`/cases/${action.case_id}`}>Open</Link></dd></div>}
          </dl>
          {action.status === "waiting" && canApprove && (
            <form onSubmit={(e) => e.preventDefault()}>
              {action.requested_by === user.email && <p className="note note-warn">You asked for this action, so another person has to decide.</p>}
              <Field label="Note">{(fid) => <input id={fid} maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
              <div className="actions">
                <button type="button" className="primary" disabled={decide.isPending} onClick={() => decide.mutate(true)}>Approve and carry out</button>
                <button type="button" disabled={decide.isPending} onClick={() => decide.mutate(false)}>Reject</button>
              </div>
            </form>
          )}
          {action.can_undo && canRequest && (
            <form onSubmit={(event: FormEvent) => {
              event.preventDefault();
              undo.mutate();
            }}>
              <Field label="Reason to undo">{(fid) => <input id={fid} required minLength={5} maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
              <button type="submit" disabled={undo.isPending}>Undo</button>
            </form>
          )}
          <ErrorNote error={decide.error ?? undo.error} />
          <h3>Record</h3>
          <ol className="history">
            {detail.data.steps.map((s, i) => (
              <li key={i}><strong>{STEPS[s.step] ?? s.step}</strong><span className="hint">{s.actor}, {formatDateTime(s.ts)}</span></li>
            ))}
          </ol>
        </>
      )}
    </Dialog>
  );
}

function BlockLists() {
  const lists = useQuery({
    queryKey: ["response", "blocklists"],
    queryFn: () => api.get<Record<string, { url: string; entries: string[] }>>("/response/blocklists"),
  });
  return (
    <Panel title="Block lists">
      <p className="hint">Firewalls and proxies can read these addresses. Keep them secret: they work without signing in.</p>
      <ErrorNote error={lists.error} />
      <dl className="details">
        {Object.entries(lists.data ?? {}).map(([kind, list]) => (
          <div key={kind}><dt>{{ ip: "Addresses", domain: "Domains", url: "URLs", hash: "File hashes" }[kind] ?? kind}, {list.entries.length}</dt><dd><code>{list.url}</code></dd></div>
        ))}
      </dl>
    </Panel>
  );
}

function Chain() {
  const chain = useQuery({
    queryKey: ["response", "audit"], queryFn: () => api.get<{ is_intact: boolean; entries: number; broken_at: number | null }>("/response/audit"),
  });
  if (!chain.data) return <ErrorNote error={chain.error} />;
  return (
    <Panel title="Audit record">
      {chain.data.is_intact
        ? <Status kind="good">{counted(chain.data.entries, "entry", "entries")}, unchanged</Status>
        : <Status kind="bad">Changed at entry {chain.data.broken_at}</Status>}
      <p className="hint">Each entry holds the fingerprint of the one before it. The database refuses changes, and this check would show one made around it.</p>
    </Panel>
  );
}

const VIEWS = [{ value: "", label: "All" }, { value: "waiting", label: "Waiting" }, { value: "done", label: "Done" }, { value: "failed", label: "Failed" }];

export default function Response() {
  const [status, setStatus] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const canApprove = useCan("response:approve");
  const canAudit = useCan("audit:read");
  const catalog = useQuery({ queryKey: ["response", "catalog"], queryFn: () => api.get<ActionCatalog>("/response/catalog") });
  const actions = useQuery({
    queryKey: ["response", "actions", status], queryFn: () => api.get<Action[]>(`/response/actions?status=${status}`), refetchInterval: 15_000,
  });
  return (
    <>
      <header className="page-head">
        <h1>Response</h1>
        <div className="actions">
          <Tabs label="Status" value={status} options={VIEWS} onChange={setStatus} />
          <ActionButton label="New action" />
        </div>
      </header>
      {catalog.data && (
        <p className={catalog.data.mode === "live" ? "note note-warn" : "note"}>
          {catalog.data.mode === "live"
            ? "Real actions are turned on. Each one needs the approval of a second person."
            : "This server simulates every action. Nothing outside is changed until an administrator sets RESPONSE_MODE to live."}
        </p>
      )}
      <ErrorNote error={actions.error} retry={() => void actions.refetch()} />
      <section className="panel flush">
        {actions.isPending && <Loading height={200} />}
        {actions.data?.length === 0 && <Empty>No actions yet. Ask for one here, in an alert or in a case.</Empty>}
        {actions.data && actions.data.length > 0 && (
          <div className="table-wrap">
            <table className="rows">
              <thead><tr><th>Action</th><th>Target</th><th>State</th><th>Reason</th><th>Asked for by</th><th>Time (UTC)</th></tr></thead>
              <tbody>
                {actions.data.map((a) => (
                  <tr key={a.id} onClick={() => setOpen(a.id)}>
                    <td><button type="button" className="link" onClick={() => setOpen(a.id)}>{a.title}</button></td>
                    <td className="raw">{a.target}</td>
                    <td><ActionState action={a} /></td>
                    <td className="message">{a.reason}</td>
                    <td>{a.requested_by}</td>
                    <td>{formatDateTime(a.requested_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <div className="columns">
        {canAudit && <Chain />}
        {canApprove && <BlockLists />}
      </div>
      {open && <ActionView id={open} onClose={() => setOpen(null)} />}
    </>
  );
}
