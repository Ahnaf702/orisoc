import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";

import { api } from "../../api";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime } from "../../format";
import { useCan, useSession } from "../../session";

interface Document {
  id: string;
  title: string;
  kind: "runbook" | "procedure" | "policy" | "lesson";
  body: string;
  owner: string;
  needs: string;
  valid_until: string | null;
  revision: number;
  status: "draft" | "approved" | "withdrawn";
  approved_by: string;
  updated_by: string;
  updated_at: string;
}

const KINDS = { runbook: "Runbook", procedure: "Procedure", policy: "Policy", lesson: "Lesson from a case" };
const READERS: Record<string, string> = {
  "cases:read": "Everybody who may see cases",
  "detections:write": "People who may change detections",
  "response:approve": "People who may approve actions",
  "users:manage": "Administrators",
};
const today = () => new Date().toISOString().slice(0, 10);

function State({ document: d }: { document: Document }) {
  if (d.status === "withdrawn") return <Status kind="idle">Withdrawn</Status>;
  if (d.status === "draft") return <Status kind="warn">Draft</Status>;
  if (d.valid_until && d.valid_until < today()) return <Status kind="bad">Expired</Status>;
  return <Status kind="good">Approved</Status>;
}

function Editor({ document: d, onClose }: { document: Document | null; onClose: () => void }) {
  const client = useQueryClient();
  const { permissions } = useSession();
  const [form, setForm] = useState({ title: d?.title ?? "", kind: d?.kind ?? "runbook", body: d?.body ?? "", owner: d?.owner ?? "", needs: d?.needs ?? "cases:read", valid_until: d?.valid_until ?? "" });
  const save = useMutation({
    mutationFn: () => {
      const body = { ...form, valid_until: form.valid_until || null };
      return d ? api.put(`/documents/${d.id}`, body) : api.post("/documents", body);
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["documents"] });
      onClose();
    },
  });
  const readers = Object.entries({ ...READERS, [form.needs]: READERS[form.needs] ?? form.needs }).filter(([right]) => permissions.includes(right));
  return (
    <Dialog title={d ? `Change ${d.title}` : "New document"} onClose={onClose} side>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <Field label="Title">{(id) => <input id={id} required minLength={3} maxLength={200} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />}</Field>
        <div className="form-row">
          <Field label="Kind">{(id) => <select id={id} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as Document["kind"] })}>{Object.entries(KINDS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>}</Field>
          <Field label="Who may read it">{(id) => <select id={id} value={form.needs} onChange={(e) => setForm({ ...form, needs: e.target.value })}>{readers.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>}</Field>
          <Field label="Valid until" hint="After this day the assistant leaves it out.">{(id) => <input id={id} type="date" value={form.valid_until} onChange={(e) => setForm({ ...form, valid_until: e.target.value })} />}</Field>
        </div>
        <Field label="Text">{(id) => <textarea id={id} required rows={14} maxLength={100000} value={form.body} onChange={(e) => setForm({ ...form, body: e.target.value })} />}</Field>
        {d && <p className="hint">Saving makes revision {d.revision + 1}. The assistant finds it again after somebody else has approved it.</p>}
        <ErrorNote error={save.error} />
        <div className="actions"><button type="submit" className="primary" disabled={save.isPending}>Save draft</button><button type="button" onClick={onClose}>Cancel</button></div>
      </form>
    </Dialog>
  );
}

export default function Knowledge() {
  const client = useQueryClient();
  const canWrite = useCan("cases:write");
  const { user } = useSession();
  const [params, setParams] = useSearchParams();
  const [edit, setEdit] = useState<Document | "new" | null>(null);
  const list = useQuery({ queryKey: ["documents"], queryFn: () => api.get<Document[]>("/documents") });
  const change = useMutation({
    mutationFn: ({ id, what }: { id: string; what: "approve" | "withdraw" }) => api.post(`/documents/${id}/${what}`),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["documents"] }),
  });
  const open = list.data?.find((d) => d.id === params.get("id"));
  return (
    <>
      <header className="page-head">
        <h1>Knowledge</h1>
        {canWrite && <button type="button" className="primary" onClick={() => setEdit("new")}>New document</button>}
      </header>
      <p className="hint">The assistant uses approved documents as evidence, and shows each only to people who may read it.</p>
      <ErrorNote error={list.error ?? change.error} />
      {open && (
        <Panel title={open.title} actions={<button type="button" onClick={() => setParams({})}>Close</button>}>
          <p className="hint">{KINDS[open.kind]}, revision {open.revision}, owned by {open.owner}. Changed by {open.updated_by} on {formatDateTime(open.updated_at)} UTC.{open.approved_by && ` Approved by ${open.approved_by}.`}</p>
          <p className="prose pre">{open.body}</p>
          {canWrite && (
            <div className="actions">
              <button type="button" onClick={() => setEdit(open)}>Change</button>
              {open.status !== "approved" && open.updated_by !== user.email && <button type="button" className="primary" disabled={change.isPending} onClick={() => change.mutate({ id: open.id, what: "approve" })}>Approve</button>}
              {open.status !== "withdrawn" && <button type="button" disabled={change.isPending} onClick={() => change.mutate({ id: open.id, what: "withdraw" })}>Withdraw</button>}
              {open.status === "draft" && open.updated_by === user.email && <span className="hint">Somebody else has to approve your text.</span>}
            </div>
          )}
        </Panel>
      )}
      <Panel title="Documents" className="flush">
        {list.isPending && <Loading />}
        {list.data && <Rows head={["Title", "Kind", "State", "Owner", "Revision", "Changed (UTC)"]} numeric={[4]} empty="No documents yet. Write down how your team answers an alert, and the assistant can point to it."
          rows={list.data.map((d) => ({ key: d.id, cells: [
            <button key="t" type="button" className="link" onClick={() => setParams({ id: d.id })}>{d.title}</button>,
            KINDS[d.kind], <State key="s" document={d} />, d.owner, d.revision, formatDateTime(d.updated_at),
          ] }))} />}
      </Panel>
      {edit && <Editor document={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
    </>
  );
}
