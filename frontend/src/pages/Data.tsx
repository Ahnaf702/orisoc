import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api, download } from "../api";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../components/ui";
import { formatDateTime, formatNumber } from "../format";
import { useCan } from "../session";
import type { BatchReport, DatasetInfo, EventSchema } from "../types";

function Report({ report }: { report: BatchReport }) {
  const rejects = useMutation({
    mutationFn: () => download(`/ingest/batches/${report.batch_id}/rejects.csv`, "rejected-records.csv"),
  });
  return (
    <div className="report">
      <p>
        {report.duplicate
          ? "This file was already imported, so nothing was added. The first import:"
          : report.status === "validated"
            ? "Check finished. Nothing was stored."
            : "Import finished."}
      </p>
      <p className="figures">
        <Status kind="good">{formatNumber(report.accepted)} {report.status === "validated" ? "valid" : "stored"}</Status>
        {report.rejected > 0 && <Status kind="bad">{formatNumber(report.rejected)} rejected</Status>}
      </p>
      {report.rejected_sample.length > 0 && (
        <>
          <div className="table-wrap" style={{ maxHeight: 260 }}>
            <table>
              <thead><tr><th className="num">Row</th><th>Problem</th><th>Record</th></tr></thead>
              <tbody>
                {report.rejected_sample.map((r) => (
                  <tr key={r.row_number}>
                    <td className="num">{r.row_number}</td>
                    <td>{r.errors.map((e) => <div key={e}>{e}</div>)}</td>
                    <td className="raw">{r.raw}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {report.status !== "validated" && (
            <button type="button" disabled={rejects.isPending} onClick={() => rejects.mutate()}>
              Export all rejected records
            </button>
          )}
          <ErrorNote error={rejects.error} />
        </>
      )}
    </div>
  );
}

function Import() {
  const client = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const batches = useQuery({ queryKey: ["batches"], queryFn: () => api.get<BatchReport[]>("/ingest/batches") });
  const detail = useQuery({
    queryKey: ["batch", open],
    queryFn: () => api.get<BatchReport>(`/ingest/batches/${open}`),
    enabled: open !== null,
  });
  const upload = useMutation({
    mutationFn: (dryRun: boolean) => {
      const form = new FormData();
      if (file) form.append("file", file);
      form.append("dry_run", String(dryRun));
      return api.post<BatchReport>("/ingest/files", form);
    },
    onSuccess: async (report) => {
      if (report.status === "completed") await client.invalidateQueries();
    },
  });
  return (
    <>
      <Panel title="Import a file">
        <Field label="JSON, NDJSON or CSV file"
          hint="Up to 50 MB by default. Good records are stored even when others are rejected.">
          {(id) => (
            <input id={id} type="file" accept=".json,.ndjson,.jsonl,.csv" onChange={(e) => {
              setFile(e.target.files?.[0] ?? null);
              upload.reset();
            }} />
          )}
        </Field>
        <div className="actions">
          <button type="button" className="primary" disabled={!file || upload.isPending}
            onClick={() => upload.mutate(false)}>
            Import
          </button>
          <button type="button" disabled={!file || upload.isPending} onClick={() => upload.mutate(true)}>
            Check only
          </button>
          {upload.isPending && <span className="hint">Reading the file</span>}
        </div>
        <ErrorNote error={upload.error} />
        {upload.data && <Report report={upload.data} />}
      </Panel>
      <Panel title="Recent imports" className="flush">
        <ErrorNote error={batches.error} retry={() => void batches.refetch()} />
        {batches.isPending && <Loading />}
        {batches.data?.length === 0 && <Empty>No imports yet.</Empty>}
        {batches.data && batches.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Started (UTC)</th><th>From</th><th>State</th><th className="num">Stored</th>
                  <th className="num">Rejected</th><th>By</th></tr>
              </thead>
              <tbody>
                {batches.data.map((b) => (
                  <tr key={b.batch_id}>
                    <td>
                      <button type="button" className="link" onClick={() => setOpen(b.batch_id)}>
                        {formatDateTime(b.started_at)}
                      </button>
                    </td>
                    <td>{b.file_name || "API"}</td>
                    <td>
                      <Status kind={b.status === "completed" ? "good" : b.status === "failed" ? "bad" : "idle"}>
                        {b.status}
                      </Status>
                    </td>
                    <td className="num">{formatNumber(b.accepted)}</td>
                    <td className="num">{formatNumber(b.rejected)}</td>
                    <td>{b.actor_email}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {open && (
        <Dialog title="Import" onClose={() => setOpen(null)}>
          <ErrorNote error={detail.error} />
          {detail.isPending && <Loading />}
          {detail.data && <Report report={detail.data} />}
        </Dialog>
      )}
    </>
  );
}

const NEW_SCHEMA: EventSchema = {
  event_name: "", category: "business", description: "", retention_days: 365, schema_version: 0,
  is_active: true, updated_by: "",
  definition: {
    columns: { source: { required: true } },
    properties: { example: { type: "string", required: false } },
    allow_unknown_properties: false,
  },
};

function SchemaForm({ schema, onDone }: { schema: EventSchema; onDone: () => void }) {
  const client = useQueryClient();
  const isNew = schema.schema_version === 0;
  const [form, setForm] = useState(schema);
  const [rules, setRules] = useState(() => JSON.stringify(schema.definition, null, 2));
  const [applyToStored, setApplyToStored] = useState(false);
  const save = useMutation({
    mutationFn: () => {
      let definition: unknown;
      try {
        definition = JSON.parse(rules);
      } catch {
        throw new Error("The rules are not valid JSON.");
      }
      const body = {
        category: form.category, description: form.description, is_active: form.is_active,
        retention_days: form.retention_days, definition,
      };
      return isNew
        ? api.post("/schemas", { ...body, event_name: form.event_name })
        : api.put(`/schemas/${form.event_name}?apply_retention_to_existing=${applyToStored}`, body);
    },
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["schemas"] });
      onDone();
    },
  });
  const shorter = !isNew && form.retention_days < schema.retention_days;
  return (
    <form onSubmit={(e) => {
      e.preventDefault();
      save.mutate();
    }}>
      {isNew && (
        <>
          <Field label="Event name" hint="Lower case letters, digits and underscores, for example invoice_sent.">
            {(id) => (
              <input id={id} required pattern="[a-z][a-z0-9_]{0,63}" value={form.event_name}
                onChange={(e) => setForm({ ...form, event_name: e.target.value })} />
            )}
          </Field>
          <Field label="Category">
            {(id) => (
              <select id={id} value={form.category} onChange={(e) =>
                setForm({ ...form, category: e.target.value as EventSchema["category"] })}>
                <option value="business">Business</option>
                <option value="application">Application</option>
              </select>
            )}
          </Field>
        </>
      )}
      <Field label="Description">
        {(id) => (
          <input id={id} maxLength={500} value={form.description}
            onChange={(e) => setForm({ ...form, description: e.target.value })} />
        )}
      </Field>
      <Field label="Keep events for (days)">
        {(id) => (
          <input id={id} type="number" min={1} max={3650} required value={form.retention_days}
            onChange={(e) => setForm({ ...form, retention_days: Number(e.target.value) })} />
        )}
      </Field>
      {!isNew && form.retention_days !== schema.retention_days && (
        <label className="check">
          <input type="checkbox" checked={applyToStored} onChange={(e) => setApplyToStored(e.target.checked)} />
          Also apply to events that are already stored
        </label>
      )}
      {shorter && applyToStored && (
        <p className="note note-warn">
          Events older than {form.retention_days} days will be deleted for good. Dashboard totals from
          the hourly rollup keep them.
        </p>
      )}
      <Field label="Rules (JSON)" hint="Which columns and properties are required, and their allowed values.">
        {(id) => (
          <textarea id={id} rows={12} spellCheck={false} value={rules} onChange={(e) => setRules(e.target.value)} />
        )}
      </Field>
      <label className="check">
        <input type="checkbox" checked={form.is_active}
          onChange={(e) => setForm({ ...form, is_active: e.target.checked })} />
        Accept new events of this type
      </label>
      <ErrorNote error={save.error} />
      <button type="submit" className="primary" disabled={save.isPending}>
        {isNew ? "Create schema" : "Save schema"}
      </button>
    </form>
  );
}

function Schemas() {
  const canEdit = useCan("schemas:write");
  const [editing, setEditing] = useState<EventSchema | null>(null);
  const schemas = useQuery({ queryKey: ["schemas"], queryFn: () => api.get<EventSchema[]>("/schemas") });
  return (
    <Panel title="Event schemas" className="flush"
      actions={canEdit && <button type="button" onClick={() => setEditing(NEW_SCHEMA)}>New schema</button>}>
      <ErrorNote error={schemas.error} retry={() => void schemas.refetch()} />
      {schemas.isPending && <Loading />}
      {schemas.data && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Event</th><th>Category</th><th>Description</th><th>Required</th>
                <th className="num">Kept (days)</th><th>State</th></tr>
            </thead>
            <tbody>
              {schemas.data.map((s) => (
                <tr key={s.event_name}>
                  <td>
                    {canEdit ? (
                      <button type="button" className="link" onClick={() => setEditing(s)}>{s.event_name}</button>
                    ) : s.event_name}
                  </td>
                  <td>{s.category}</td>
                  <td className="wrap">{s.description}</td>
                  <td className="wrap">
                    {[
                      ...Object.entries(s.definition.columns).filter(([, r]) => r.required).map(([n]) => n),
                      ...Object.entries(s.definition.properties).filter(([, r]) => r.required).map(([n]) => `properties.${n}`),
                    ].join(", ")}
                  </td>
                  <td className="num">{formatNumber(s.retention_days)}</td>
                  <td><Status kind={s.is_active ? "good" : "idle"}>{s.is_active ? "active" : "off"}</Status></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <Dialog title={editing.event_name || "New event schema"} onClose={() => setEditing(null)}>
          <SchemaForm schema={editing} onDone={() => setEditing(null)} />
        </Dialog>
      )}
    </Panel>
  );
}

function Datasets() {
  const client = useQueryClient();
  const canLoad = useCan("schemas:write");
  const datasets = useQuery({ queryKey: ["datasets"], queryFn: () => api.get<DatasetInfo[]>("/datasets") });
  const load = useMutation({
    mutationFn: (name: string) => api.post<BatchReport>(`/datasets/${name}/load`),
    onSuccess: () => client.invalidateQueries(),
  });
  return (
    <Panel title="Sample data">
      <ErrorNote error={datasets.error ?? load.error} />
      {datasets.isPending && <Loading />}
      {datasets.data?.map((d) => (
        <div key={d.name} className="dataset">
          <div>
            <h3>{d.title}</h3>
            <p>{d.description}. About {formatNumber(d.approximate_events)} events.</p>
          </div>
          {d.loaded ? <Status kind="good">Loaded</Status> : canLoad && (
            <button type="button" disabled={load.isPending} onClick={() => load.mutate(d.name)}>
              {load.isPending && load.variables === d.name ? "Loading" : "Load"}
            </button>
          )}
        </div>
      ))}
    </Panel>
  );
}

type Tab = "import" | "schemas" | "samples";

export default function Data() {
  const [tab, setTab] = useState<Tab>("import");
  return (
    <>
      <header className="page-head"><h1>Data</h1></header>
      <Tabs label="Data section" value={tab} onChange={setTab} options={[
        { value: "import", label: "Import" },
        { value: "schemas", label: "Event schemas" },
        { value: "samples", label: "Sample data" },
      ]} />
      {tab === "import" && <Import />}
      {tab === "schemas" && <Schemas />}
      {tab === "samples" && <Datasets />}
    </>
  );
}
