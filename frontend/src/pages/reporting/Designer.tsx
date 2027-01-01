import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { useChange, type Values } from "../../components/forms";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading } from "../../components/ui";
import type { Change, DatasetInfo, MetricInfo, ReportDesign, ReportPart, Snapshot } from "../../console";
import type { Stored } from "../../governance";
import { formatDateTime } from "../../format";
import { SnapshotView } from "./SnapshotView";

const PARTS = { text: "Text", metrics: "Figures", table: "Table", chart: "Chart and table", page: "New page" } as const;
const fresh = (kind: ReportPart["kind"]): ReportPart => ({
  kind, title: "", ...(kind === "text" ? { text: "" } : kind === "metrics" ? { metrics: ["alerts_raised"], compare: true } : kind === "page" ? {} : { dataset: "alert_queue", rows: 50 }),
});

/** A report of one's own: its parts in order, what each holds, and how it looks. */
export function Designer({ record, begin, onClose }: { record: Stored<ReportDesign> | null; begin?: Values & Partial<ReportDesign> & { name?: string }; onClose: () => void }) {
  const from = record?.data ?? begin;
  const [name, setName] = useState(record?.name ?? begin?.name ?? "");
  const [bengali, setBengali] = useState(from?.title_bn ?? "");
  const [about, setAbout] = useState(from?.about ?? "");
  const [dataClass, setClass] = useState(from?.data_class ?? "internal");
  const [narrative, setNarrative] = useState(from?.narrative ?? true);
  const [brand, setBrand] = useState(from?.brand ?? { name: "", color: "#0369a1", footer: "" });
  const [parts, setParts] = useState<ReportPart[]>(from?.parts ?? [fresh("metrics")]);
  const [history, setHistory] = useState(false);
  const metrics = useQuery({ queryKey: ["reporting", "metrics"], staleTime: Infinity, queryFn: () => api.get<{ metrics: MetricInfo[] }>("/reporting/metrics") });
  const datasets = useQuery({ queryKey: ["reporting", "datasets"], staleTime: Infinity, queryFn: () => api.get<DatasetInfo[]>("/reporting/datasets") });
  const body = () => ({ name, title_bn: bengali, about, data_class: dataClass, narrative, brand, parts, version: record?.version });
  const save = useChange(() => (record ? api.put(`/reporting/designs/${record.id}`, body()) : api.post("/reporting/designs", body())), ["reporting"], onClose);
  const remove = useChange(() => api.delete(`/reporting/designs/${record?.id ?? ""}`), ["reporting"], onClose);
  const preview = useChange(() => api.post<{ snapshot: Snapshot; needs: string[] }>("/reporting/preview", { design: { ...body(), version: null, name: name || "Preview" } }), []);
  const set = (at: number, change: Partial<ReportPart>) => setParts(parts.map((p, i) => (i === at ? { ...p, ...change } : p)));
  const move = (at: number, by: number) => {
    const next = [...parts];
    const [part] = next.splice(at, 1);
    if (part) next.splice(at + by, 0, part);
    setParts(next);
  };
  return (
    <Dialog side title={record ? `Design: ${record.name}` : "New report design"} onClose={onClose}>
      <form onSubmit={(e) => {
        e.preventDefault();
        save.mutate(undefined);
      }}>
        <div className="form-row">
          <Field label="Name">{(id) => <input id={id} required minLength={2} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          <Field label="Name in Bengali">{(id) => <input id={id} lang="bn" value={bengali} onChange={(e) => setBengali(e.target.value)} />}</Field>
        </div>
        <Field label="About">{(id) => <input id={id} value={about} onChange={(e) => setAbout(e.target.value)} />}</Field>
        <div className="form-row">
          <Field label="Class of the data">{(id) => <select id={id} value={dataClass} onChange={(e) => setClass(e.target.value)}>{["internal", "confidential", "restricted"].map((c) => <option key={c}>{c}</option>)}</select>}</Field>
          <Field label="Organization on each page">{(id) => <input id={id} value={brand.name} onChange={(e) => setBrand({ ...brand, name: e.target.value })} />}</Field>
          <Field label="Color" hint="Dark enough for white text.">{(id) => <input id={id} type="color" value={brand.color} onChange={(e) => setBrand({ ...brand, color: e.target.value })} />}</Field>
        </div>
        <Field label="Last line of each page">{(id) => <input id={id} value={brand.footer} onChange={(e) => setBrand({ ...brand, footer: e.target.value })} />}</Field>
        <label className="check"><input type="checkbox" checked={narrative} onChange={(e) => setNarrative(e.target.checked)} />Begin with sentences that are written from the figures</label>
        {parts.map((p, i) => (
          <fieldset key={i}>
            <legend>{i + 1}. {PARTS[p.kind]}</legend>
            {p.kind !== "page" && <div className="form-row">
              <Field label="Heading">{(id) => <input id={id} value={p.title} onChange={(e) => set(i, { title: e.target.value })} />}</Field>
              <Field label="Heading in Bengali">{(id) => <input id={id} lang="bn" value={p.title_bn ?? ""} onChange={(e) => set(i, { title_bn: e.target.value })} />}</Field>
            </div>}
            {p.kind === "text" && <Field label="Text">{(id) => <textarea id={id} className="text" required rows={4} value={p.text ?? ""} onChange={(e) => set(i, { text: e.target.value })} />}</Field>}
            {p.kind === "metrics" && <>
              <Field label="Figures" hint="Hold Ctrl for more than one.">{(id) => <select id={id} multiple size={7} value={p.metrics ?? []} onChange={(e) => set(i, { metrics: [...e.target.selectedOptions].map((o) => o.value) })}>{metrics.data?.metrics.map((m) => <option key={m.id} value={m.id}>{m.title}</option>)}</select>}</Field>
              <label className="check"><input type="checkbox" checked={p.compare ?? false} onChange={(e) => set(i, { compare: e.target.checked })} />Compare with the time before</label>
            </>}
            {(p.kind === "table" || p.kind === "chart") && <div className="form-row">
              <Field label="List">{(id) => <select id={id} value={p.dataset} onChange={(e) => set(i, { dataset: e.target.value, columns: [] })}>{datasets.data?.map((d) => <option key={d.id} value={d.id}>{d.title}</option>)}</select>}</Field>
              <Field label="Columns" hint="None chosen: all.">{(id) => <select id={id} multiple size={4} value={p.columns ?? []} onChange={(e) => set(i, { columns: [...e.target.selectedOptions].map((o) => o.value) })}>{datasets.data?.find((d) => d.id === p.dataset)?.columns.map((c) => <option key={c}>{c}</option>)}</select>}</Field>
              <Field label="Rows at most">{(id) => <input id={id} type="number" min={1} max={5000} value={p.rows ?? 200} onChange={(e) => set(i, { rows: Number(e.target.value) })} />}</Field>
            </div>}
            <div className="actions">
              <button type="button" className="link" disabled={i === 0} aria-label={`Move part ${i + 1} up`} onClick={() => move(i, -1)}>Up</button>
              <button type="button" className="link" disabled={i === parts.length - 1} aria-label={`Move part ${i + 1} down`} onClick={() => move(i, 1)}>Down</button>
              <button type="button" className="link" disabled={parts.length === 1} aria-label={`Remove part ${i + 1}`} onClick={() => setParts(parts.filter((_, j) => j !== i))}>Remove</button>
            </div>
          </fieldset>
        ))}
        <div className="actions">{(Object.keys(PARTS) as ReportPart["kind"][]).map((k) => <button key={k} type="button" onClick={() => setParts([...parts, fresh(k)])}>Add: {PARTS[k]}</button>)}</div>
        <ErrorNote error={save.error ?? remove.error ?? preview.error} />
        <div className="actions">
          <button type="submit" className="primary" disabled={save.isPending}>Save the design</button>
          <button type="button" disabled={preview.isPending} onClick={() => preview.mutate(undefined)}>Preview with the data of now</button>
          {record && <button type="button" onClick={() => setHistory(true)}>Versions</button>}
          {record && <ConfirmButton label="Delete" confirm="Delete this design" onConfirm={() => remove.mutate(undefined)} />}
        </div>
      </form>
      {preview.data && <SnapshotView snapshot={preview.data.snapshot} />}
      {history && record && <DesignHistory record={record} onClose={() => setHistory(false)} onBack={onClose} />}
    </Dialog>
  );
}

function DesignHistory({ record, onClose, onBack }: { record: Stored<ReportDesign>; onClose: () => void; onBack: () => void }) {
  const found = useQuery({ queryKey: ["reporting", "design", record.id], queryFn: () => api.get<Change<ReportDesign>[]>(`/reporting/designs/${record.id}/history`) });
  const restore = useChange((version: number) => api.post(`/reporting/designs/${record.id}/restore/${version}`), ["reporting"], onBack);
  return (
    <Dialog title="Earlier versions" onClose={onClose}>
      <ErrorNote error={found.error ?? restore.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Version", "Change", "By", "When (UTC)", ""]} empty="None." rows={found.data.map((c) => ({ key: String(c.version), cells: [c.version, `${c.change}, ${c.data.parts.length} parts`, c.actor, formatDateTime(c.ts),
        c.version === record.version ? "" : <ConfirmButton key="r" label="Go back to it" confirm={`Use version ${c.version}`} onConfirm={() => restore.mutate(c.version)} />] }))} />}
    </Dialog>
  );
}
