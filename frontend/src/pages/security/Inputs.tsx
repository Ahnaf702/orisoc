import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "../../api";
import { ConfirmButton } from "../../components/soc";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { formatNumber } from "../../format";
import { ago } from "../../security";
import { useCan } from "../../session";
import type { InputInfo, InputKind, JsonField, RoutingRule } from "../../soc";

const isList = (f: JsonField) => f.type === "array";
const isMap = (f: JsonField) => f.type === "object";
const label = (name: string) => {
  const text = name.replaceAll("_", " ").replace("url", "URL").replace("tls", "TLS").replace("id ", "ID ");
  return text.charAt(0).toUpperCase() + text.slice(1);
};
const toText = (f: JsonField, value: unknown) => {
  if (isList(f)) return ((value as string[] | undefined) ?? []).join("\n");
  if (isMap(f)) return Object.entries((value as Record<string, string> | undefined) ?? {}).map(([k, v]) => `${k} = ${v}`).join("\n");
  return value === undefined || value === null ? "" : String(value);
};
/** The server checks everything again. This only turns text back into the types of the schema. */
export function fromText(f: JsonField, text: string): unknown {
  const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
  if (isList(f)) return lines;
  if (isMap(f)) return Object.fromEntries(lines.map((l) => [l.split("=")[0]?.trim() ?? "", l.split("=").slice(1).join("=").trim()]));
  if (f.type === "integer") return Number(text);
  if (f.type === "boolean") return text === "true";
  return text;
}

function InputDialog({ input, catalog, onClose }: { input: InputInfo | null; catalog: InputKind[]; onClose: () => void }) {
  const canEdit = useCan("tenants:manage");
  const client = useQueryClient();
  const [kind, setKind] = useState(input?.kind ?? catalog[0]?.kind ?? "");
  const [name, setName] = useState(input?.name ?? "");
  const [enabled, setEnabled] = useState(input?.is_enabled ?? true);
  const [values, setValues] = useState<Record<string, string>>({});
  const chosen = catalog.find((c) => c.kind === kind);
  const fields = Object.entries(chosen?.schema.properties ?? {});
  const current = (key: string, f: JsonField) => values[key] ?? toText(f, input?.kind === kind ? input.settings[key] ?? f.default : f.default);
  const done = () => {
    void client.invalidateQueries({ queryKey: ["inputs"] });
    onClose();
  };
  const save = useMutation({
    mutationFn: () => {
      const settings = Object.fromEntries(fields.map(([key, f]) => [key, fromText(f, current(key, f))]));
      const body = { name, kind, settings, is_enabled: enabled };
      return input ? api.put(`/inputs/${input.id}`, body) : api.post("/inputs", body);
    },
    onSuccess: done,
  });
  const remove = useMutation({ mutationFn: () => api.delete(`/inputs/${input?.id ?? ""}`), onSuccess: done });
  return (
    <Dialog side title={input ? input.name : "New input"} onClose={onClose}>
      {input?.error && <p className="note note-error">{input.error}</p>}
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <fieldset disabled={!canEdit}>
          <Field label="Read from">
            {(id) => (
              <select id={id} disabled={!!input} value={kind} onChange={(e) => {
                setKind(e.target.value);
                setValues({});
              }}>
                {catalog.map((c) => <option key={c.kind} value={c.kind}>{c.title}</option>)}
              </select>
            )}
          </Field>
          <Field label="Name">{(id) => <input id={id} required minLength={2} maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          {fields.map(([key, f]) => {
            const required = chosen?.schema.required?.includes(key) ?? false;
            const value = current(key, f);
            const set = (text: string) => setValues({ ...values, [key]: text });
            if (f.type === "boolean") {
              return <label key={key} className="check"><input type="checkbox" checked={value === "true"} onChange={(e) => set(String(e.target.checked))} />{label(key)}</label>;
            }
            return (
              <Field key={key} label={label(key)} hint={key.endsWith("_file") ? "The name of a file in the secrets folder of this tenant. The password itself is never entered here." : isList(f) ? "One on each line" : isMap(f) ? "One on each line, as ours = theirs" : undefined}>
                {(id) => {
                  if (f.enum) return <select id={id} value={value} onChange={(e) => set(e.target.value)}>{f.enum.map((o) => <option key={o}>{o}</option>)}</select>;
                  if (isList(f) || isMap(f)) return <textarea id={id} rows={3} required={required} value={value} onChange={(e) => set(e.target.value)} />;
                  return <input id={id} type={f.type === "integer" ? "number" : "text"} min={f.minimum} max={f.maximum} required={required} value={value} onChange={(e) => set(e.target.value)} />;
                }}
              </Field>
            );
          })}
          <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />Read from it</label>
        </fieldset>
        <ErrorNote error={save.error ?? remove.error} />
        {canEdit && (
          <div className="actions">
            <button type="submit" className="primary" disabled={save.isPending}>Save input</button>
            {input && <ConfirmButton label="Delete" confirm="Delete, events stay" busy={remove.isPending} onConfirm={() => remove.mutate()} />}
          </div>
        )}
      </form>
    </Dialog>
  );
}

export function Inputs() {
  const canEdit = useCan("tenants:manage");
  const [open, setOpen] = useState<InputInfo | "new" | null>(null);
  const catalog = useQuery({ queryKey: ["inputs", "catalog"], queryFn: () => api.get<InputKind[]>("/inputs/catalog"), staleTime: Infinity });
  const inputs = useQuery({ queryKey: ["inputs"], queryFn: () => api.get<InputInfo[]>("/inputs"), refetchInterval: 15_000 });
  const titles = Object.fromEntries((catalog.data ?? []).map((c) => [c.kind, c.title]));
  return (
    <Panel title="Inputs" className="flush" actions={canEdit && <button type="button" onClick={() => setOpen("new")}>Add input</button>}>
      <p className="hint inset">Places that Vigitara reads by itself: queues, databases, files, web APIs, threat feeds and inventories.</p>
      <ErrorNote error={inputs.error ?? catalog.error} />
      {inputs.isPending && <Loading />}
      {inputs.data?.length === 0 && <Empty>No inputs yet.{!canEdit && " An administrator of the platform can add them."}</Empty>}
      {inputs.data && inputs.data.length > 0 && (
        <div className="table-wrap">
          <table className="rows">
            <thead><tr><th>Name</th><th>Kind</th><th>State</th><th>Last round</th><th className="num">Records</th></tr></thead>
            <tbody>
              {inputs.data.map((i) => (
                <tr key={i.id} onClick={() => setOpen(i)}>
                  <td><button type="button" className="link" onClick={() => setOpen(i)}>{i.name}</button></td>
                  <td>{titles[i.kind] ?? i.kind}</td>
                  <td title={i.error}>{!i.is_enabled ? <Status kind="idle">Off</Status> : i.error ? <Status kind="bad">Problem</Status> : i.last_run ? <Status kind="good">Reading</Status> : <Status kind="idle">Waiting</Status>}</td>
                  <td>{ago(i.last_run)}</td>
                  <td className="num">{formatNumber(i.events)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {open && catalog.data && <InputDialog input={open === "new" ? null : open} catalog={catalog.data} onClose={() => setOpen(null)} />}
    </Panel>
  );
}

const ACTIONS: Record<RoutingRule["action"], string> = {
  drop: "Do not store", retain: "Keep for other days", tag: "Add a tag", aggregate: "Join repeats into one", forward: "Send a copy by syslog",
};
const NEW_RULE: Omit<RoutingRule, "id"> = {
  name: "", query: "", action: "drop", position: 100, days: 30, tag: "", host: "", port: 514, protocol: "tcp", is_enabled: true,
};

function RoutingDialog({ rule, onClose }: { rule: RoutingRule | null; onClose: () => void }) {
  const client = useQueryClient();
  const [form, setForm] = useState(() => (rule ? { ...rule } : { ...NEW_RULE }));
  const done = () => {
    void client.invalidateQueries({ queryKey: ["routing"] });
    onClose();
  };
  const save = useMutation({
    mutationFn: () => {
      const body = Object.fromEntries(Object.keys(NEW_RULE).map((k) => [k, form[k as keyof typeof NEW_RULE]]));
      return rule ? api.put(`/routing/${rule.id}`, body) : api.post("/routing", body);
    },
    onSuccess: done,
  });
  const remove = useMutation({ mutationFn: () => api.delete(`/routing/${rule?.id ?? ""}`), onSuccess: done });
  return (
    <Dialog title={rule ? rule.name : "New routing rule"} onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <Field label="Name">{(id) => <input id={id} required minLength={2} maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
        <Field label="Events" hint="The same language as the log search">{(id) => <input id={id} className="query" required maxLength={2000} value={form.query} onChange={(e) => setForm({ ...form, query: e.target.value })} />}</Field>
        <Field label="What to do">
          {(id) => <select id={id} value={form.action} onChange={(e) => setForm({ ...form, action: e.target.value as RoutingRule["action"] })}>{Object.entries(ACTIONS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>}
        </Field>
        {form.action === "drop" && <p className="note note-warn">These events are gone. No rule, search or report can see them later.</p>}
        {form.action === "retain" && <Field label="Days">{(id) => <input id={id} type="number" min={1} max={3650} value={form.days} onChange={(e) => setForm({ ...form, days: Number(e.target.value) })} />}</Field>}
        {form.action === "tag" && <Field label="Tag">{(id) => <input id={id} required maxLength={40} value={form.tag} onChange={(e) => setForm({ ...form, tag: e.target.value })} />}</Field>}
        {form.action === "forward" && (
          <div className="form-row">
            <Field label="Server">{(id) => <input id={id} required value={form.host} onChange={(e) => setForm({ ...form, host: e.target.value })} />}</Field>
            <Field label="Port">{(id) => <input id={id} type="number" min={1} max={65535} value={form.port} onChange={(e) => setForm({ ...form, port: Number(e.target.value) })} />}</Field>
            <Field label="Protocol">{(id) => <select id={id} value={form.protocol} onChange={(e) => setForm({ ...form, protocol: e.target.value as "udp" | "tcp" })}><option>tcp</option><option>udp</option></select>}</Field>
          </div>
        )}
        <Field label="Order" hint="Smaller numbers come first">{(id) => <input id={id} type="number" min={0} max={9999} value={form.position} onChange={(e) => setForm({ ...form, position: Number(e.target.value) })} />}</Field>
        <label className="check"><input type="checkbox" checked={form.is_enabled} onChange={(e) => setForm({ ...form, is_enabled: e.target.checked })} />Use this rule</label>
        <ErrorNote error={save.error ?? remove.error} />
        <div className="actions">
          <button type="submit" className="primary" disabled={save.isPending}>Save rule</button>
          {rule && <ConfirmButton label="Delete" confirm="Delete rule" busy={remove.isPending} onConfirm={() => remove.mutate()} />}
        </div>
      </form>
    </Dialog>
  );
}

export function Routing() {
  const canEdit = useCan("sources:write");
  const [open, setOpen] = useState<RoutingRule | "new" | null>(null);
  const rules = useQuery({ queryKey: ["routing"], queryFn: () => api.get<RoutingRule[]>("/routing") });
  return (
    <Panel title="Routing" className="flush" actions={canEdit && <button type="button" onClick={() => setOpen("new")}>Add rule</button>}>
      <p className="hint inset">What happens to events between the parser and the storage. Without rules, everything is stored.</p>
      <ErrorNote error={rules.error} />
      {rules.data?.length === 0 && <Empty>No routing rules.</Empty>}
      {rules.data && rules.data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th className="num">Order</th><th>Name</th><th>Events</th><th>What happens</th><th>State</th></tr></thead>
            <tbody>
              {rules.data.map((r) => (
                <tr key={r.id}>
                  <td className="num">{r.position}</td>
                  <td>{canEdit ? <button type="button" className="link" onClick={() => setOpen(r)}>{r.name}</button> : r.name}</td>
                  <td className="raw">{r.query}</td>
                  <td>{ACTIONS[r.action]}{r.action === "retain" && `, ${r.days}`}{r.action === "tag" && `, ${r.tag}`}{r.action === "forward" && `, ${r.host}:${r.port}`}</td>
                  <td><Status kind={r.is_enabled ? "good" : "idle"}>{r.is_enabled ? "On" : "Off"}</Status></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {open && <RoutingDialog rule={open === "new" ? null : open} onClose={() => setOpen(null)} />}
    </Panel>
  );
}
