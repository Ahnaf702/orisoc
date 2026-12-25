import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "../../api";
import { Dialog, Empty, ErrorNote, Field, Panel } from "../../components/ui";
import type { CustomParser, ParserDefinition, ParserInfo } from "../../security";
import { useCan } from "../../session";

const NEW: CustomParser = {
  name: "", description: "",
  definition: {
    format: "regex", match: "", pattern: "", fields: {}, constants: {}, value_map: {}, timestamp_field: "",
    timestamp_format: "",
  },
};

/** One "name = value" pair per line, which is easier to edit than JSON. */
export const toLines = (map: Record<string, string>) => Object.entries(map).map(([k, v]) => `${k} = ${v}`).join("\n");
export function fromLines(text: string): Record<string, string> {
  const pairs = text.split("\n").map((line) => {
    const at = line.indexOf("=");
    return at < 0 ? [line.trim(), ""] : [line.slice(0, at).trim(), line.slice(at + 1).trim()];
  });
  return Object.fromEntries(pairs.filter(([k]) => k)) as Record<string, string>;
}
export function mapToLines(map: ParserDefinition["value_map"]): string {
  return Object.entries(map).flatMap(([field, values]) => Object.entries(values).map(([from, to]) => `${field}: ${from} = ${to}`)).join("\n");
}
export function mapFromLines(text: string): ParserDefinition["value_map"] {
  const result: ParserDefinition["value_map"] = {};
  for (const line of text.split("\n")) {
    const [, field, from, to] = /^\s*(\w+)\s*:\s*(.*?)\s*=\s*(.*?)\s*$/.exec(line) ?? [];
    if (field && from !== undefined && to !== undefined) result[field] = { ...result[field], [from]: to };
  }
  return result;
}

function ParserDialog({ parser, onClose }: { parser: CustomParser | null; onClose: () => void }) {
  const canEdit = useCan("sources:write");
  const client = useQueryClient();
  const start = parser ?? NEW;
  const [name, setName] = useState(start.name);
  const [description, setDescription] = useState(start.description);
  const [d, setD] = useState(start.definition);
  const [text, setText] = useState({
    fields: toLines(d.fields), constants: toLines(d.constants), values: mapToLines(d.value_map),
  });
  const [sample, setSample] = useState("");
  const [confirming, setConfirming] = useState(false);
  const fields = useQuery({ queryKey: ["parser-fields"], queryFn: () => api.get<string[]>("/parsers/fields"), staleTime: Infinity });
  const definition = (): ParserDefinition => ({
    ...d, fields: fromLines(text.fields), constants: fromLines(text.constants), value_map: mapFromLines(text.values),
  });
  const done = () => {
    void client.invalidateQueries({ queryKey: ["parsers"] });
    void client.invalidateQueries({ queryKey: ["custom-parsers"] });
    onClose();
  };
  const test = useMutation({
    mutationFn: () => api.post<Record<string, unknown>[]>("/parsers/test", { text: sample, definition: definition() }),
  });
  const save = useMutation({
    mutationFn: () => (parser
      ? api.put(`/parsers/custom/${name}`, { description, definition: definition() })
      : api.post("/parsers/custom", { name, description, definition: definition() })),
    onSuccess: done,
  });
  const remove = useMutation({ mutationFn: () => api.delete(`/parsers/custom/${name}`), onSuccess: done });
  return (
    <Dialog side title={parser ? parser.name : "New log format"} onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <fieldset disabled={!canEdit}>
          <div className="form-row">
            <Field label="Name" hint="Small letters, digits and _">{(id) => <input id={id} required pattern="[a-z][a-z0-9_]{1,48}" disabled={parser !== null} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
            <Field label="Kind">
              {(id) => (
                <select id={id} value={d.format} onChange={(e) => setD({ ...d, format: e.target.value as ParserDefinition["format"] })}>
                  <option value="regex">Text, with a pattern</option>
                  <option value="key_value">key=value pairs</option>
                  <option value="json">JSON or XML</option>
                  <option value="csv">CSV, separated values</option>
                </select>
              )}
            </Field>
          </div>
          <Field label="Description">{(id) => <input id={id} maxLength={300} value={description} onChange={(e) => setDescription(e.target.value)} />}</Field>
          <Field label="Use it for lines that match" hint="An RE2 expression. Leave it empty to use this format only where a log source names it.">
            {(id) => <input id={id} className="query" spellCheck={false} value={d.match} onChange={(e) => setD({ ...d, match: e.target.value })} />}
          </Field>
          {d.format === "regex" && (
            <Field label="Pattern" hint="Name each part, such as (?P<src_ip>\S+)">
              {(id) => <textarea id={id} required rows={3} spellCheck={false} value={d.pattern} onChange={(e) => setD({ ...d, pattern: e.target.value })} />}
            </Field>
          )}
          {d.format === "csv" && (
            <Field label="Columns" hint="Their names in order, with the separator of the log between them: time;user;ip">
              {(id) => <input id={id} required className="query" spellCheck={false} value={d.pattern} onChange={(e) => setD({ ...d, pattern: e.target.value })} />}
            </Field>
          )}
          <Field label="Fields" hint={`One per line: src_ip = client. Possible: ${(fields.data ?? []).join(", ")}`}>
            {(id) => <textarea id={id} rows={4} spellCheck={false} value={text.fields} onChange={(e) => setText({ ...text, fields: e.target.value })} />}
          </Field>
          <Field label="Fixed values" hint="One per line: action = logon">
            {(id) => <textarea id={id} rows={2} spellCheck={false} value={text.constants} onChange={(e) => setText({ ...text, constants: e.target.value })} />}
          </Field>
          <Field label="Replace values" hint="One per line: outcome: DENIED = failure">
            {(id) => <textarea id={id} rows={2} spellCheck={false} value={text.values} onChange={(e) => setText({ ...text, values: e.target.value })} />}
          </Field>
          <div className="form-row">
            <Field label="Time field">{(id) => <input id={id} value={d.timestamp_field} onChange={(e) => setD({ ...d, timestamp_field: e.target.value })} />}</Field>
            <Field label="Time format" hint="Empty for common formats">{(id) => <input id={id} placeholder="%d.%m.%Y %H:%M:%S" value={d.timestamp_format} onChange={(e) => setD({ ...d, timestamp_format: e.target.value })} />}</Field>
          </div>
        </fieldset>
        <Field label="Example lines to test">{(id) => <textarea id={id} rows={3} spellCheck={false} value={sample} onChange={(e) => setSample(e.target.value)} />}</Field>
        <ErrorNote error={test.error ?? save.error ?? remove.error} />
        <div className="actions">
          {canEdit && <button type="submit" className="primary" disabled={save.isPending}>{save.isPending ? "Saving" : "Save format"}</button>}
          <button type="button" disabled={!sample.trim() || test.isPending} onClick={() => test.mutate()}>Test</button>
          {canEdit && parser && (
            <button type="button" className="danger" onClick={() => (confirming ? remove.mutate() : setConfirming(true))}>
              {confirming ? "Delete for good" : "Delete"}
            </button>
          )}
        </div>
      </form>
      {test.data?.map((row, i) => (
        <pre key={i} className="wrap">{JSON.stringify(row, null, 2)}</pre>
      ))}
    </Dialog>
  );
}

export function Parsers() {
  const canEdit = useCan("sources:write");
  const [open, setOpen] = useState<CustomParser | "new" | null>(null);
  const parsers = useQuery({ queryKey: ["parsers"], queryFn: () => api.get<ParserInfo[]>("/parsers") });
  const custom = useQuery({ queryKey: ["custom-parsers"], queryFn: () => api.get<CustomParser[]>("/parsers/custom") });
  const builtIn = parsers.data?.filter((p) => p.is_builtin) ?? [];
  return (
    <Panel title="Log formats" actions={canEdit && <button type="button" onClick={() => setOpen("new")}>New format</button>}>
      <ErrorNote error={parsers.error ?? custom.error} />
      {custom.data?.length === 0 && <Empty>You have not added formats of your own.</Empty>}
      {custom.data?.map((p) => (
        <div className="dataset" key={p.name}>
          <div><h3>{p.name}</h3><p>{p.description}</p></div>
          <button type="button" onClick={() => setOpen(p)}>Edit</button>
        </div>
      ))}
      <details className="sql">
        <summary>Built in<span>{builtIn.length} formats</span></summary>
        <ul className="plain">{builtIn.map((p) => <li key={p.name}>{p.title}</li>)}</ul>
      </details>
      {open && <ParserDialog parser={open === "new" ? null : open} onClose={() => setOpen(null)} />}
    </Panel>
  );
}
