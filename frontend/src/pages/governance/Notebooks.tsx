import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, SpecForm, StepButton, useChange } from "../../components/forms";
import { Rows } from "../../components/soc";
import { Empty, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime, formatNumber, presetRange } from "../../format";
import type { Cell, Notebook, Stored } from "../../governance";
import type { TimeRange } from "../../types";

interface Side { events: number; from: string; to: string }
interface Joined { rows: { value: string; first: Side; second: Side | null }[]; is_cut?: boolean; note?: string }

export function JoinTable({ data }: { data: Joined }) {
  return <Rows head={["Value", "First search", "Second search"]} empty="No value is in both." rows={data.rows.map((r) => ({ key: r.value, cells: [<code key="v">{r.value}</code>, `${formatNumber(r.first.events)} events from ${formatDateTime(r.first.from)}`, r.second ? `${formatNumber(r.second.events)} events from ${formatDateTime(r.second.from)}` : "none"] }))} />;
}

const JOIN = [
  { name: "first", label: "First search", required: true, hint: "For example action:logon outcome:failure" }, { name: "second", label: "Second search", required: true }, { name: "first_field", label: "Joined by the field", required: true },
  { name: "second_field", label: "Its name in the second search", hint: "Empty: the same field" }, { name: "keep", label: "Show", kind: "select" as const, options: [{ value: "both", label: "Values that both found" }, { value: "first_only", label: "Values that only the first found" }] },
  { name: "within_minutes", label: "The second follows within minutes", kind: "number" as const, min: 0, hint: "0: at any time of the period" },
];

/** Two searches, joined by a field. For the Hunting page. */
export function Join({ range }: { range: TimeRange }) {
  const [found, setFound] = useState<Joined | null>(null);
  return (
    <Panel title="Two searches together">
      <p className="hint">For questions such as: which accounts failed to sign in, and then changed a payment?</p>
      <SpecForm fields={JOIN} initial={{ within_minutes: 0 }} submit="Search" keys={[]} save={async (v) => setFound(await api.post<Joined>("/hunting/join", { ...v, range }))} />
      {found && <><JoinTable data={found} />{found.is_cut && <p className="note note-warn">One of the searches found too many values, so something can be missing. Make it narrower.</p>}</>}
    </Panel>
  );
}

function Result({ cell }: { cell: Cell }) {
  const r = cell.result;
  if (!r) return <p className="hint">Not run yet.</p>;
  return (
    <>
      {cell.kind === "join" ? <JoinTable data={r as unknown as Joined} /> : cell.kind === "top"
        ? <Rows head={["Value", "Events"]} numeric={[1]} empty="Nothing found." rows={(r.values as [string, number][]).map(([v, n]) => ({ key: v, cells: [v, formatNumber(n)] }))} />
        : <Rows head={["Time (UTC)", "Source", "Event"]} empty="Nothing found." rows={(r.rows as Record<string, unknown>[]).slice(0, 10).map((e, i) => ({ key: String(i), cells: [formatDateTime(String(e.timestamp)), String(e.source_name ?? ""), <span key="m" className="wrap-text">{String(e.message ?? e.action ?? "")}</span>] }))} />}
      <p className="hint">{r.total !== undefined && `${formatNumber(r.total)} events. `}Run by {r.ran_by} on {formatDateTime(r.ran_at)} UTC. Sum <code>{r.sha256.slice(0, 16)}</code></p>
    </>
  );
}

function Book({ record }: { record: Stored<Notebook> }) {
  const [conclusion, setConclusion] = useState(record.data.conclusion);
  const [add, setAdd] = useState<Cell["kind"] | null>(null);
  const put = (data: Notebook) => api.put(`/notebooks/${record.id}`, { ...data, name: record.name, version: record.version });
  const save = useChange(() => put({ ...record.data, conclusion }), ["notebooks"]);
  const { cells } = record.data;
  return (
    <>
      <p>{record.data.question}</p>
      <p className="hint">Looks at {formatDateTime(record.data.start)} to {formatDateTime(record.data.end)} UTC. {record.data.techniques.join(", ")}</p>
      {cells.map((cell, i) => (
        <Panel key={i} title={cell.kind === "text" ? "Note" : cell.kind === "join" ? "Two searches" : cell.kind === "top" ? `Most frequent ${cell.field || "user"}` : "Search"}
          actions={<>{cell.kind !== "text" && <StepButton label={cell.result ? "Run again" : "Run"} keys={["notebooks"]} work={() => api.post(`/notebooks/${record.id}/cells/${i}/run`)} />}<StepButton label="Remove" keys={["notebooks"]} work={() => put({ ...record.data, cells: cells.filter((_, j) => j !== i) })} /></>}>
          {cell.kind === "text" ? <p className="prose pre">{cell.text}</p> : <>{cell.kind !== "join" && <p><code>{cell.text || "everything"}</code></p>}<Result cell={cell} /></>}
        </Panel>
      ))}
      <div className="actions">{(["text", "search", "top", "join"] as const).map((k) => <button key={k} type="button" onClick={() => setAdd(k)}>{{ text: "Add a note", search: "Add a search", top: "Add most frequent values", join: "Add two searches" }[k]}</button>)}</div>
      <Panel title="Conclusion">
        <Field label="What this hunt found">{(id) => <textarea id={id} rows={4} value={conclusion} onChange={(e) => setConclusion(e.target.value)} />}</Field>
        <ErrorNote error={save.error} />
        <div className="actions"><button type="button" className="primary" disabled={save.isPending || conclusion === record.data.conclusion} onClick={() => save.mutate(undefined)}>Save</button>{save.isSuccess && <Status kind="good">Saved</Status>}</div>
      </Panel>
      {add && <FormDialog title="New cell" onClose={() => setAdd(null)} submit="Add" keys={["notebooks"]} initial={{ within_minutes: 0 }}
        fields={add === "join" ? JOIN : [{ name: "text", label: add === "text" ? "Note" : "Search", kind: add === "text" ? "area" as const : "text" as const, required: add === "text" }, ...(add === "top" ? [{ name: "field", label: "Field", required: true }] : [])]}
        save={(v) => put({ ...record.data, cells: [...cells, add === "join" ? { kind: add, text: "", field: "", join: v, result: null } : { kind: add, text: String(v.text), field: String(v.field ?? ""), join: null, result: null }] })} />}
    </>
  );
}

export default function Notebooks() {
  const list = useQuery({ queryKey: ["notebooks"], queryFn: () => api.get<Stored<Notebook>[]>("/notebooks") });
  const [open, setOpen] = useState("");
  const [make, setMake] = useState(false);
  const record = list.data?.find((n) => n.id === open);
  return (
    <>
      <header className="page-head"><h1>{record ? record.name : "Hunting notebooks"}</h1><div className="actions">{record ? <button type="button" onClick={() => setOpen("")}>All notebooks</button> : <button type="button" onClick={() => setMake(true)}>New notebook</button>}</div></header>
      <ErrorNote error={list.error} />
      {list.isPending && <Loading />}
      {!record && list.data && (list.data.length === 0 ? <Empty>No notebook yet. A notebook keeps the question of a hunt, its searches with their results, and what you concluded, so others can repeat it.</Empty> : (
        <section className="panel flush"><Rows head={["Name", "Question", "Changed (UTC)", "State"]} empty="" rows={list.data.map((n) => ({ key: n.id, cells: [<button key="o" type="button" className="link" onClick={() => setOpen(n.id)}>{n.name}</button>, n.data.question, `${formatDateTime(n.updated_at)} by ${n.updated_by}`, n.data.conclusion ? <Status kind="good">Concluded</Status> : <Status kind="new">Open</Status>] }))} /></section>
      ))}
      {record && <Book key={`${record.id}${record.version}`} record={record} />}
      {make && <FormDialog title="New notebook" onClose={() => setMake(false)} submit="Start" keys={["notebooks"]} initial={{ techniques: [], ...presetRange("last_7d") }}
        fields={[{ name: "name", label: "Name", required: true }, { name: "question", label: "What you want to find out", kind: "area", required: true }, { name: "start", label: "From (UTC)", kind: "time", required: true }, { name: "end", label: "To (UTC)", kind: "time", required: true }, { name: "techniques", label: "Techniques", kind: "lines", hint: "Numbers of MITRE ATT&CK such as T1078" }]}
        save={(v) => api.post("/notebooks", v)} />}
    </>
  );
}
