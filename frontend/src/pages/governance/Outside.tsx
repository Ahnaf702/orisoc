import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, useChange } from "../../components/forms";
import { DataTable } from "../../components/charts";
import { Rows } from "../../components/soc";
import { ErrorNote, Field, Panel, Status } from "../../components/ui";
import type { ComputerAnswer, Question, Stored } from "../../governance";
import { useCan } from "../../session";

interface Desk { kind: "jira" | "servicenow"; is_enabled: boolean; address: string; username: string; credential: string; project: string; ticket_type: string; table: string; send_title: boolean }
interface Connection { id: string; name: string; is_enabled: boolean }

/** Service desks and the connection that asks computers. All are off until somebody turns them on. */
export function Outside() {
  const isPlatform = useCan("tenants:manage");
  const canAsk = useCan("response:request");
  const desks = useQuery({ queryKey: ["desks"], queryFn: () => api.get<Stored<Desk>[]>("/desks") });
  const endpoints = useQuery({ queryKey: ["endpoints"], enabled: canAsk, queryFn: () => api.get<{ questions: Question[]; connections: Connection[] }>("/endpoints") });
  const [desk, setDesk] = useState<Stored<Desk> | "new" | null>(null);
  const [link, setLink] = useState<Connection | "new" | null>(null);
  const mark = (on: boolean) => (on ? <Status kind="good">On</Status> : <Status kind="idle">Off</Status>);
  return (
    <>
      <Panel title="Service desks" className="flush" actions={isPlatform && <button type="button" onClick={() => setDesk("new")}>Add a service desk</button>}>
        <p className="hint inset">Cases can have a ticket there. Status and comments go both ways, and OriSOC asks a person when both sides changed. Tested with simulators of Jira and ServiceNow, not with your own.</p>
        <ErrorNote error={desks.error} />
        {desks.data && <Rows head={["Name", "Product", "State"]} empty="No service desk yet." rows={desks.data.map((d) => ({ key: d.id, cells: [isPlatform ? <button key="n" type="button" className="link" onClick={() => setDesk(d)}>{d.name}</button> : d.name, d.data.kind === "jira" ? "Jira" : "ServiceNow", mark(d.data.is_enabled)] }))} />}
      </Panel>
      {canAsk && <Panel title="Questions to computers" className="flush" actions={isPlatform && <button type="button" onClick={() => setLink("new")}>Connect Fleet</button>}>
        <p className="hint inset">A fixed set of questions that read and change nothing, asked with osquery over Fleet. Ask them on the page of a case.</p>
        <ErrorNote error={endpoints.error} />
        {endpoints.data && <Rows head={["Connection", "State"]} empty="No connection yet." rows={endpoints.data.connections.map((c) => ({ key: c.id, cells: [isPlatform ? <button key="n" type="button" className="link" onClick={() => setLink(c)}>{c.name}</button> : c.name, mark(c.is_enabled)] }))} />}
      </Panel>}
      {desk && <FormDialog title={desk === "new" ? "New service desk" : desk.name} onClose={() => setDesk(null)} submit="Save" keys={["desks"]} initial={desk === "new" ? { ticket_type: "Task", table: "incident" } : { name: desk.name, ...desk.data }}
        fields={[{ name: "name", label: "Name", required: true }, { name: "kind", label: "Product", kind: "select", options: [{ value: "jira", label: "Jira" }, { value: "servicenow", label: "ServiceNow" }] }, { name: "is_enabled", label: "Use it", kind: "check" }, { name: "address", label: "Address", required: true }, { name: "username", label: "User name", hint: "Empty: the credential is a bearer token" }, { name: "credential", label: "Credential", required: true, hint: "A name from Credentials" },
          { name: "project", label: "Jira: key of the project" }, { name: "ticket_type", label: "Jira: type of the ticket" }, { name: "table", label: "ServiceNow: table" }, { name: "send_title", label: "Send the title of the case", kind: "check", hint: "A title can name people. Without it the ticket has only the number." }]}
        save={(v) => (desk === "new" ? api.post("/desks", v) : api.put(`/desks/${desk.id}`, v))} />}
      {link && <FormDialog title={link === "new" ? "Connect Fleet" : link.name} onClose={() => setLink(null)} submit="Save" keys={["endpoints"]} initial={link === "new" ? {} : { name: link.name, is_enabled: link.is_enabled }}
        fields={[{ name: "name", label: "Name", required: true }, { name: "is_enabled", label: "Use it", kind: "check" }, { name: "address", label: "Address", required: true, hint: "https://fleet.example.com" }, { name: "credential", label: "Credential", required: true, hint: "The token of an account of Fleet with the role observer+" }]}
        save={(v) => (link === "new" ? api.post("/endpoints/connections", v) : api.put(`/endpoints/connections/${link.id}`, v))} />}
    </>
  );
}

export function AskComputer({ caseId }: { caseId: string }) {
  const canAsk = useCan("response:request");
  const found = useQuery({ queryKey: ["endpoints"], enabled: canAsk, queryFn: () => api.get<{ questions: Question[]; connections: Connection[] }>("/endpoints") });
  const open = found.data?.connections.filter((c) => c.is_enabled) ?? [];
  const [form, setForm] = useState({ computer: "", question: "", parameters: {} as Record<string, string> });
  const ask = useChange(() => api.post<ComputerAnswer>("/endpoints/ask", { ...form, connection: open[0]?.name, case_id: caseId }), []);
  const question = found.data?.questions.find((q) => q.name === form.question);
  const a = ask.data;
  if (!open.length) return null;
  return (
    <Panel title="Ask a computer">
      <form onSubmit={(e) => {
        e.preventDefault();
        ask.mutate(undefined);
      }}>
        <Field label="Computer">{(id) => <input id={id} required value={form.computer} onChange={(e) => setForm({ ...form, computer: e.target.value })} />}</Field>
        <Field label="Question" hint={question?.sql}>{(id) => <select id={id} required value={form.question} onChange={(e) => setForm({ ...form, question: e.target.value, parameters: {} })}><option value="">Choose</option>{found.data?.questions.map((q) => <option key={q.name} value={q.name}>{q.title}</option>)}</select>}</Field>
        {question?.parameters.map((p) => <Field key={p} label={p}>{(id) => <input id={id} required value={form.parameters[p] ?? ""} onChange={(e) => setForm({ ...form, parameters: { ...form.parameters, [p]: e.target.value } })} />}</Field>)}
        <ErrorNote error={ask.error} />
        <button type="submit" className="primary" disabled={ask.isPending}>{ask.isPending ? "Asking" : "Ask"}</button>
      </form>
      {a && (a.status === "answered" && a.answer ? <>{a.answer.length ? <DataTable columns={Object.keys(a.answer[0] ?? {})} rows={a.answer.map((r) => Object.values(r))} /> : <p>The computer answered with nothing.</p>}{a.is_cut && <p className="hint">Only a part of the answer is kept.</p>}</> : <p><Status kind="warn">{a.problem || a.status}</Status></p>)}
    </Panel>
  );
}
