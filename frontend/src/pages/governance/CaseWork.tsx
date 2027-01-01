import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { SpecForm, StepButton, useChange } from "../../components/forms";
import { PersonSelect } from "../../components/soc";
import { ErrorNote, Field, Panel, Status } from "../../components/ui";
import { formatDateTime } from "../../format";
import type { Archive, ArchiveTarget, Compartment, Stored } from "../../governance";
import { useCan } from "../../session";

interface Task { id: string; title: string; assignee: string; due_at: string | null; status: "open" | "done" | "dropped"; note: string }
interface Ticket { id: string; desk: string; external_id: string; external_url: string; status: string; conflict: { ticket: string; case: string } | null; problem: string }

export function Tasks({ caseId, isClosed }: { caseId: string; isClosed: boolean }) {
  const canWork = useCan("cases:write") && !isClosed;
  const [now] = useState(() => Date.now());
  const key = `tasks-${caseId}`;
  const list = useQuery({ queryKey: [key], queryFn: () => api.get<Task[]>(`/cases/${caseId}/tasks`) });
  const [form, setForm] = useState({ title: "", assignee: "", due_at: "" });
  const add = useChange(() => api.post(`/cases/${caseId}/tasks`, { title: form.title, assignee: form.assignee, due_at: form.due_at ? `${form.due_at}:00Z` : null }), [key], () => setForm({ title: "", assignee: "", due_at: "" }));
  const set = useChange(({ id, status }: { id: string; status: string }) => api.patch(`/cases/${caseId}/tasks/${id}`, { status }), [key]);
  return (
    <Panel title="Tasks">
      <ErrorNote error={list.error ?? add.error ?? set.error} />
      {list.data?.length === 0 && <p className="hint">No task yet.</p>}
      <ul className="history">{list.data?.map((t) => (
        <li key={t.id}>
          <label className="check"><input type="checkbox" disabled={!canWork || t.status === "dropped"} checked={t.status === "done"} onChange={(e) => set.mutate({ id: t.id, status: e.target.checked ? "done" : "open" })} />{t.title}</label>
          <span className="hint">{t.assignee || "Nobody"}{t.due_at && `, until ${formatDateTime(t.due_at)} UTC`}{t.note && `. ${t.note}`}</span>
          {t.status === "open" && t.due_at && Date.parse(t.due_at) < now && <Status kind="bad">Late</Status>}
        </li>
      ))}</ul>
      {canWork && <form onSubmit={(e) => {
        e.preventDefault();
        add.mutate(undefined);
      }}>
        <Field label="New task">{(id) => <input id={id} required minLength={2} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />}</Field>
        <div className="form-row"><Field label="For">{(id) => <PersonSelect id={id} value={form.assignee} onChange={(assignee) => setForm({ ...form, assignee })} />}</Field><Field label="Until (UTC)">{(id) => <input id={id} type="datetime-local" value={form.due_at} onChange={(e) => setForm({ ...form, due_at: e.target.value })} />}</Field></div>
        <button type="submit" disabled={add.isPending}>Add task</button>
      </form>}
    </Panel>
  );
}

const TICKET: Record<string, string> = { new: "Will be made", linked: "Linked", conflict: "Linked", unsure: "Nobody knows whether it was made", failed: "Failed" };

export function Tickets({ caseId }: { caseId: string }) {
  const canWork = useCan("cases:write");
  const key = `tickets-${caseId}`;
  const desks = useQuery({ queryKey: ["desks"], queryFn: () => api.get<Stored<{ is_enabled: boolean }>[]>("/desks") });
  const list = useQuery({ queryKey: [key], queryFn: () => api.get<Ticket[]>(`/cases/${caseId}/tickets`) });
  const open = desks.data?.filter((d) => d.data.is_enabled) ?? [];
  if (!open.length && !list.data?.length) return null;
  return (
    <Panel title="Tickets elsewhere">
      <ErrorNote error={list.error} />
      <ul className="history">{list.data?.map((t) => (
        <li key={t.id}>
          <strong>{t.external_url ? <a href={t.external_url} target="_blank" rel="noreferrer">{t.external_id}</a> : t.external_id || t.desk}</strong><span>{TICKET[t.status] ?? t.status}</span>{t.problem && <Status kind="bad">{t.problem}</Status>}
          {t.conflict && <><Status kind="warn">The case is {t.conflict.case}, and the ticket {t.conflict.ticket}</Status>{canWork && <StepButton label="I looked at it" keys={[key]} work={() => api.post(`/tickets/${t.id}/settle`, { seen: true })} />}</>}
          {["unsure", "failed"].includes(t.status) && canWork && <SpecForm submit="Save" keys={[key]} fields={[{ name: "external_id", label: "Number of the ticket", hint: "Empty: it was not made, so make it again" }]} save={(v) => api.post(`/tickets/${t.id}/settle`, v)} />}
        </li>
      ))}</ul>
      {canWork && open.length > 0 && <SpecForm submit="Link a ticket" keys={[key]} fields={[{ name: "desk", label: "Service desk", kind: "select", options: open.map((d) => d.name) }, { name: "external_id", label: "Existing ticket", hint: "Empty: a new one is made" }]} save={(v) => api.post(`/cases/${caseId}/tickets`, v)} />}
    </Panel>
  );
}

/** Who can see the case, and its package in an archive. */
export function Keeping({ caseId, compartment }: { caseId: string; compartment: string }) {
  const canWork = useCan("cases:write");
  const canKeep = useCan("users:manage");
  const groups = useQuery({ queryKey: ["compartments"], queryFn: () => api.get<Compartment[]>("/access/compartments") });
  const archives = useQuery({ queryKey: ["archives"], enabled: canKeep, queryFn: () => api.get<{ targets: Stored<ArchiveTarget>[]; archives: Archive[] }>("/evidence/archives") });
  const move = useChange((name: string) => api.patch(`/cases/${caseId}`, { compartment: name }), ["case", "cases"]);
  const mine = groups.data?.filter((g) => g.is_member) ?? [];
  const targets = archives.data?.targets.filter((t) => t.data.is_enabled) ?? [];
  const kept = archives.data?.archives.filter((a) => a.subject === `case:${caseId}`) ?? [];
  if (!compartment && !mine.length && !targets.length) return null;
  return (
    <Panel title="Who sees it, and where it is kept">
      <ErrorNote error={move.error ?? archives.error} />
      <p>{compartment ? <>Only members of <strong>{compartment}</strong> see this case.</> : "Everybody with the right to read cases sees it."}</p>
      {canWork && mine.length > 0 && <Field label="Compartment">{(id) => <select id={id} value={compartment} disabled={move.isPending} onChange={(e) => move.mutate(e.target.value)}><option value="">None</option>{mine.map((g) => <option key={g.id}>{g.name}</option>)}</select>}</Field>}
      {kept.map((a) => <p key={a.id} className="hint">Archived on {formatDateTime(a.created_at)} UTC in {a.target}{a.keep_until && `, kept until ${formatDateTime(a.keep_until)}`}.</p>)}
      {canKeep && targets.length > 0 && <SpecForm submit="Archive the signed package" keys={["archives"]} fields={[{ name: "target_id", label: "Storage", kind: "select", options: targets.map((t) => ({ value: t.id, label: t.name })) }, { name: "redact", label: "Replace names first", kind: "check" }]} save={(v) => api.post(`/evidence/archives/cases/${caseId}`, v)} />}
    </Panel>
  );
}
