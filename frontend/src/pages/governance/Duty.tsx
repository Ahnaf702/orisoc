import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, SpecForm, StepButton, useChange } from "../../components/forms";
import { Rows } from "../../components/soc";
import { ErrorNote, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime } from "../../format";
import type { Stored } from "../../governance";
import { useCan, useSession } from "../../session";

interface Roster { timezone: string; people: string[]; first_day: string; begins: string; shift_hours: number; weekdays: number[]; swaps: Record<string, string> }
interface Handover { id: string; from_person: string; to_person: string; summary: string; facts: Record<string, unknown>; created_at: string; accepted_at: string | null }
interface Duty { now: { roster: string; person: string }[]; rosters: Stored<Roster>[]; handovers: Handover[] }
const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const counted = (value: unknown) => (Array.isArray(value) ? value.length : Number(value ?? 0));

export default function DutyPage() {
  const { user } = useSession();
  const canWrite = useCan("reports:write");
  const canWork = useCan("cases:write");
  const duty = useQuery({ queryKey: ["duty"], refetchInterval: 60_000, queryFn: () => api.get<Duty>("/duty") });
  const [edit, setEdit] = useState<Stored<Roster> | "new" | null>(null);
  const preview = useChange((r: Stored<Roster>) => api.post<{ from: string; person: string }[]>("/duty/preview", { name: r.name, ...r.data }), []);
  const d = duty.data;
  return (
    <>
      <header className="page-head"><h1>Duty</h1></header>
      <ErrorNote error={duty.error ?? preview.error} />
      {duty.isPending && <Loading />}
      {d && <>
        <Panel title="On duty" className="flush" actions={canWrite && <button type="button" onClick={() => setEdit("new")}>New roster</button>}>
          <Rows head={["Roster", "Now", "People", ""]} empty="No roster yet. Messages can go to whoever is on duty: write duty:NAME as the address." rows={d.rosters.map((r) => ({ key: r.id, cells: [
            canWrite ? <button key="n" type="button" className="link" onClick={() => setEdit(r)}>{r.name}</button> : r.name, d.now.find((n) => n.roster === r.name)?.person || "nobody", r.data.people.join(", "), <button key="p" type="button" onClick={() => preview.mutate(r)}>Next two weeks</button>,
          ] }))} />
          {preview.data && <Rows head={["From", "Who"]} empty="Nobody is on duty in this time." rows={preview.data.map((p) => ({ key: p.from, cells: [p.from.slice(0, 16).replace("T", " "), p.person || "nobody"] }))} />}
        </Panel>
        <Panel title="Handovers" className="flush">
          <Rows head={["From", "To", "Summary", "State"]} empty="No handover yet." rows={d.handovers.map((h) => ({ key: h.id, cells: [
            <>{h.from_person}<span className="sub">{formatDateTime(h.created_at)} UTC</span></>, h.to_person, <><span className="pre">{h.summary}</span><span className="sub">{counted(h.facts.cases)} cases and {counted(h.facts.tasks)} tasks were open</span></>,
            h.accepted_at ? <Status kind="good">Taken over</Status> : h.to_person === user.email ? <StepButton primary label="Take over" keys={["duty", "cases"]} work={() => api.post(`/duty/handovers/${h.id}/accept`)} /> : <Status kind="warn">Waits</Status>,
          ] }))} />
        </Panel>
        {canWork && <Panel title="Hand over your open work">
          <p className="hint">Your open cases and tasks move when the other person takes them over.</p>
          <SpecForm submit="Hand over" keys={["duty"]} fields={[{ name: "to", label: "To", required: true, hint: "An email address" }, { name: "summary", label: "What the next person has to know", kind: "area", required: true }]} save={(v) => api.post("/duty/handovers", v)} />
        </Panel>}
      </>}
      {edit && <FormDialog title={edit === "new" ? "New roster" : edit.name} onClose={() => setEdit(null)} submit="Save" keys={["duty"]}
        initial={edit === "new" ? { timezone: "Asia/Dhaka", people: [], begins: "08:00", shift_hours: 24, weekdays: DAYS, swaps: {} } : { name: edit.name, ...edit.data, weekdays: edit.data.weekdays.map((n) => DAYS[n]) }}
        fields={[{ name: "name", label: "Name", required: true }, { name: "people", label: "People, in their order", kind: "lines", required: true }, { name: "first_day", label: "The first person begins on", required: true, hint: "2027-01-31" }, { name: "begins", label: "A shift begins at", required: true }, { name: "timezone", label: "Time zone", required: true },
          { name: "shift_hours", label: "Length of a shift", kind: "select", options: [6, 8, 12, 24, 168].map((h) => ({ value: String(h), label: h === 168 ? "a week" : `${h} hours` })) }, { name: "weekdays", label: "Days with duty", kind: "lines" }, { name: "swaps", label: "Swaps", kind: "json", hint: '{"2027-02-03": "lena@example.com"}' }]}
        save={(v) => {
          const body = { ...v, shift_hours: Number(v.shift_hours), weekdays: (v.weekdays as string[]).map((d) => DAYS.indexOf(d)).filter((n) => n >= 0) };
          return edit === "new" ? api.post("/duty/rosters", body) : api.put(`/duty/rosters/${edit.id}`, body);
        }} />}
    </>
  );
}
