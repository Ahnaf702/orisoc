import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "../../api";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime, formatNumber } from "../../format";
import { useCan } from "../../session";

interface Mapping { sources: string[]; rules: string[]; searches: { title: string; query: string }[] }
interface Details { objective: string; risk: string; category: string; nature: string; frequency: string; systems: string[]; population: string; outside: string }
interface Control { id: string; framework: string; edition: string; control: string; title: string; owner: string; in_scope: boolean; evidence: Mapping; exceptions: string; review_days: number; details?: Details; reviewed_at: string | null; reviewed_by: string }
interface Evidence {
  control: Control; state: keyof typeof STATES; from: string; to: string; gaps: string[]; next_review: string | null;
  sources: { name: string; events: number; state: string }[]; rules: { rule: string; name: string; state: string; alerts_7d: number }[]; searches: { title: string; query: string; events: number }[];
}
const STATES = {
  out_of_scope: { kind: "idle", label: "Out of scope" }, mapped: { kind: "idle", label: "Nothing assigned yet" }, insufficient: { kind: "bad", label: "Evidence is missing" },
  evidence: { kind: "warn", label: "Evidence, not reviewed" }, reviewed: { kind: "good", label: "Reviewed" },
} as const;
const FRAMEWORKS = ["SOC 2", "PCI DSS", "ISO/IEC 27001", "NIST CSF"];
const NEW: Omit<Control, "id" | "reviewed_at" | "reviewed_by"> = { framework: "Internal", edition: "1", control: "", title: "", owner: "", in_scope: true, evidence: { sources: [], rules: [], searches: [] }, exceptions: "", review_days: 90 };
const NO_DETAILS: Details = { objective: "", risk: "", category: "", nature: "", frequency: "", systems: [], population: "", outside: "" };
const lines = (text: string) => text.split("\n").map((l) => l.trim()).filter(Boolean);

function Editor({ control, onClose }: { control: Control | null; onClose: () => void }) {
  const client = useQueryClient();
  const [form, setForm] = useState(() => {
    const { framework, edition, control: number, title, owner, in_scope, evidence, exceptions, review_days, details = NO_DETAILS } = control ?? NEW;
    return { framework, edition, control: number, title, owner, in_scope, evidence, exceptions, review_days, details };
  });
  const [sources, setSources] = useState(form.evidence.sources.join("\n"));
  const [rules, setRules] = useState(form.evidence.rules.join("\n"));
  const [searches, setSearches] = useState(form.evidence.searches.map((s) => `${s.title} | ${s.query}`).join("\n"));
  const set = (change: Partial<Details>) => setForm({ ...form, details: { ...form.details, ...change } });
  const save = useMutation({
    mutationFn: () => {
      const body = { ...form, evidence: { sources: lines(sources), rules: lines(rules), searches: lines(searches).map((l) => {
        const at = l.indexOf("|");
        return at < 0 ? { title: l.slice(0, 200), query: l } : { title: l.slice(0, at).trim(), query: l.slice(at + 1).trim() };
      }) } };
      return control ? api.put(`/controls/${control.id}`, body) : api.post("/controls", body);
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["controls"] });
      onClose();
    },
  });
  const text = (name: "framework" | "edition" | "control" | "owner", label: string, required = true) => <Field label={label}>{(id) => <input id={id} required={required} value={form[name]} onChange={(e) => setForm({ ...form, [name]: e.target.value })} />}</Field>;
  return (
    <Dialog side title={control ? `${control.framework} ${control.control}` : "New control"} onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <div className="form-row">{text("framework", "Framework")}{text("edition", "Edition")}{text("control", "Number")}</div>
        <Field label="What it is about" hint="In your own words. The text of a framework belongs to its publisher.">{(id) => <input id={id} required minLength={3} maxLength={300} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />}</Field>
        <div className="form-row">{text("owner", "Owner", false)}<Field label="Review every, days">{(id) => <input id={id} type="number" min={1} max={1095} value={form.review_days} onChange={(e) => setForm({ ...form, review_days: Number(e.target.value) })} />}</Field></div>
        <label className="check"><input type="checkbox" checked={form.in_scope} onChange={(e) => setForm({ ...form, in_scope: e.target.checked })} />In scope</label>
        <Field label="Goal" hint="What this control has to reach. Without it nobody can test the design.">{(id) => <textarea id={id} rows={2} value={form.details.objective} onChange={(e) => set({ objective: e.target.value })} />}</Field>
        <Field label="Risk" hint="What happens without it">{(id) => <textarea id={id} rows={2} value={form.details.risk} onChange={(e) => set({ risk: e.target.value })} />}</Field>
        <div className="form-row">
          <Field label="How often it works">{(id) => <select id={id} value={form.details.frequency} onChange={(e) => set({ frequency: e.target.value })}><option value="">Not said</option>{["continuous", "daily", "weekly", "monthly", "quarterly", "yearly"].map((f) => <option key={f}>{f}</option>)}<option value="on_event">when something happens</option></select>}</Field>
          <Field label="Done by">{(id) => <select id={id} value={form.details.nature} onChange={(e) => set({ nature: e.target.value })}><option value="">Not said</option><option value="automated">A system</option><option value="manual">People</option><option value="both">Both</option></select>}</Field>
        </div>
        <Field label="Evidence from elsewhere" hint="Contracts, training, minutes, or another system">{(id) => <textarea id={id} rows={2} value={form.details.outside} onChange={(e) => set({ outside: e.target.value })} />}</Field>
        <Field label="Log sources" hint="Names, one on each line">{(id) => <textarea id={id} rows={3} value={sources} onChange={(e) => setSources(e.target.value)} />}</Field>
        <Field label="Detection rules" hint="Numbers such as ORI-AUTH-001 or names, one on each line">{(id) => <textarea id={id} rows={3} value={rules} onChange={(e) => setRules(e.target.value)} />}</Field>
        <Field label="Searches" hint="Title | search, one on each line">{(id) => <textarea id={id} rows={3} spellCheck={false} placeholder="Locked accounts | action:account_locked" value={searches} onChange={(e) => setSearches(e.target.value)} />}</Field>
        <Field label="Exceptions">{(id) => <textarea id={id} rows={2} maxLength={4000} value={form.exceptions} onChange={(e) => setForm({ ...form, exceptions: e.target.value })} />}</Field>
        {control?.reviewed_at && <p className="hint">Saving takes the review of {formatDateTime(control.reviewed_at)} UTC back.</p>}
        <ErrorNote error={save.error} />
        <div className="actions"><button type="submit" className="primary" disabled={save.isPending}>Save control</button></div>
      </form>
    </Dialog>
  );
}

function EvidenceDialog({ id, onEdit, onClose }: { id: string; onEdit: (control: Control) => void; onClose: () => void }) {
  const client = useQueryClient();
  const canEdit = useCan("reports:write");
  const [days, setDays] = useState(30);
  const found = useQuery({ queryKey: ["controls", id, days], queryFn: () => api.get<Evidence>(`/controls/${id}/evidence?days=${days}`) });
  const done = () => void client.invalidateQueries({ queryKey: ["controls"] });
  const review = useMutation({ mutationFn: () => api.post(`/controls/${id}/review?days=${days}`), onSuccess: done });
  const remove = useMutation({ mutationFn: () => api.delete(`/controls/${id}`), onSuccess: () => { done(); onClose(); } });
  const e = found.data;
  return (
    <Dialog side title={e ? `${e.control.framework} ${e.control.edition}, ${e.control.control}` : "Control"} onClose={onClose}>
      <ErrorNote error={found.error ?? review.error ?? remove.error} />
      {found.isPending && <Loading />}
      {e && (
        <>
          <p>{e.control.title}</p>
          <p><Status kind={STATES[e.state].kind}>{STATES[e.state].label}</Status></p>
          <p className="hint">From {formatDateTime(e.from)} to {formatDateTime(e.to)} UTC.{e.control.owner && ` Owner: ${e.control.owner}.`}{e.control.reviewed_at && ` Reviewed by ${e.control.reviewed_by} on ${formatDateTime(e.control.reviewed_at)} UTC.`}</p>
          <Field label="Period">{(field) => <select id={field} value={days} onChange={(x) => setDays(Number(x.target.value))}><option value={7}>7 days</option><option value={30}>30 days</option><option value={90}>90 days</option><option value={366}>A year</option></select>}</Field>
          {e.gaps.length > 0 && <><h3>What is missing</h3><ul>{e.gaps.map((g) => <li key={g}>{g}</li>)}</ul></>}
          {e.sources.length > 0 && <Rows head={["Log source", "Events", "State"]} numeric={[1]} empty="" rows={e.sources.map((s) => ({ key: s.name, cells: [s.name, formatNumber(s.events), s.state] }))} />}
          {e.rules.length > 0 && <Rows head={["Rule", "State", "Alerts, 7 days"]} numeric={[2]} empty="" rows={e.rules.map((r) => ({ key: r.rule, cells: [r.name, r.state.replace("_", " "), r.alerts_7d] }))} />}
          {e.searches.length > 0 && <Rows head={["Search", "Events"]} numeric={[1]} empty="" rows={e.searches.map((s) => ({ key: s.title, cells: [<>{s.title}<span className="sub"><code>{s.query}</code></span></>, formatNumber(s.events)] }))} />}
          {e.control.exceptions && <><h3>Exceptions</h3><p className="prose pre">{e.control.exceptions}</p></>}
          <p className="hint">This shows evidence. Whether the control is met is for an auditor to say.</p>
          {canEdit && <div className="actions">
            <button type="button" className="primary" disabled={review.isPending || !["evidence", "reviewed"].includes(e.state)} onClick={() => review.mutate()}>I reviewed this evidence</button>
            <button type="button" onClick={() => onEdit(e.control)}>Change</button>
            <ConfirmButton label="Delete" confirm="Delete control" busy={remove.isPending} onConfirm={() => remove.mutate()} />
          </div>}
        </>
      )}
    </Dialog>
  );
}

// 8.3.4 comes before 10.2.1.
const inOrder = (all: Control[]) => [...all].sort((a, b) => a.framework.localeCompare(b.framework) || a.control.localeCompare(b.control, "en", { numeric: true }));

export function Controls() {
  const client = useQueryClient();
  const canEdit = useCan("reports:write");
  const [open, setOpen] = useState("");
  const [edit, setEdit] = useState<Control | "new" | null>(null);
  const list = useQuery({ queryKey: ["controls"], queryFn: () => api.get<Control[]>("/controls") });
  const add = useMutation({ mutationFn: (name: string) => api.post(`/controls/templates/${encodeURIComponent(name)}`), onSuccess: () => void client.invalidateQueries({ queryKey: ["controls"] }) });
  return (
    <Panel title="Controls" className="flush" actions={canEdit && <button type="button" onClick={() => setEdit("new")}>Add control</button>}>
      <p className="hint inset">Say which sources, rules and searches stand behind a control, and OriSOC shows what evidence there is for a period. It makes no statement about compliance.</p>
      {canEdit && <p className="actions inset">{FRAMEWORKS.map((f) => <button key={f} type="button" disabled={add.isPending} onClick={() => add.mutate(f)}>Add a start for {f}</button>)}</p>}
      <ErrorNote error={list.error ?? add.error} />
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Framework", "Number", "About", "Owner", "Assigned", "Reviewed (UTC)"]} empty="No controls yet." rows={inOrder(list.data).map((c) => ({ key: c.id, cells: [
        `${c.framework} ${c.edition}`, <button key="n" type="button" className="link" onClick={() => setOpen(c.id)}>{c.control}</button>, c.title, c.owner || "nobody",
        !c.in_scope ? "Out of scope" : `${c.evidence.sources.length} sources, ${c.evidence.rules.length} rules, ${c.evidence.searches.length} searches`, c.reviewed_at ? formatDateTime(c.reviewed_at) : "",
      ] }))} />}
      {open && !edit && <EvidenceDialog id={open} onEdit={setEdit} onClose={() => setOpen("")} />}
      {edit && <Editor control={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
    </Panel>
  );
}
