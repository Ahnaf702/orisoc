import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";

import { api } from "../../api";
import { SeverityMark } from "../../components/security";
import { Pager, PersonSelect, Score } from "../../components/soc";
import { Dialog, Empty, ErrorNote, Field, Loading, MultiSelect, Status, Tabs } from "../../components/ui";
import { formatNumber } from "../../format";
import { ago, SEVERITIES, type Severity } from "../../security";
import { useCan, useSession } from "../../session";
import { CASE_LABELS, LEVELS, type Case, type CasePage, type CaseStatus } from "../../soc";

const KINDS: Record<CaseStatus, "new" | "warn" | "good" | "idle"> = {
  open: "new", investigating: "warn", contained: "good", closed: "idle",
};
export function CaseState({ status }: { status: CaseStatus }) {
  return <Status kind={KINDS[status]}>{CASE_LABELS[status]}</Status>;
}

const VIEWS: Record<string, { label: string; statuses: CaseStatus[] }> = {
  active: { label: "Active", statuses: ["open", "investigating", "contained"] },
  closed: { label: "Closed", statuses: ["closed"] },
  all: { label: "All", statuses: [] },
};

export function NewCaseDialog({ alerts = [], title = "", onClose }: {
  alerts?: string[];
  title?: string;
  onClose: () => void;
}) {
  const client = useQueryClient();
  const navigate = useNavigate();
  const { user } = useSession();
  const [form, setForm] = useState({ title, description: "", severity: "" as Severity | "", assignee: user.email });
  const save = useMutation({
    mutationFn: () => api.post<Case>("/cases", { ...form, severity: form.severity || null, alert_ids: alerts }),
    onSuccess: (made) => {
      void client.invalidateQueries({ queryKey: ["cases"] });
      void client.invalidateQueries({ queryKey: ["alert"] });
      void navigate(`/cases/${made.id}`);
    },
  });
  return (
    <Dialog title="Open a case" onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <Field label="Title">{(id) => <input id={id} required minLength={3} maxLength={200} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />}</Field>
        <Field label="Description">{(id) => <textarea id={id} className="text" rows={3} maxLength={10000} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />}</Field>
        <div className="form-row">
          <Field label="Severity">
            {(id) => (
              <select id={id} value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value as Severity | "" })}>
                <option value="">{alerts.length ? "From its alerts" : "Medium"}</option>
                {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
              </select>
            )}
          </Field>
          <Field label="Assigned to">{(id) => <PersonSelect id={id} value={form.assignee} onChange={(assignee) => setForm({ ...form, assignee })} />}</Field>
        </div>
        <ErrorNote error={save.error} />
        <button type="submit" className="primary" disabled={save.isPending}>Open case</button>
      </form>
    </Dialog>
  );
}

export default function Cases() {
  const { user } = useSession();
  const canWork = useCan("cases:write");
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const view = params.get("view") ?? "active";
  const severity = params.getAll("severity");
  const assignee = params.get("assignee") ?? "";
  const page = Math.max(1, Number(params.get("page")) || 1);
  const [draft, setDraft] = useState(params.get("search") ?? "");
  const change = (name: string, values: string[]) => {
    const next = new URLSearchParams(params);
    next.delete(name);
    if (name !== "page") next.delete("page");
    for (const value of values) if (value) next.append(name, value);
    setParams(next);
  };
  const query = new URLSearchParams({ page: String(page), page_size: "50" });
  for (const status of VIEWS[view]?.statuses ?? []) query.append("status", status);
  for (const value of severity) query.append("severity", value);
  if (assignee) query.set("assignee", assignee);
  if (params.get("search")) query.set("search", params.get("search") ?? "");
  const cases = useQuery({
    queryKey: ["cases", query.toString()],
    queryFn: () => api.get<CasePage>(`/cases?${query.toString()}`),
    placeholderData: keepPreviousData, refetchInterval: 30_000,
  });
  const data = cases.data;
  return (
    <>
      <header className="page-head">
        <h1>Cases</h1>
        <div className="actions">
          <Tabs label="Status" value={view} onChange={(value) => change("view", [value])}
            options={Object.entries(VIEWS).map(([value, v]) => ({
              value, label: value === "all" || !data ? v.label
                : `${v.label}, ${formatNumber(v.statuses.reduce((n, s) => n + (data.by_status[s] ?? 0), 0))}`,
            }))} />
          {canWork && <button type="button" className="primary" onClick={() => setCreating(true)}>Open a case</button>}
        </div>
      </header>
      <form className="search" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        change("search", [draft.trim()]);
      }}>
        <input type="search" aria-label="Search cases" placeholder="Title, description or number" maxLength={200} value={draft} onChange={(e) => setDraft(e.target.value)} />
        <MultiSelect label="Severity" options={[...SEVERITIES]} value={severity} onChange={(value) => change("severity", value)} />
        <select aria-label="Assigned to" value={assignee} onChange={(e) => change("assignee", [e.target.value])}>
          <option value="">Anyone</option>
          <option value={user.email}>Me</option>
          <option value="nobody">Nobody</option>
        </select>
        <button type="submit" className="primary">Search</button>
      </form>
      <ErrorNote error={cases.error} retry={() => void cases.refetch()} />
      <section className="panel flush" aria-busy={cases.isPlaceholderData}>
        {cases.isPending && <Loading height={240} />}
        {data?.cases.length === 0 && <Empty>No cases match. Open one here, or from an alert.</Empty>}
        {data && data.cases.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th className="num">Number</th><th>Severity</th><th>Case</th><th>Risk</th><th>Status</th><th>Level</th><th>Assigned to</th><th className="num">Alerts</th><th>Changed</th></tr></thead>
              <tbody>
                {data.cases.map((c) => (
                  <tr key={c.id}>
                    <td className="num">{c.number}</td>
                    <td><SeverityMark severity={c.severity} /></td>
                    <td className="wrap"><Link to={`/cases/${c.id}`}>{c.title}</Link></td>
                    <td><Score value={c.risk_score} /></td>
                    <td><CaseState status={c.status} /></td>
                    <td>{LEVELS[c.escalation]}</td>
                    <td>{c.assignee || <span className="quiet-text">Nobody</span>}</td>
                    <td className="num">{c.alert_count}</td>
                    <td>{ago(c.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {data && <Pager total={data.total} page={page} size={data.page_size} noun="case" onPage={(p) => change("page", [String(p)])} />}
      {creating && <NewCaseDialog onClose={() => setCreating(false)} />}
    </>
  );
}
