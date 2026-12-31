import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "../../api";
import { LogLink, SeverityMark, Techniques } from "../../components/security";
import { Dialog, Empty, ErrorNote, Field, Loading, Status, Tabs } from "../../components/ui";
import { counted, formatDateTime, formatNumber } from "../../format";
import { ago, evidenceRange, SEVERITIES, type Logic, type Rule, type RuleInput, type Severity } from "../../security";
import { useCan } from "../../session";
import { Coverage, Delay } from "./Coverage";
import { Proposals } from "./Proposals";

const KINDS: Record<Logic["type"], string> = {
  threshold: "Number of events", sequence: "Steps in order", first_seen: "Seen for the first time",
  absence: "Something is missing",
};
const NEW_LOGIC: Record<Logic["type"], Logic> = {
  threshold: { type: "threshold", query: "", group_by: ["src_ip"], metric: "count", field: "", threshold: 10, window_minutes: 5 },
  sequence: {
    type: "sequence", window_minutes: 30,
    steps: [{ query: "", by: "src_ip", count: 5 }, { query: "", by: "src_ip", count: 1 }],
  },
  first_seen: { type: "first_seen", query: "", field: "src_country", group_by: "user", history_days: 14 },
  absence: { type: "absence", query: "", by: "host", expected: "", expected_by: "", direction: "after", window_minutes: 30 },
};
const NEW_RULE: RuleInput = {
  name: "", description: "", severity: "medium", is_enabled: true, logic: NEW_LOGIC.threshold, mitre: [],
  suppress_minutes: 60, response: "", confidence: 60, sources: [], false_positives: "", investigation: "", code: "", evaluation: "scheduled", origin: {}, exceptions: [],
};

/** The rule in one sentence, for people who do not know the form. */
export function describe(logic: Logic): string {
  if (logic.type === "threshold") {
    const by = logic.group_by.length ? ` for one ${logic.group_by.join(" and ")}` : "";
    const what = logic.metric === "count" ? "events" : logic.metric === "distinct"
      ? `different values of ${logic.field}` : `in the sum of ${logic.field}`;
    if (logic.metric === "count" && logic.threshold === 1) return `Any matching event${by}`;
    return `${formatNumber(logic.threshold)} or more ${what}${by} within ${logic.window_minutes} minutes`;
  }
  if (logic.type === "sequence") {
    return `${logic.steps.length} steps in this order within ${logic.window_minutes} minutes`;
  }
  if (logic.type === "absence") {
    return `An event that nothing ${logic.direction === "after" ? "follows" : "comes before"} within ${logic.window_minutes} minutes for the same ${logic.by}`;
  }
  return `A value of ${logic.field}${logic.group_by ? ` that is new for this ${logic.group_by}` : ""}, compared with ${logic.history_days} days`;
}

function FieldSelect(props: { id?: string; label?: string; value: string; fields: string[]; empty?: string; onChange: (v: string) => void }) {
  return (
    <select id={props.id} aria-label={props.label} value={props.value} onChange={(e) => props.onChange(e.target.value)}>
      {props.empty !== undefined && <option value="">{props.empty}</option>}
      {[...new Set([...props.fields, props.value])].filter(Boolean).map((f) => <option key={f}>{f}</option>)}
    </select>
  );
}

function LogicFields({ logic, fields, onChange }: { logic: Logic; fields: string[]; onChange: (logic: Logic) => void }) {
  const query = (value: string, set: (value: string) => void, label = "Events to look for") => (
    <Field label={label} hint="The same language as the log search">
      {(id) => <input id={id} className="query" required spellCheck={false} maxLength={2000} value={value} onChange={(e) => set(e.target.value)} />}
    </Field>
  );
  if (logic.type === "threshold") {
    return (
      <>
        {query(logic.query, (value) => onChange({ ...logic, query: value }))}
        <div className="form-row">
          <Field label="Count">
            {(id) => (
              <select id={id} value={logic.metric} onChange={(e) => onChange({ ...logic, metric: e.target.value as typeof logic.metric })}>
                <option value="count">Events</option>
                <option value="distinct">Different values of a field</option>
                <option value="sum">Sum of a number field</option>
              </select>
            )}
          </Field>
          {logic.metric === "distinct" && (
            <Field label="Field">{(id) => <FieldSelect id={id} value={logic.field} fields={fields} empty="Choose" onChange={(field) => onChange({ ...logic, field })} />}</Field>
          )}
          {logic.metric === "sum" && (
            <Field label="Field">{(id) => <FieldSelect id={id} value={logic.field} fields={["bytes_out", "bytes_in"]} empty="Choose" onChange={(field) => onChange({ ...logic, field })} />}</Field>
          )}
          <Field label="At least">{(id) => <input id={id} type="number" min={1} required value={logic.threshold} onChange={(e) => onChange({ ...logic, threshold: Number(e.target.value) })} />}</Field>
          <Field label="Within, minutes">{(id) => <input id={id} type="number" min={1} max={1440} required value={logic.window_minutes} onChange={(e) => onChange({ ...logic, window_minutes: Number(e.target.value) })} />}</Field>
        </div>
        <Field label="Count separately for each" hint="Up to three fields">
          {() => (
            <div className="form-row">
              {[0, 1, 2].filter((i) => i <= logic.group_by.length).map((i) => (
                <FieldSelect key={i} label={`Group ${i + 1}`} value={logic.group_by[i] ?? ""} fields={fields} empty="None"
                  onChange={(value) => {
                    const next = [...logic.group_by];
                    if (value) next[i] = value;
                    else next.splice(i, 1);
                    onChange({ ...logic, group_by: next });
                  }} />
              ))}
            </div>
          )}
        </Field>
      </>
    );
  }
  if (logic.type === "sequence") {
    const set = (index: number, change: Partial<(typeof logic.steps)[number]>) =>
      onChange({ ...logic, steps: logic.steps.map((s, i) => (i === index ? { ...s, ...change } : s)) });
    return (
      <>
        <ol className="steps">
          {logic.steps.map((step, i) => (
            <li key={i}>
              {query(step.query, (value) => set(i, { query: value }), `Step ${i + 1}`)}
              <div className="form-row">
                <Field label="At least">{(id) => <input id={id} type="number" min={1} required value={step.count} onChange={(e) => set(i, { count: Number(e.target.value) })} />}</Field>
                <Field label="Same value in">{(id) => <FieldSelect id={id} value={step.by} fields={fields} onChange={(by) => set(i, { by })} />}</Field>
                {logic.steps.length > 2 && (
                  <button type="button" className="link" onClick={() => onChange({ ...logic, steps: logic.steps.filter((_, j) => j !== i) })}>Remove step</button>
                )}
              </div>
            </li>
          ))}
        </ol>
        {logic.steps.length < 5 && (
          <button type="button" onClick={() => onChange({ ...logic, steps: [...logic.steps, { query: "", by: "src_ip", count: 1 }] })}>Add step</button>
        )}
        <Field label="All steps within, minutes">{(id) => <input id={id} type="number" min={1} max={1440} required value={logic.window_minutes} onChange={(e) => onChange({ ...logic, window_minutes: Number(e.target.value) })} />}</Field>
      </>
    );
  }
  if (logic.type === "absence") {
    return (
      <>
        {query(logic.query, (value) => onChange({ ...logic, query: value }), "When this happens")}
        <div className="form-row">
          <Field label="And this is missing">
            {(id) => (
              <select id={id} value={logic.direction} onChange={(e) => onChange({ ...logic, direction: e.target.value as "after" | "before" })}>
                <option value="after">After it</option>
                <option value="before">Before it</option>
              </select>
            )}
          </Field>
          <Field label="Within, minutes">{(id) => <input id={id} type="number" min={1} max={1440} required value={logic.window_minutes} onChange={(e) => onChange({ ...logic, window_minutes: Number(e.target.value) })} />}</Field>
        </div>
        {query(logic.expected, (value) => onChange({ ...logic, expected: value }), "The missing event")}
        <div className="form-row">
          <Field label="For the same value in">{(id) => <FieldSelect id={id} value={logic.by} fields={fields} onChange={(by) => onChange({ ...logic, by })} />}</Field>
          <Field label="In the missing event it is in">{(id) => <FieldSelect id={id} value={logic.expected_by} fields={fields} empty="The same field" onChange={(expected_by) => onChange({ ...logic, expected_by })} />}</Field>
        </div>
      </>
    );
  }
  return (
    <>
      {query(logic.query, (value) => onChange({ ...logic, query: value }))}
      <div className="form-row">
        <Field label="New value of">{(id) => <FieldSelect id={id} value={logic.field} fields={fields} onChange={(field) => onChange({ ...logic, field })} />}</Field>
        <Field label="For each">{(id) => <FieldSelect id={id} value={logic.group_by} fields={fields} empty="Everything together" onChange={(group_by) => onChange({ ...logic, group_by })} />}</Field>
        <Field label="Compared with, days">{(id) => <input id={id} type="number" min={1} max={90} required value={logic.history_days} onChange={(e) => onChange({ ...logic, history_days: Number(e.target.value) })} />}</Field>
      </div>
    </>
  );
}

interface Match {
  group: string;
  first_seen: string;
  last_seen: string;
  query: string;
  events: number;
}

interface Version {
  version: number;
  ts: string;
  actor: string;
  rule: RuleInput;
}
function History({ id }: { id: string }) {
  const versions = useQuery({ queryKey: ["rules", id, "history"], queryFn: () => api.get<Version[]>(`/detections/${id}/history`) });
  if (!versions.data?.length) return null;
  const changed = (now: Version, before?: Version) => before
    ? Object.keys(now.rule).filter((k) => JSON.stringify(now.rule[k as keyof RuleInput]) !== JSON.stringify(before.rule[k as keyof RuleInput])).join(", ") || "nothing"
    : "created";
  return (
    <details className="sql">
      <summary>History<span>{counted(versions.data.length, "version")}</span></summary>
      <ol className="history">
        {versions.data.map((v, i) => (
          <li key={v.version}><strong>Version {v.version}: {changed(v, versions.data[i + 1])}</strong><span className="hint">{v.actor}, {formatDateTime(v.ts)}</span></li>
        ))}
      </ol>
    </details>
  );
}

function RuleDialog({ rule, onClose }: { rule: Rule | null; onClose: () => void }) {
  const canEdit = useCan("detections:write");
  const client = useQueryClient();
  const [draft, setDraft] = useState<RuleInput>(() => {
    if (!rule) return NEW_RULE;
    const { name, description, severity, is_enabled, logic, mitre, suppress_minutes, response, confidence, sources, false_positives, investigation, code, evaluation, origin, exceptions } = rule;
    return { name, description, severity, is_enabled, logic, mitre, suppress_minutes, response, confidence, sources, false_positives, investigation, code, evaluation, origin, exceptions };
  });
  const [mitre, setMitre] = useState(draft.mitre.join(", "));
  const [confirming, setConfirming] = useState(false);
  const fields = useQuery({ queryKey: ["groupable"], queryFn: () => api.get<string[]>("/detections/fields"), staleTime: Infinity });
  const body = (): RuleInput => ({ ...draft, mitre: mitre.split(/[\s,]+/).filter(Boolean) });
  const done = () => {
    void client.invalidateQueries({ queryKey: ["rules"] });
    onClose();
  };
  const test = useMutation({ mutationFn: () => api.post<Match[]>("/detections/test?hours=24", { ...body(), name: draft.name || "Test" }) });
  const save = useMutation({
    mutationFn: () => (rule ? api.put(`/detections/${rule.id}`, body()) : api.post("/detections", body())),
    onSuccess: done,
  });
  const [reason, setReason] = useState("");
  const propose = useMutation({ mutationFn: () => api.post("/detection-proposals", { rule_id: rule?.id ?? null, reason, proposed: body() }), onSuccess: () => {
    void client.invalidateQueries({ queryKey: ["proposals"] });
    onClose();
  } });
  const remove = useMutation({ mutationFn: () => api.delete(`/detections/${rule?.id ?? ""}`), onSuccess: done });
  return (
    <Dialog side title={rule ? rule.name : "New rule"} onClose={onClose}>
      {rule && (
        <p className="hint">
          {rule.code && `${rule.code}. `}{rule.sources.length > 0 && `Needs logs of ${rule.sources.join(", ")}. `}
          {rule.required_fields.length > 0 && `Reads the fields ${rule.required_fields.join(", ")}.`}
        </p>
      )}
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <fieldset disabled={!canEdit}>
          <Field label="Name">{(id) => <input id={id} required minLength={3} maxLength={120} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />}</Field>
          <Field label="Description">{(id) => <textarea id={id} className="text" rows={2} maxLength={1000} value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />}</Field>
          <div className="form-row">
            <Field label="Severity">
              {(id) => (
                <select id={id} value={draft.severity} onChange={(e) => setDraft({ ...draft, severity: e.target.value as Severity })}>
                  {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
                </select>
              )}
            </Field>
            <Field label="Kind">
              {(id) => (
                <select id={id} value={draft.logic.type} onChange={(e) => setDraft({ ...draft, logic: NEW_LOGIC[e.target.value as Logic["type"]] })}>
                  {Object.entries(KINDS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                </select>
              )}
            </Field>
          </div>
          <LogicFields logic={draft.logic} fields={fields.data ?? []} onChange={(logic) => setDraft({ ...draft, logic })} />
          <div className="form-row">
            <Field label="New alert after quiet minutes">{(id) => <input id={id} type="number" min={0} max={10080} required value={draft.suppress_minutes} onChange={(e) => setDraft({ ...draft, suppress_minutes: Number(e.target.value) })} />}</Field>
            <Field label="MITRE techniques">{(id) => <input id={id} placeholder="T1110, T1078" value={mitre} onChange={(e) => setMitre(e.target.value)} />}</Field>
          </div>
          <Field label="Confidence, percent" hint="How often a match is a real problem">{(id) => <input id={id} type="number" min={1} max={100} required value={draft.confidence} onChange={(e) => setDraft({ ...draft, confidence: Number(e.target.value) })} />}</Field>
          <Field label="Harmless causes">{(id) => <textarea id={id} className="text" rows={2} maxLength={2000} value={draft.false_positives} onChange={(e) => setDraft({ ...draft, false_positives: e.target.value })} />}</Field>
          <Field label="How to investigate">{(id) => <textarea id={id} className="text" rows={2} maxLength={2000} value={draft.investigation} onChange={(e) => setDraft({ ...draft, investigation: e.target.value })} />}</Field>
          <Field label="What the analyst should do">{(id) => <textarea id={id} className="text" rows={3} maxLength={2000} value={draft.response} onChange={(e) => setDraft({ ...draft, response: e.target.value })} />}</Field>
          <Field label="How often" hint="Urgent rules cost more, so use this for few rules">
            {(id) => <select id={id} value={draft.evaluation} onChange={(e) => setDraft({ ...draft, evaluation: e.target.value as RuleInput["evaluation"] })}><option value="scheduled">Every minute</option><option value="urgent">Urgent, every few seconds</option></select>}
          </Field>
          {draft.exceptions.length > 0 && (
            <Field label="Exceptions">{() => (
              <ul>{draft.exceptions.map((e, i) => (
                <li key={e.query}><code>{e.query}</code> until {e.expires}. {e.reason} {e.owner}. <button type="button" className="link" onClick={() => setDraft({ ...draft, exceptions: draft.exceptions.filter((_, j) => j !== i) })}>Remove</button></li>
              ))}</ul>
            )}</Field>
          )}
          <label className="check">
            <input type="checkbox" checked={draft.is_enabled} onChange={(e) => setDraft({ ...draft, is_enabled: e.target.checked })} />
            Run this rule
          </label>
        </fieldset>
        <ErrorNote error={save.error ?? remove.error ?? test.error ?? propose.error} />
        <div className="actions">
          {canEdit && <button type="submit" className="primary" disabled={save.isPending}>{save.isPending ? "Saving" : "Save rule"}</button>}
          <button type="button" disabled={test.isPending} onClick={() => test.mutate()}>
            {test.isPending ? "Testing" : "Test on the last 24 hours"}
          </button>
          {canEdit && rule && (
            <button type="button" className="danger" disabled={remove.isPending} onClick={() => (confirming ? remove.mutate() : setConfirming(true))}>
              {confirming ? "Delete for good" : "Delete"}
            </button>
          )}
        </div>
      </form>
      {canEdit && (
        <details className="sql">
          <summary>Let another person decide<span>compares on past events first</span></summary>
          <Field label="Reason for the change">{(id) => <input id={id} minLength={5} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
          <button type="button" disabled={propose.isPending || reason.trim().length < 5} onClick={() => propose.mutate()}>{propose.isPending ? "Comparing" : "Propose this change"}</button>
        </details>
      )}
      {rule && <History id={rule.id} />}
      {test.data && (
        <section className="report" aria-live="polite">
          <h3>{test.data.length === 0 ? "No match in the last 24 hours" : `${counted(test.data.length, "match", "matches")} in the last 24 hours`}</h3>
          {test.data.length > 0 && (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Group</th><th className="num">Events</th><th>First event (UTC)</th></tr></thead>
                <tbody>
                  {test.data.map((m) => (
                    <tr key={`${m.group}${m.first_seen}`}>
                      <td><LogLink query={m.query} range={evidenceRange({ start: m.first_seen, end: m.last_seen })}>{m.group || "All events"}</LogLink></td>
                      <td className="num">{formatNumber(m.events)}</td>
                      <td>{formatDateTime(m.first_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="hint">Testing does not create alerts.</p>
        </section>
      )}
    </Dialog>
  );
}

export default function Detections() {
  const canEdit = useCan("detections:write");
  const [open, setOpen] = useState<Rule | "new" | null>(null);
  const [tab, setTab] = useState<"rules" | "proposals" | "coverage" | "delay">("rules");
  const [filter, setFilter] = useState("");
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => api.get<Rule[]>("/detections"), refetchInterval: 60_000 });
  const wanted = filter.trim().toLowerCase();
  const shown = (rules.data ?? []).filter((r) => !wanted
    || [r.name, r.code, r.description, ...r.mitre, ...r.sources].some((t) => t.toLowerCase().includes(wanted)));
  return (
    <>
      <header className="page-head">
        <h1>Detections</h1>
        <div className="actions">
          <Tabs label="Show" value={tab} onChange={setTab} options={[{ value: "rules", label: "Rules" }, { value: "proposals", label: "Proposals" }, { value: "coverage", label: "ATT&CK coverage" }, { value: "delay", label: "Delay" }]} />
          {canEdit && <button type="button" className="primary" onClick={() => setOpen("new")}>New rule</button>}
        </div>
      </header>
      {tab === "coverage" && <Coverage />}
      {tab === "proposals" && <Proposals />}
      {tab === "delay" && <Delay />}
      <ErrorNote error={rules.error} retry={() => void rules.refetch()} />
      {tab === "rules" && (
        <div className="search">
          <input type="search" aria-label="Find a rule" placeholder="Name, number, technique or log source" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <span className="hint">{counted(shown.length, "rule")}, {counted(shown.filter((r) => r.is_enabled).length, "is", "are")} on</span>
        </div>
      )}
      {tab === "rules" && <section className="panel flush">
        {rules.isPending && <Loading height={300} />}
        {rules.data?.length === 0 && <Empty>There are no rules yet.</Empty>}
        {rules.data && rules.data.length > 0 && (
          <div className="table-wrap">
            <table className="rows">
              <thead>
                <tr><th>Severity</th><th>Rule</th><th>State</th><th className="num">Alerts, 7 days</th><th>Techniques</th><th>Last run</th></tr>
              </thead>
              <tbody>
                {shown.map((rule) => (
                  <tr key={rule.id} onClick={() => setOpen(rule)}>
                    <td><SeverityMark severity={rule.severity} /></td>
                    <td className="wrap">
                      <button type="button" className="link" onClick={() => setOpen(rule)}>{rule.name}</button>
                      <span className="sub">{rule.code && `${rule.code}. `}{describe(rule.logic)}</span>
                    </td>
                    <td>
                      {!rule.is_enabled ? <Status kind="idle">Off</Status>
                        : rule.last_error ? <span title={rule.last_error}><Status kind="warn">Problem</Status></span>
                          : <Status kind="good">On</Status>}
                    </td>
                    <td className="num">{formatNumber(rule.alerts_7d)}</td>
                    <td onClick={(e) => e.stopPropagation()}><Techniques ids={rule.mitre} /></td>
                    <td>{ago(rule.last_run)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>}
      {open && <RuleDialog rule={open === "new" ? null : open} onClose={() => setOpen(null)} />}
    </>
  );
}
