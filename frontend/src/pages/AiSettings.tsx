import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "../api";
import { ConfirmButton, Pager, Rows } from "../components/soc";
import { FormDialog, StepButton } from "../components/forms";
import { Dialog, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../components/ui";
import { formatDateTime, formatMoment, formatNumber } from "../format";
import type { AiLogEntry, Credential, Policy, Provider } from "../ops";
import { useCan } from "../session";

type View = "providers" | "policy" | "log";
type Draft = Omit<Provider, "id" | "last_error" | "paused_until" | "data_class" | "purposes" | "approved_by" | "approved_until" | "cost_month">;
const NEW: Draft = {
  name: "", kind: "openai_compatible", base_url: "", model: "", credential: "", is_local: false, priority: 10,
  max_tokens: 2000, temperature: null, timeout_seconds: 60, retries: 1, json_mode: true, is_enabled: true,
  revision: "", region: "", context_tokens: 0, concurrency: 4, requests_per_minute: 0, price_in: 0, price_out: 0, budget_month: 0,
};
const KIND = { openai_compatible: "OpenAI-compatible API", anthropic: "Anthropic API" } as const;

function draftOf(p: Provider): Draft {
  const draft = { ...NEW };
  for (const key of Object.keys(NEW) as (keyof Draft)[]) if (p[key] !== undefined) Object.assign(draft, { [key]: p[key] });
  return draft;
}

function ProviderDialog({ provider, onClose }: { provider: Provider | null; onClose: () => void }) {
  const client = useQueryClient();
  const [draft, setDraft] = useState(provider ? draftOf(provider) : NEW);
  const set = (change: Partial<Draft>) => setDraft({ ...draft, ...change });
  const credentials = useQuery({ queryKey: ["credentials"], queryFn: () => api.get<Credential[]>("/credentials") });
  const done = () => {
    void client.invalidateQueries({ queryKey: ["ai"] });
    void client.invalidateQueries({ queryKey: ["assistant-info"] });
    onClose();
  };
  const save = useMutation({ mutationFn: () => (provider ? api.put(`/ai/providers/${provider.id ?? ""}`, draft) : api.post("/ai/providers", draft)), onSuccess: done });
  const remove = useMutation({ mutationFn: () => api.delete(`/ai/providers/${provider?.id ?? ""}`), onSuccess: done });
  const number = (key: "priority" | "max_tokens" | "timeout_seconds" | "retries", label: string, min: number, max: number, hint?: string) => (
    <Field label={label} hint={hint}>{(id) => <input id={id} type="number" required min={min} max={max} value={draft[key]} onChange={(e) => set({ [key]: Number(e.target.value) })} />}</Field>
  );
  return (
    <Dialog side title={provider ? provider.name : "New provider"} onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <Field label="Name">{(id) => <input id={id} required maxLength={80} value={draft.name} onChange={(e) => set({ name: e.target.value })} />}</Field>
        <Field label="Interface">
          {(id) => (
            <select id={id} value={draft.kind} onChange={(e) => set({ kind: e.target.value as Draft["kind"] })}>
              {Object.entries(KIND).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          )}
        </Field>
        <Field label="Address" hint={draft.is_local ? "For example http://ollama:11434/v1 or http://vllm:8000/v1" : "Leave it empty for the address of the vendor"}>
          {(id) => <input id={id} type="url" required={draft.is_local} maxLength={500} spellCheck={false} value={draft.base_url} onChange={(e) => set({ base_url: e.target.value })} />}
        </Field>
        <Field label="Model">{(id) => <input id={id} required maxLength={80} spellCheck={false} value={draft.model} onChange={(e) => set({ model: e.target.value })} />}</Field>
        <Field label="Credential with the key" hint="Add it under Integrations, Credentials. Local servers often need none.">
          {(id) => (
            <select id={id} value={draft.credential} onChange={(e) => set({ credential: e.target.value })}>
              <option value="">None</option>
              {credentials.data?.map((c) => <option key={c.name}>{c.name}</option>)}
            </select>
          )}
        </Field>
        <label className="check"><input type="checkbox" checked={draft.is_local} onChange={(e) => set({ is_local: e.target.checked })} />This model runs inside the organization</label>
        <p className={draft.is_local ? "note note-warn" : "hint"}>
          {draft.is_local ? "It gets everything that an answer needs, with real names. Only turn this on when the data does not leave your network." : "A hosted model gets only what the policy allows."}
        </p>
        <div className="form-row">
          {number("priority", "Order", 1, 1000, "The smallest number is asked first")}
          {number("max_tokens", "Longest answer, tokens", 50, 200000)}
          <Field label="Temperature" hint="Empty for the default of the model">{(id) => <input id={id} type="number" min={0} max={2} step={0.1} value={draft.temperature ?? ""} onChange={(e) => set({ temperature: e.target.value === "" ? null : Number(e.target.value) })} />}</Field>
        </div>
        <div className="form-row">
          {number("timeout_seconds", "Wait at most, seconds", 1, 600)}
          {number("retries", "Tries again", 0, 5, "When it is busy or cannot be reached")}
        </div>
        <details className="sql"><summary>Version, limits and prices</summary><div className="help">
          <div className="form-row">
            <Field label="Exact version" hint="An answer of another version is not used. Empty: any">{(id) => <input id={id} value={draft.revision} onChange={(e) => set({ revision: e.target.value })} />}</Field>
            <Field label="Region" hint="Where the provider works with the data">{(id) => <input id={id} value={draft.region} onChange={(e) => set({ region: e.target.value })} />}</Field>
          </div>
          <div className="form-row">{([["context_tokens", "Most tokens at once"], ["concurrency", "Requests at the same time"], ["requests_per_minute", "Requests in a minute"]] as const).map(([key, label]) => <Field key={key} label={label} hint={key === "concurrency" ? undefined : "0: not known or no limit"}>{(id) => <input id={id} type="number" min={key === "concurrency" ? 1 : 0} value={draft[key]} onChange={(e) => set({ [key]: Number(e.target.value) })} />}</Field>)}</div>
          <div className="form-row">{([["price_in", "Price, a million tokens sent"], ["price_out", "Price, a million tokens received"], ["budget_month", "Budget for a month"]] as const).map(([key, label]) => <Field key={key} label={label} hint={key === "budget_month" ? "0: no limit" : undefined}>{(id) => <input id={id} type="number" min={0} step="any" value={draft[key]} onChange={(e) => set({ [key]: Number(e.target.value) })} />}</Field>)}</div>
        </div></details>
        {!draft.is_local && provider && <p className="hint">A change of the address, the model, its version or the region ends the approval.</p>}
        <label className="check"><input type="checkbox" checked={draft.json_mode} onChange={(e) => set({ json_mode: e.target.checked })} />The server knows the JSON format option</label>
        <label className="check"><input type="checkbox" checked={draft.is_enabled} onChange={(e) => set({ is_enabled: e.target.checked })} />Use this provider</label>
        <ErrorNote error={save.error ?? remove.error} />
        <div className="actions">
          <button type="submit" className="primary" disabled={save.isPending}>Save provider</button>
          {provider && <ConfirmButton label="Delete" confirm="Delete provider" busy={remove.isPending} onConfirm={() => remove.mutate()} />}
        </div>
      </form>
    </Dialog>
  );
}

const PURPOSES = ["search", "summary", "investigation", "assistant", "workflow"];
const SEES = [{ value: "question", label: "Only questions" }, { value: "aggregates", label: "Questions and small totals" }, { value: "alerts", label: "Also summaries of alerts and cases" }, { value: "events", label: "Also fields of single events" }];

function Approval({ provider, onClose }: { provider: Provider; onClose: () => void }) {
  return (
    <FormDialog title={`Approve ${provider.name}`} onClose={onClose} submit="Approve" keys={["ai", "assistant-info"]} initial={{ purposes: provider.purposes?.length ? provider.purposes : PURPOSES, data_class: provider.data_class || "question", training: "unknown" }}
      fields={[{ name: "data_class", label: "What it may see", kind: "select", options: SEES, hint: "The policy can allow less, never more." }, { name: "purposes", label: "For", kind: "lines", required: true, hint: PURPOSES.join(", ") }, { name: "until", label: "Until (UTC)", kind: "time", required: true, hint: "At most a year" },
        { name: "training", label: "Does the provider train with your data?", kind: "select", options: [{ value: "no", label: "No, the contract says so" }, { value: "yes", label: "Yes" }, { value: "unknown", label: "Not known" }] }, { name: "retention_days", label: "The provider keeps the data for days", kind: "number", min: 0 }, { name: "region", label: "Region in the contract" }, { name: "reference", label: "Contract or assessment" }]}
      save={({ data_class, purposes, until, ...terms }) => api.post(`/ai/providers/${provider.id ?? ""}/approve`, { data_class, purposes, until, terms })}>
      <p>{provider.model} at {provider.base_url || KIND[provider.kind]} gets data of this tenant. OriSOC cannot check the contract: read it, then approve.</p>
    </FormDialog>
  );
}

function ApprovalState({ provider: p, onApprove }: { provider: Provider; onApprove: () => void }) {
  const [now] = useState(() => Date.now());
  if (p.is_local || !p.id) return <span className="sub">{p.is_local ? "Needs no approval" : "Approved by the settings of the server"}</span>;
  const isOpen = p.approved_by && p.approved_until && Date.parse(p.approved_until) > now;
  return (
    <div className="actions">
      {isOpen ? <><span className="sub">Approved by {p.approved_by} until {formatDateTime(p.approved_until ?? "")}</span><StepButton label="Take back" keys={["ai"]} work={() => api.post(`/ai/providers/${p.id ?? ""}/revoke`)} /></> : <><Status kind="warn">{p.approved_by ? "Approval is over" : "Not approved"}</Status><button type="button" onClick={onApprove}>Approve</button></>}
    </div>
  );
}

function Providers() {
  const [approve, setApprove] = useState<Provider | null>(null);
  const canEdit = useCan("tenants:manage");
  const client = useQueryClient();
  const [open, setOpen] = useState<Provider | "new" | null>(null);
  const list = useQuery({ queryKey: ["ai", "providers"], queryFn: () => api.get<Provider[]>("/ai/providers") });
  const usage = useQuery({ queryKey: ["ai", "usage"], queryFn: () => api.get<{ providers: { provider: string; model: string; requests: number; failed: number; tokens_in: number; tokens_out: number; average_ms: number }[] }>("/ai/usage") });
  const test = useMutation({
    mutationFn: (p: Provider) => api.post<{ ok: boolean; message: string; duration_ms?: number }>(`/ai/providers/test${p.id ? `?id=${p.id}` : ""}`),
    onSettled: () => void client.invalidateQueries({ queryKey: ["ai"] }),
  });
  const tested = test.variables?.name;
  return (
    <>
      <Panel title="Providers" className="flush" actions={canEdit && <button type="button" onClick={() => setOpen("new")}>Add provider</button>}>
        <p className="hint inset">Asked in this order. When one fails, the next one is asked, and when none answers, fixed rules write the answer.</p>
        <ErrorNote error={list.error ?? test.error} />
        {list.isPending && <Loading />}
        {list.data && <Rows head={["Order", "Name", "Model", "Runs", "State", "Approval", ""]} numeric={[0]} empty="No provider yet. Fixed rules do all the work."
          rows={list.data.map((p) => ({ key: p.name, cells: [
            p.priority,
            canEdit && p.id ? <button key="n" type="button" className="link" onClick={() => setOpen(p)}>{p.name}</button> : <>{p.name}{!p.id && <span className="sub">From the settings of the server</span>}</>,
            <>{p.model}<span className="sub">{p.base_url || KIND[p.kind]}</span></>,
            p.is_local ? "Inside the organization" : "Hosted",
            <>{!p.is_enabled ? <Status kind="idle">Off</Status> : p.last_error ? <Status kind="bad">Failed</Status> : <Status kind="good">On</Status>}{p.last_error && <span className="sub wrap-text">{p.last_error}</span>}</>,
            <ApprovalState key="a" provider={p} onApprove={() => setApprove(p)} />,
            canEdit && <button key="t" type="button" className="link" disabled={test.isPending} onClick={() => test.mutate(p)}>{test.isPending && tested === p.name ? "Testing" : "Test"}</button>,
          ] }))} />}
        {test.data && <p className="inset inset-bottom" role="status"><Status kind={test.data.ok ? "good" : "bad"}>{tested}: {test.data.message}</Status></p>}
        {!canEdit && <p className="hint inset inset-bottom">Only an administrator of the platform can change providers, because this server connects to them.</p>}
      </Panel>
      <Panel title="Use in 30 days" className="flush">
        {usage.data && <Rows head={["Provider", "Model", "Requests", "Failed", "Tokens sent", "Tokens received", "Average time"]} numeric={[2, 3, 4, 5, 6]} empty="No requests yet."
          rows={usage.data.providers.map((u) => ({ key: u.provider + u.model, cells: [u.provider, u.model, u.requests, u.failed, u.tokens_in, u.tokens_out, `${formatNumber(u.average_ms / 1000)} s`] }))} />}
      </Panel>
      {approve && <Approval provider={approve} onClose={() => setApprove(null)} />}
      {open && <ProviderDialog provider={open === "new" ? null : open} onClose={() => setOpen(null)} />}
    </>
  );
}

function PolicyForm({ policy }: { policy: Policy }) {
  const client = useQueryClient();
  const [draft, setDraft] = useState(policy);
  const [fields, setFields] = useState(policy.hidden_fields.join(", "));
  const [words, setWords] = useState(policy.protected_words.join("\n"));
  const [patterns, setPatterns] = useState(policy.patterns.join("\n"));
  const set = (change: Partial<Policy>) => setDraft({ ...draft, ...change });
  const save = useMutation({
    mutationFn: () => {
      const { use_models, allow_external, share_aggregates, share_alerts, share_events, share_free_text, hide_names, max_requests_per_hour, max_tokens_per_day, keep_log_days, keep_conversations_days, max_cost_per_month, keep_texts } = draft;
      return api.put<Policy>("/ai/policy", {
        use_models, allow_external, share_aggregates, share_alerts, share_events, share_free_text, hide_names, max_requests_per_hour, max_tokens_per_day, keep_log_days, keep_conversations_days, max_cost_per_month, keep_texts,
        protected_words: words.split("\n").map((w) => w.trim()).filter(Boolean),
        hidden_fields: fields.split(/[\s,]+/).filter(Boolean), patterns: patterns.split("\n").map((p) => p.trim()).filter(Boolean),
      });
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["ai", "policy"] });
      void client.invalidateQueries({ queryKey: ["assistant-info"] });
    },
  });
  const check = (key: "use_models" | "allow_external" | "share_aggregates" | "share_alerts" | "share_events" | "share_free_text" | "hide_names", label: string, hint: string, off = false) => (
    <div>
      <label className="check"><input type="checkbox" disabled={off} checked={draft[key]} onChange={(e) => set({ [key]: e.target.checked })} />{label}</label>
      <p className="hint">{hint}</p>
    </div>
  );
  const number = (key: "max_requests_per_hour" | "max_tokens_per_day" | "keep_log_days" | "keep_conversations_days", label: string, min: number, max: number, hint?: string) => (
    <Field label={label} hint={hint}>{(id) => <input id={id} type="number" required min={min} max={max} value={draft[key]} onChange={(e) => set({ [key]: Number(e.target.value) })} />}</Field>
  );
  const hosted = draft.use_models && draft.allow_external;
  return (
    <Panel title="What may leave the platform">
      <p className="hint">{policy.is_default ? "These are the settings of the server. Nobody has changed them for this tenant yet." : `Changed by ${policy.updated_by}${policy.updated_at ? ` on ${formatDateTime(policy.updated_at)} UTC` : ""}.`}</p>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        {check("use_models", "Use language models", "Without them, fixed rules answer all questions.")}
        {check("allow_external", "Allow hosted models", "They always get the text of a question. The next settings say what else they get.", !draft.use_models)}
        {check("share_aggregates", "Share small totals", "Up to 50 rows of counts, without names, to explain a result.", !hosted)}
        {check("share_alerts", "Share summaries of alerts and cases", "Titles, times, counts and techniques, for summaries and answers.", !hosted)}
        {check("share_events", "Share fields of single events", "Up to eight events for each piece of evidence. The original records are never sent.", !hosted)}
        {check("share_free_text", "Share free text", "Messages, command lines, web addresses, notes and runbooks. Nobody can foresee what they contain, so they stay inside unless you turn this on.", !hosted)}
        {check("hide_names", "Replace names before sending", "Users, people, computers, internal addresses and domains become stand-ins such as user_1. Names inside of sentences are found with the directory of this tenant.", !hosted)}
        <Field label="Fields that are never sent" hint="Names of event fields, with commas. This also counts for local models.">{(id) => <input id={id} spellCheck={false} placeholder="command_line, message" value={fields} onChange={(e) => setFields(e.target.value)} />}</Field>
        <Field label="More names to replace" hint="One on each line: people, projects or customers that OriSOC cannot know. At least three letters each.">{(id) => <textarea id={id} rows={3} spellCheck={false} value={words} onChange={(e) => setWords(e.target.value)} />}</Field>
        <Field label="Texts to remove" hint="One expression on each line. Passwords, keys, card numbers and email addresses are always removed.">{(id) => <textarea id={id} rows={3} spellCheck={false} value={patterns} onChange={(e) => setPatterns(e.target.value)} />}</Field>
        <div className="form-row">
          {number("max_requests_per_hour", "Requests in an hour", 0, 100000, "0 is no limit")}
          {number("max_tokens_per_day", "Tokens in a day", 0, 1000000000, "0 is no limit")}
          <Field label="Cost in a month" hint="0 is no limit">{(id) => <input id={id} type="number" min={0} step="any" value={draft.max_cost_per_month ?? 0} onChange={(e) => set({ max_cost_per_month: Number(e.target.value) })} />}</Field>
          <Field label="Keep the texts of requests">{(id) => <select id={id} value={draft.keep_texts ?? "hosted"} onChange={(e) => set({ keep_texts: e.target.value as Policy["keep_texts"] })}><option value="hosted">Of hosted models</option><option value="always">Of all models</option><option value="never">Never</option></select>}</Field>
          {number("keep_log_days", "Keep the log, days", 1, 3650)}
          {number("keep_conversations_days", "Keep conversations, days", 1, 3650)}
        </div>
        <ErrorNote error={save.error} />
        <div className="actions">
          <button type="submit" className="primary" disabled={save.isPending}>Save policy</button>
          {save.isSuccess && <Status kind="good">Saved</Status>}
        </div>
      </form>
    </Panel>
  );
}

const readable = (text: string) => {
  try {
    return JSON.stringify(JSON.parse(text), null, 1).replaceAll("\\n", "\n").replaceAll('\\"', '"');
  } catch {
    return text;
  }
};

function Log() {
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  const list = useQuery({ queryKey: ["ai", "log", page], queryFn: () => api.get<{ entries: AiLogEntry[]; total: number }>(`/ai/log?page=${page}&page_size=50`) });
  const entry = useQuery({ queryKey: ["ai", "log", "entry", open], queryFn: () => api.get<AiLogEntry>(`/ai/log/${open ?? 0}`), enabled: open !== null });
  return (
    <Panel title="Requests to language models" className="flush">
      <p className="hint inset">Every request as it was sent, and what came back. Nobody can change these records.</p>
      <ErrorNote error={list.error ?? entry.error} />
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Time (UTC)", "Person", "Purpose", "Model", "What it saw", "Result", "Time", "Tokens"]} numeric={[6, 7]} empty="No requests yet."
        rows={list.data.entries.map((e) => ({ key: String(e.id), cells: [
          <button key="t" type="button" className="link" onClick={() => setOpen(e.id)}>{formatMoment(e.ts)}</button>, e.actor, e.purpose,
          <>{e.model}<span className="sub">{e.provider}, {e.is_local ? "local" : "hosted"}</span></>, e.shared,
          e.outcome === "ok" ? <Status kind="good">Answered</Status> : <span className="wrap-text"><Status kind="bad">Failed</Status> {e.outcome}</span>,
          `${formatNumber(e.duration_ms / 1000)} s`, e.tokens_in + e.tokens_out] }))} />}
      {list.data && <Pager total={list.data.total} page={page} size={50} noun="request" onPage={setPage} />}
      {open !== null && entry.data && (
        <Dialog side title={`${entry.data.purpose}, ${formatMoment(entry.data.ts)}`} onClose={() => setOpen(null)}>
          <p className="hint">{[entry.data.decision, entry.data.revision && `version ${entry.data.revision}`, entry.data.failure && `failure: ${entry.data.failure}`, entry.data.cost && Number(entry.data.cost) > 0 && `cost ${Number(entry.data.cost).toFixed(4)}`, entry.data.evidence?.length && `evidence ${entry.data.evidence.join(", ")}`].filter(Boolean).join(". ")}</p>
          <h3>Sent</h3>
          <pre className="wrap">{readable(entry.data.request)}</pre>
          <h3>Received</h3>
          <pre className="wrap">{readable(entry.data.response) || "Nothing"}</pre>
        </Dialog>
      )}
    </Panel>
  );
}

export default function AiSettings() {
  const [view, setView] = useState<View>("providers");
  const policy = useQuery({ queryKey: ["ai", "policy"], queryFn: () => api.get<Policy>("/ai/policy") });
  return (
    <>
      <header className="page-head"><h1>AI settings</h1></header>
      <Tabs label="Show" value={view} onChange={setView} options={[
        { value: "providers", label: "Providers" }, { value: "policy", label: "Policy" }, { value: "log", label: "Log" },
      ]} />
      {view === "providers" && <Providers />}
      {view === "policy" && (policy.data ? <PolicyForm key={policy.data.updated_at ?? ""} policy={policy.data} /> : policy.error ? <ErrorNote error={policy.error} /> : <Loading />)}
      {view === "log" && <Log />}
    </>
  );
}
