import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { api } from "../../api";
import { DataTable } from "../../components/charts";
import { ConfirmButton } from "../../components/soc";
import { Empty, ErrorNote, Loading, Status } from "../../components/ui";
import { formatMoment, formatNumber } from "../../format";
import type { AssistantAbout, Conversation, Evidence, Reply, Statement } from "../../ops";
import { around, logLink } from "../../security";

const SECTIONS: { kind: Statement["kind"]; title: string; hint: string }[] = [
  { kind: "fact", title: "Observed", hint: "Counted in the stored data. The numbers open the evidence." },
  { kind: "hypothesis", title: "May mean", hint: "Nobody has verified these." },
  { kind: "advice", title: "Next steps to consider", hint: "Nothing here is carried out. Actions need the approval of a person." },
];

function searchLink(e: Evidence): string {
  const range = e.start && e.end ? { start: e.start, end: new Date(Date.parse(e.end) + 1).toISOString() } : undefined;
  return logLink(e.query, range);
}

function EvidenceItem({ evidence: e, id, isOpen, onToggle }: { evidence: Evidence; id: string; isOpen: boolean; onToggle: (open: boolean) => void }) {
  return (
    <details id={id} className="evidence" open={isOpen} onToggle={(event) => onToggle(event.currentTarget.open)}>
      <summary>
        <span className="ref">{e.ref}</span>
        <span>{e.title}<span className="sub">{e.text}</span></span>
      </summary>
      <div className="stack">
        {e.sources.length > 0 && <p className="hint">Log sources: {e.sources.join(", ")}</p>}
        {e.events.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Event id</th><th>Time (UTC)</th><th>Log source</th><th>What happened</th></tr></thead>
              <tbody>
                {e.events.map((event) => (
                  <tr key={event.id}>
                    <td><Link to={logLink(`event_id:${event.id}`, around(event.timestamp, 1))} title={event.id}><code>{event.id.slice(0, 8)}</code></Link></td>
                    <td>{formatMoment(event.timestamp)}</td>
                    <td>{event.source}</td>
                    <td className="wrap">{event.text}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {e.columns.length > 0 && e.rows.length > 0 && <DataTable columns={e.columns} rows={e.rows} />}
        <p className="actions">
          {e.query && <Link to={searchLink(e)}>{e.count ? `Open all ${formatNumber(e.count)} events` : "Open the events"}</Link>}
          {e.link && <Link to={e.link}>Open the page</Link>}
        </p>
      </div>
    </details>
  );
}

export function ReplyView({ reply, scope, onAsk, busy }: { reply: Reply; scope: string; onAsk: (question: string) => void; busy: boolean }) {
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const show = (ref: string) => {
    setOpen((all) => ({ ...all, [ref]: true }));
    document.getElementById(`${scope}-${ref}`)?.scrollIntoView({ block: "center" });
  };
  if (reply.status === "working") {
    const step = reply.steps.at(-1);
    return <p className="answer hint" role="status">{step ? `${step.title}…` : "Reading the question…"}</p>;
  }
  if (reply.status === "failed") return <p className="note note-error">{reply.headline}</p>;
  const limits = reply.statements.filter((s) => s.kind === "limit");
  return (
    <div className="answer">
      <p className="headline">{reply.headline}</p>
      {SECTIONS.map(({ kind, title, hint }) => {
        const items = reply.statements.filter((s) => s.kind === kind);
        if (items.length === 0) return null;
        return (
          <section key={kind} className="statements">
            <h3>{title}</h3>
            <p className="hint">{hint}</p>
            <ul className="bullets">
              {items.map((s) => (
                <li key={s.text}>
                  {s.text}{" "}
                  {s.refs.map((ref) => (
                    <button key={ref} type="button" className="ref" aria-label={`Show evidence ${ref}`} onClick={() => show(ref)}>{ref}</button>
                  ))}
                </li>
              ))}
            </ul>
          </section>
        );
      })}
      {limits.length > 0 && <p className="hint">{limits.map((s) => s.text).join(" ")}</p>}
      {reply.evidence.length > 0 && (
        <section className="statements">
          <h3>Evidence</h3>
          <div>
            {reply.evidence.map((e) => (
              <EvidenceItem key={e.ref} id={`${scope}-${e.ref}`} evidence={e} isOpen={open[e.ref] ?? false}
                onToggle={(value) => setOpen((all) => (all[e.ref] === value ? all : { ...all, [e.ref]: value }))} />
            ))}
          </div>
        </section>
      )}
      {reply.steps.length > 0 && (
        <details className="sql">
          <summary>How this was found<span>{(reply.duration_ms / 1000).toFixed(1)} seconds</span></summary>
          <ul className="bullets">
            {reply.steps.map((s, i) => (
              <li key={i}>
                {s.title}, chosen by {s.chosen_by === "model" ? "the language model" : "fixed rules"}
                {s.error ? <> <Status kind="bad">{s.error}</Status></> : ` (${formatNumber(s.duration_ms)} ms)`}
              </li>
            ))}
          </ul>
        </details>
      )}
      <p className="hint">
        {reply.written_by === "model"
          ? `${reply.model}, ${reply.is_local ? "a model inside your organization" : "a hosted model"}. ${reply.note}`
          : reply.note || "Written by fixed rules, without a language model."}
      </p>
      {reply.suggestions.length > 0 && (
        <div className="options">
          {reply.suggestions.map((s) => <button key={s} type="button" disabled={busy} onClick={() => onAsk(s)}>{s}</button>)}
        </div>
      )}
    </div>
  );
}

function about(info: AssistantAbout): string {
  if (!info.is_external) return "Fixed rules choose the searches and write the answers. Nothing leaves this server.";
  const where = info.is_local ? "inside your organization" : "at another company";
  const gets = info.is_local || info.shares_events ? "the question and the evidence" : info.shares_alerts ? "the question and summaries of alerts" : "the question only";
  const names = info.hides_names && !info.is_local ? " Names of people, computers and internal addresses are replaced first." : "";
  return `The language model ${info.model} runs ${where}. It gets ${gets}.${names}`;
}

export default function SocAssistant() {
  const [params, setParams] = useSearchParams();
  const client = useQueryClient();
  const [question, setQuestion] = useState("");
  const end = useRef<HTMLDivElement>(null);
  const id = params.get("c") ?? "";
  const subject = { alert_id: params.get("alert"), case_id: params.get("case"), chain_id: params.get("chain") };
  const info = useQuery({ queryKey: ["assistant-info"], queryFn: () => api.get<AssistantAbout>("/assistant/info") });
  const list = useQuery({ queryKey: ["conversations"], queryFn: () => api.get<Conversation[]>("/assistant/conversations") });
  const talk = useQuery({
    queryKey: ["conversations", id],
    queryFn: () => api.get<Conversation>(`/assistant/conversations/${id}`),
    enabled: id !== "",
    refetchInterval: (query) => (query.state.data?.messages.at(-1)?.answer?.status === "working" ? 700 : false),
  });
  const messages = id ? talk.data?.messages ?? [] : [];
  const working = messages.at(-1)?.answer?.status === "working";
  const ask = useMutation({
    mutationFn: async (text: string) => {
      if (id) {
        await api.post(`/assistant/conversations/${id}/messages`, { question: text });
        return id;
      }
      return (await api.post<Conversation>("/assistant/conversations", { question: text, ...subject })).id;
    },
    onSuccess: (conversation) => {
      setParams({ c: conversation }, { replace: !id });
      void client.invalidateQueries({ queryKey: ["conversations"] });
    },
  });
  const remove = useMutation({
    mutationFn: () => api.delete(`/assistant/conversations/${id}`),
    onSuccess: () => {
      setParams({});
      void client.invalidateQueries({ queryKey: ["conversations"] });
    },
  });
  const busy = ask.isPending || working;
  const submit = (text: string) => {
    const clean = text.trim();
    if (clean.length < 2 || busy) return;
    setQuestion("");
    ask.mutate(clean);
  };
  const count = messages.length;
  useEffect(() => {
    if (count > 0) end.current?.scrollIntoView({ block: "nearest" });
  }, [count, working]);

  const about_subject = subject.alert_id ? "an alert" : subject.case_id ? "a case" : subject.chain_id ? "an attack chain" : "";
  const examples = about_subject
    ? ["Summarize this incident and recommend investigation steps", "Investigate this alert and identify related events",
      "Generate an attack timeline for this incident", "Identify the affected endpoints and associated users",
      "Explain which MITRE ATT&CK techniques are relevant", "Is there any sign of lateral movement?"]
      .filter((e) => subject.alert_id ? !e.startsWith("Summarize") : !e.startsWith("Investigate"))
    : info.data?.examples ?? [];
  return (
    <>
      <header className="page-head">
        <h1>Assistant</h1>
        <div className="actions">
          {id && <ConfirmButton label="Delete conversation" confirm="Delete for good" busy={remove.isPending} onConfirm={() => remove.mutate()} />}
          {(id || about_subject) && <button type="button" onClick={() => setParams({})}>New conversation</button>}
        </div>
      </header>
      {info.data && <p className="hint">{about(info.data)}</p>}
      <div className="with-side chat">
        <div className="stack">
          <ErrorNote error={info.error ?? talk.error ?? remove.error} />
          {id && talk.isPending && <Loading />}
          {messages.length === 0 && !talk.isFetching && (
            <section className="stack">
              <h2>{about_subject ? `Ask about ${about_subject}` : "Ask about your events, alerts and cases"}</h2>
              <div className="options">
                {examples.map((e) => <button key={e} type="button" disabled={busy} onClick={() => submit(e)}>{e}</button>)}
              </div>
            </section>
          )}
          <div aria-live="polite">
            {messages.map((m) => (m.role === "user"
              ? <p key={m.id} className="question said">{m.text}</p>
              : m.answer && <ReplyView key={m.id} reply={m.answer} scope={`m${m.id}`} onAsk={submit} busy={busy} />))}
            {ask.isPending && <p className="hint">Sending…</p>}
          </div>
          <ErrorNote error={ask.error} />
          <form className="ask" onSubmit={(event: FormEvent) => {
            event.preventDefault();
            submit(question);
          }}>
            <input aria-label="Your question" placeholder="Ask about a user, an address, an alert or a case" maxLength={20000}
              value={question} onChange={(e) => setQuestion(e.target.value)} />
            <button type="submit" className="primary" disabled={busy || question.trim().length < 2}>Ask</button>
          </form>
          <div ref={end} />
        </div>
        <aside className="panel" aria-label="Your conversations">
          <h2>Conversations</h2>
          {list.data?.length === 0 && <Empty>Your conversations will be listed here. Only you can see them.</Empty>}
          <ul className="picks">
            {list.data?.map((c) => (
              <li key={c.id}>
                <Link to={`/assistant?c=${c.id}`} aria-current={c.id === id ? "true" : undefined}>{c.title}</Link>
                <span className="sub">{formatMoment(c.updated_at)}</span>
              </li>
            ))}
          </ul>
        </aside>
      </div>
    </>
  );
}
