import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";

import { api, errorText } from "../api";
import { BarList, DataTable, TrendChart } from "../components/charts";
import { Status } from "../components/ui";
import { columnLabel, formatNumber, formatValue, unitOf } from "../format";
import type { Answer, AssistantInfo, Interval } from "../types";

const EXAMPLES = [
  {
    title: "Security",
    questions: [
      "Failed logons by source IP in the last 24 hours",
      "Blocked connections per hour today",
      "Alerts by severity in the last 7 days",
      "Which hosts contacted known indicators?",
    ],
  },
  {
    title: "Business and applications",
    questions: [
      "Revenue per day in the last 30 days",
      "Error rate by service in the last 7 days",
      "Compare orders with the previous period",
      "Who are our top customers?",
    ],
  },
];

interface Turn {
  question: string;
  answer?: Answer;
  error?: string;
}

function guessInterval(values: string[]): Interval {
  const [a, b] = [Date.parse(values[0] ?? ""), Date.parse(values[1] ?? "")];
  const hours = Math.abs(b - a) / 3_600_000;
  if (hours < 0.99) return "minute";
  if (hours < 23) return "hour";
  return "day";
}

/** One chart per measure: two scales never share an axis. */
export function Result({ answer }: { answer: Answer }) {
  const { columns, rows, chart } = answer;
  if (rows.length === 0) return null;
  if (!chart || chart.kind === "table") return <DataTable columns={columns} rows={rows} />;
  if (chart.kind === "value") {
    return (
      <div className="answer-values">
        {chart.y.map((name) => (
          <p key={name}>
            <strong>{formatValue(rows[0]?.[columns.indexOf(name)] as number | null, unitOf(name))}</strong>
            <span>{columnLabel(name)}</span>
          </p>
        ))}
      </div>
    );
  }
  const x = columns.indexOf(chart.x);
  if (chart.kind === "bar") {
    return (
      <div className="columns">
        {chart.y.map((name) => (
          <BarList key={name} heading={columnLabel(chart.x)} valueHeading={columnLabel(name)}
            unit={unitOf(name)}
            rows={rows.map((r) => ({
              name: String(r[x] ?? "") || "(not set)",
              value: r[columns.indexOf(name)] as number | null,
            }))} />
        ))}
      </div>
    );
  }
  const buckets = [...new Set(rows.map((r) => String(r[x])))].sort();
  const group = chart.group ? columns.indexOf(chart.group) : -1;
  const names = group >= 0 ? [...new Set(rows.map((r) => String(r[group])))].slice(0, 8) : [""];
  return (
    <>
      {chart.y.map((name) => {
        const y = columns.indexOf(name);
        const series = names.map((groupName) => {
          const points = new Map(
            rows
              .filter((r) => group < 0 || String(r[group]) === groupName)
              .map((r) => [String(r[x]), r[y] as number | null]),
          );
          return {
            name: groupName || columnLabel(name),
            values: buckets.map((b) => points.get(b) ?? null),
          };
        });
        return (
          <div key={name}>
            {chart.y.length > 1 && <h3>{columnLabel(name)}</h3>}
            <TrendChart scope={`answer-${chart.group}-${name}`} label={columnLabel(name)}
              unit={unitOf(name)} interval={guessInterval(buckets)} buckets={buckets}
              series={series} height={200} />
          </div>
        );
      })}
    </>
  );
}

function AnswerView({ answer, onAsk, busy }: { answer: Answer; onAsk: (q: string) => void; busy: boolean }) {
  return (
    <div className="answer">
      {answer.status === "clarification" && answer.clarification && (
        <>
          <p>{answer.clarification.question}</p>
          <div className="options">
            {answer.clarification.options.map((option) => (
              <button key={option} type="button" disabled={busy} onClick={() => onAsk(option)}>{option}</button>
            ))}
          </div>
        </>
      )}
      {answer.status === "refused" && <p>{answer.message}</p>}
      {(answer.status === "blocked" || answer.status === "failed") && (
        <p>
          <Status kind="bad">{answer.status === "blocked" ? "Not run" : "Failed"}</Status> {answer.message}
        </p>
      )}
      {answer.status === "answered" && (
        <>
          <h2>{answer.title}</h2>
          <p>{answer.explanation}</p>
          <Result answer={answer} />
          {answer.truncated && (
            <p className="hint">Only the first {formatNumber(answer.rows.length)} rows are shown.</p>
          )}
          {answer.assumptions.length > 0 && (
            <ul className="assumptions">
              {answer.assumptions.map((a) => <li key={a}>{a}</li>)}
            </ul>
          )}
        </>
      )}
      {answer.sql && (
        <details open className="sql">
          <summary>
            {answer.status === "blocked" ? "Refused SQL" : "SQL that ran"}
            {answer.status === "answered" && (
              <span>{formatNumber(answer.rows_read)} rows read in {answer.elapsed_ms} ms</span>
            )}
          </summary>
          <pre>{answer.sql}</pre>
        </details>
      )}
    </div>
  );
}

export default function Assistant() {
  const [turns, setTurns] = useState<Turn[]>([]);
  const [question, setQuestion] = useState("");
  const end = useRef<HTMLDivElement>(null);
  const info = useQuery({
    queryKey: ["assistant-info"],
    queryFn: () => api.get<AssistantInfo>("/assistant/info"),
  });
  const finish = (part: Partial<Turn>) =>
    setTurns((all) => all.map((t, i) => (i === all.length - 1 ? { ...t, ...part } : t)));
  const ask = useMutation({
    mutationFn: (text: string) => {
      const history = turns
        .filter((t) => t.answer?.status === "answered" || t.answer?.status === "clarification")
        .slice(-6)
        .map((t) => ({
          question: t.question,
          sql: t.answer?.status === "answered" ? t.answer.sql : "",
          clarification: t.answer?.clarification?.question ?? "",
        }));
      return api.post<Answer>("/assistant/ask", { question: text, history });
    },
    onSuccess: (answer) => finish({ answer }),
    onError: (error) => finish({ error: errorText(error) }),
  });
  const submit = (text: string) => {
    const clean = text.trim();
    if (clean.length < 3 || ask.isPending) return;
    ask.mutate(clean);
    setTurns((all) => [...all, { question: clean }]);
    setQuestion("");
  };
  useEffect(() => {
    if (turns.length > 0) end.current?.scrollIntoView({ block: "nearest" });
  }, [turns]);

  const about = info.data && (info.data.is_external
    ? `Questions and table definitions go to ${info.data.model}. ${
        info.data.shares_aggregates
          ? "Small totals are sent too, to write the explanation. Single events never are."
          : "Results stay here."
      }`
    : "Demo mode: a built-in rule-based translator writes the SQL. Nothing leaves this server.");
  return (
    <div className="assistant">
      <header className="page-head"><h1>Ask</h1></header>
      <p className="hint">{about}</p>
      {turns.length === 0 && (
        EXAMPLES.map((group) => (
          <section key={group.title} className="stack">
            <h2>{group.title}</h2>
            <div className="options">
              {group.questions.map((q) => (
                <button key={q} type="button" onClick={() => submit(q)}>{q}</button>
              ))}
            </div>
          </section>
        ))
      )}
      <div aria-live="polite">
        {turns.map((turn, i) => (
          <article key={i} className="turn">
            <p className="question">{turn.question}</p>
            {turn.answer && <AnswerView answer={turn.answer} onAsk={submit} busy={ask.isPending} />}
            {turn.error && <p className="note note-error">{turn.error}</p>}
            {!turn.answer && !turn.error && <p className="hint">Writing and checking the query</p>}
          </article>
        ))}
      </div>
      <form className="ask" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        submit(question);
      }}>
        <input aria-label="Your question" placeholder="Ask about logons, alerts, revenue or errors"
          maxLength={1000} value={question} onChange={(e) => setQuestion(e.target.value)} />
        <button type="submit" className="primary" disabled={ask.isPending || question.trim().length < 3}>
          Ask
        </button>
      </form>
      <div ref={end} />
    </div>
  );
}
