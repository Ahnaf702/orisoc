import { useQuery } from "@tanstack/react-query";

import { api } from "../../api";
import { StepButton } from "../../components/forms";
import { Rows } from "../../components/soc";
import { ErrorNote, Panel, Status } from "../../components/ui";
import { formatMoment, formatNumber } from "../../format";
import type { TimeRange } from "../../types";

interface Job { id: string; title: string; status: "queued" | "running" | "done" | "failed" | "cancelled"; progress: number; problem: string; made_at: string; result: { query?: string; events: number; days: { day: string; events: number }[]; first?: string; last?: string } | null }
const KIND = { queued: "new", running: "new", done: "good", failed: "bad", cancelled: "idle" } as const;
const LABEL = { queued: "waits", running: "runs", done: "done", failed: "failed", cancelled: "stopped" };

/** Searches over months, counted for each day in the background. */
export function LongSearches({ query, range }: { query: string; range: TimeRange }) {
  const found = useQuery({ queryKey: ["jobs"], refetchInterval: (q) => (q.state.data?.some((j) => j.status === "queued" || j.status === "running") ? 2000 : false), queryFn: () => api.get<Job[]>("/jobs") });
  const begin = (days: number) => api.post("/jobs", { query, title: (query || "All events").slice(0, 120), end: range.end, start: new Date(new Date(range.end).getTime() - days * 86_400_000).toISOString() });
  return (
    <Panel title="Searches over a long time" className="flush" actions={<>{[90, 365].map((d) => <StepButton key={d} label={`Count ${d} days`} keys={["jobs"]} work={() => begin(d)} />)}</>}>
      <p className="hint inset">Counts the matches of each day, and when they were first and last. It goes on when you leave this page, and can be stopped.</p>
      <ErrorNote error={found.error} />
      {found.data && <Rows head={["Search", "Events", "Days with events", "First and last (UTC)", "State", ""]} empty="No search yet." rows={found.data.map((j) => ({ key: j.id, cells: [<><code>{j.title}</code><span className="sub">{formatMoment(j.made_at)}</span></>, j.result ? formatNumber(j.result.events) : "", j.result ? <span key="d" title={j.result.days.map((d) => `${d.day}: ${d.events}`).join("\n")}>{j.result.days.length}</span> : "",
        j.result?.first && j.result.last ? `${formatMoment(j.result.first)} to ${formatMoment(j.result.last)}` : "", <><Status kind={KIND[j.status]}>{LABEL[j.status]}{j.status === "running" && ` ${j.progress}%`}</Status>{j.problem && <span className="sub">{j.problem}</span>}</>, j.status === "queued" || j.status === "running" ? <StepButton key="s" label="Stop it" keys={["jobs"]} work={() => api.post(`/jobs/${j.id}/cancel`)} /> : ""] }))} />}
    </Panel>
  );
}
