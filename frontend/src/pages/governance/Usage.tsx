import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { SpecForm, StepButton } from "../../components/forms";
import { Rows } from "../../components/soc";
import { ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { formatDateTime, formatNumber } from "../../format";
import type { Grant, UsageDay } from "../../governance";
import { useCan } from "../../session";

type Month = Omit<UsageDay, "day" | "searches" | "users"> & { days: number };
interface Forecast { state: "unknown" | "stable" | "grows"; why?: string; bytes_a_day?: number; earliest_days?: number; likely_days?: number | null; latest_days?: number | null; free_bytes: number; total_bytes: number }
interface Portal { open_cases: Record<string, number>; closed_30_days: number; sources: { all: number; silent: number }; month: Month; oversight: { needs_grant: boolean; grants: Grant[] } }

export function bytes(value: number): string {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  const step = value > 0 ? Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1000))) : 0;
  return `${formatNumber(Math.round((value / 1000 ** step) * 10) / 10)} ${units[step]}`;
}

export function inWords(f: Forecast): string {
  if (f.state !== "grows") return f.why ?? "";
  const likely = f.likely_days ? `The free space is likely used in ${formatNumber(f.likely_days)} days.` : "On most days the data does not grow.";
  const range = f.latest_days ? `between ${formatNumber(f.earliest_days ?? 0)} and ${formatNumber(f.latest_days)} days` : `at the earliest in ${formatNumber(f.earliest_days ?? 0)} days`;
  return `${likely} After fast and slow days: ${range}. It grows by about ${bytes(f.bytes_a_day ?? 0)} a day.`;
}

export default function Usage() {
  const canSources = useCan("sources:read");
  const canManage = useCan("users:manage");
  const [now] = useState(() => Date.now());
  const [month, setMonth] = useState(new Date().toISOString().slice(0, 7));
  const portal = useQuery({ queryKey: ["portal"], queryFn: () => api.get<Portal>("/portal") });
  const usage = useQuery({ queryKey: ["usage", month], queryFn: () => api.get<{ month: Month; days: UsageDay[] }>(`/usage?month=${month}`) });
  const forecast = useQuery({ queryKey: ["forecast"], enabled: canSources, queryFn: () => api.get<Forecast>("/usage/forecast") });
  const p = portal.data, m = usage.data?.month;
  return (
    <>
      <header className="page-head"><h1>Use and service</h1></header>
      <ErrorNote error={portal.error ?? usage.error ?? forecast.error} />
      {portal.isPending && <Loading />}
      {p && <Panel title="At one glance"><dl className="details">
        <div><dt>Open cases</dt><dd>{Object.entries(p.open_cases).map(([s, n]) => `${n} ${s}`).join(", ") || "none"}</dd></div>
        <div><dt>Closed in 30 days</dt><dd>{p.closed_30_days}</dd></div>
        <div><dt>Log sources</dt><dd>{p.sources.all}{p.sources.silent > 0 && <> <Status kind="warn">{p.sources.silent} silent</Status></>}</dd></div>
      </dl></Panel>}
      <Panel title="Used in a month">
        <Field label="Month">{(id) => <input id={id} type="month" value={month} onChange={(e) => e.target.value && setMonth(e.target.value)} />}</Field>
        {m && <dl className="details">
          <div><dt>Days with figures</dt><dd>{m.days}</dd></div><div><dt>Events</dt><dd>{formatNumber(Number(m.events))}</dd></div><div><dt>Data received</dt><dd>{bytes(Number(m.raw_bytes))}</dd></div><div><dt>Data stored, at most</dt><dd>{bytes(Number(m.stored_bytes))}</dd></div>
          <div><dt>Alerts</dt><dd>{formatNumber(Number(m.alerts))}</dd></div><div><dt>Cases</dt><dd>{formatNumber(Number(m.cases))}</dd></div><div><dt>Requests to language models</dt><dd>{formatNumber(Number(m.ai_requests))}, {formatNumber(Number(m.ai_tokens))} tokens, cost {Number(m.ai_cost).toFixed(2)}</dd></div>
        </dl>}
      </Panel>
      {forecast.data && <Panel title="How long the disks last"><p>{inWords(forecast.data)}</p><p className="hint">{bytes(forecast.data.free_bytes)} of {bytes(forecast.data.total_bytes)} are free. This counts on, and knows nothing about new log sources.</p></Panel>}
      {p && <Panel title="People of the provider">
        <p>{p.oversight.needs_grant ? "Nobody of the provider can open this tenant without a grant from here." : "People of the provider can open this tenant at any time."}</p>
        {canManage && <div className="actions"><StepButton label={p.oversight.needs_grant ? "Stop asking for grants" : "Ask for a grant each time"} keys={["portal"]} work={() => api.put("/oversight/policy", { needs_grant: !p.oversight.needs_grant })} /></div>}
        <Rows head={["Who", "Why", "Until (UTC)", ""]} empty="No grant yet." rows={p.oversight.grants.map((g) => {
          const isOpen = !g.ended_at && Date.parse(g.ends_at) > now;
          return { key: g.id, cells: [g.supervisor, <>{g.reason}<span className="sub">given by {g.granted_by}</span></>, formatDateTime(g.ended_at ?? g.ends_at), isOpen && canManage ? <StepButton key="e" label="End now" keys={["portal"]} work={() => api.post(`/oversight/grants/${g.id}/end`)} /> : isOpen ? "open" : "over"] };
        })} />
        {canManage && p.oversight.needs_grant && <SpecForm submit="Give access" keys={["portal"]} initial={{ hours: 8 }} fields={[{ name: "supervisor", label: "Person of the provider", required: true, hint: "An email address" }, { name: "reason", label: "Why", required: true }, { name: "hours", label: "For hours", kind: "number", min: 1, max: 720 }]} save={(v) => api.post("/oversight/grants", v)} />}
      </Panel>}
    </>
  );
}
