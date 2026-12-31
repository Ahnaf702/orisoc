import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import { counted, formatNumber } from "../../format";
import type { Coverage as Data, CoverageState } from "../../soc";

interface Technique {
  id: string;
  name: string;
  tactics: string[];
  link: string;
  rules: { id: string; name: string; is_enabled: boolean; description: string; investigation: string }[];
}

function TechniqueDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const found = useQuery({ queryKey: ["technique", id], queryFn: () => api.get<Technique>(`/hunts/techniques/${encodeURIComponent(id)}`) });
  return (
    <Dialog side title={found.data ? `${id} ${found.data.name}` : id} onClose={onClose}>
      <ErrorNote error={found.error} />
      {found.data && (
        <>
          <p>{found.data.tactics.join(", ")}. <a href={found.data.link} target="_blank" rel="noreferrer">Read about it at MITRE</a></p>
          <h3>{counted(found.data.rules.length, "rule")}</h3>
          <TechniqueRules id={id} />
        </>
      )}
    </Dialog>
  );
}

interface RuleHealth { rule_id: string; code: string; name: string; mitre: string[]; state: CoverageState; is_tested: boolean; source_types: string[]; needs: string[]; last_run: string | null; gap: string }

const STATES: Record<CoverageState, { label: string; kind: "good" | "warn" | "bad" | "idle"; hint: string }> = {
  live: { label: "Live", kind: "good", hint: "A rule is on, runs, and gets events with the fields that it needs." },
  degraded: { label: "Weak", kind: "warn", hint: "Events arrive, but a field that the rule needs is missing or was lost." },
  failing: { label: "Not running", kind: "bad", hint: "The rule reports an error or has not run in time." },
  no_data: { label: "No logs", kind: "warn", hint: "No event of the last day can match. The source may be missing, or it was quiet." },
  off: { label: "Off", kind: "idle", hint: "Rules exist, and all are turned off." },
  none: { label: "No rule", kind: "bad", hint: "Nothing looks for this." },
};
const ORDER = Object.keys(STATES) as CoverageState[];

function TechniqueRules({ id }: { id: string }) {
  const health = useQuery({ queryKey: ["rule-health"], queryFn: () => api.get<RuleHealth[]>("/detections/health") });
  const rules = health.data?.filter((r) => r.mitre.includes(id)) ?? [];
  if (health.isPending) return <Loading />;
  return (
    <>
      <ErrorNote error={health.error} />
      <ul className="history">
        {rules.map((r) => (
          <li key={r.rule_id}>
            <strong>{r.name}</strong><Status kind={STATES[r.state].kind}>{STATES[r.state].label}</Status>
            {r.gap && <span>{r.gap}</span>}
            <span className="hint">Reads {r.needs.join(", ")}.{r.source_types.length > 0 && ` Fed by ${r.source_types.join(", ")}.`} {r.is_tested ? "Tested with the examples of the library." : "Changed or own rule, without tested examples."}</span>
          </li>
        ))}
      </ul>
    </>
  );
}

/** The techniques in rules/mitre_attack, and whether their rules can really see something now. */
export function Coverage() {
  const [open, setOpen] = useState("");
  const coverage = useQuery({ queryKey: ["coverage"], queryFn: () => api.get<Data>("/detections/coverage") });
  if (coverage.isPending) return <Loading height={400} />;
  if (coverage.isError) return <ErrorNote error={coverage.error} />;
  const { tactics, techniques } = coverage.data;
  const all = [...new Map(Object.values(techniques).flat().map((t) => [t.id, t])).values()];
  const number = (state: CoverageState) => all.filter((t) => t.state === state).length;
  return (
    <>
      <dl className="details wide" aria-label="Techniques by state">
        {ORDER.map((s) => <div key={s}><dt><Status kind={STATES[s].kind}>{STATES[s].label}</Status></dt><dd>{number(s)} of {all.length}. {STATES[s].hint}</dd></div>)}
      </dl>
      <p className="hint">
        Each technique has the state of its best rule. A rule covers some ways to use a technique, not all. This page lists the techniques that
        OriSOC knows about. MITRE describes several hundred more, and <Link to="/hunting">hunting</Link> is the way to look for those.
      </p>
      <div className="matrix">
        {Object.entries(tactics).map(([key, label]) => (
          <section key={key} aria-label={label}>
            <h3>{label}</h3>
            {(techniques[key] ?? []).map((t) => (
              <button key={t.id} type="button" title={t.gap} className={t.state === "live" ? "cell cell-2" : t.state === "none" ? "cell cell-0" : "cell cell-1"} onClick={() => setOpen(t.id)}>
                <span>{t.name}</span>
                <span className="cell-meta">{t.id}<strong>{STATES[t.state].label}{t.rules > 0 && `, ${t.rules}`}</strong></span>
              </button>
            ))}
          </section>
        ))}
      </div>
      {open && <TechniqueDialog id={open} onClose={() => setOpen("")} />}
    </>
  );
}

interface Stage { name: string; count: number; p50_ms: number | null; p95_ms: number | null; p99_ms: number | null }
const time = (ms: number | null) => (ms === null ? "" : ms < 1000 ? `${ms} ms` : `${formatNumber(Math.round(ms / 100) / 10)} s`);

/** Measured, so it includes a clock that is wrong and a source that sends late. */
export function Delay() {
  const delay = useQuery({ queryKey: ["latency"], queryFn: () => api.get<{ hours: number; stages: Stage[]; from_the_future: number; scheduled_seconds: number; urgent_seconds: number }>("/detections/latency"), refetchInterval: 60_000 });
  return (
    <Panel title="From the event to the message, last 24 hours" className="flush">
      <ErrorNote error={delay.error} />
      {delay.isPending && <Loading />}
      {delay.data && (
        <>
          <p className="hint inset">Rules run every {delay.data.scheduled_seconds} seconds, urgent ones every {delay.data.urgent_seconds}. The first line depends on the clock and on the source, so a source that sends once in five minutes shows up there.</p>
          <Rows head={["Way", "Measured", "Half are faster than", "95 of 100", "99 of 100"]} numeric={[1, 2, 3, 4]} empty="" rows={delay.data.stages.map((s) => ({ key: s.name, cells: [s.name, s.count, time(s.p50_ms), time(s.p95_ms), time(s.p99_ms)] }))} />
          {delay.data.from_the_future > 0 && <p className="inset inset-bottom"><Status kind="warn">{formatNumber(delay.data.from_the_future)} events came with a time in the future. A clock is wrong there.</Status></p>}
        </>
      )}
    </Panel>
  );
}
