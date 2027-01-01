import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { LogLink } from "../../components/security";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { counted, formatDateTime, formatNumber } from "../../format";
import { evidenceRange, type RuleInput } from "../../security";
import { useCan, useSession } from "../../session";

interface Hit { group: string; first_seen: string; last_seen: string; query: string }
interface Comparison {
  from: string; to: string; hours: number; before: number; after: number; unchanged: number; added: number; removed: number;
  added_examples: Hit[]; removed_examples: Hit[]; per_day_before: number; per_day_after: number; ms_before: number; ms_after: number;
  lost_confirmed: { alert_id: string; title: string }[];
}
interface Proposal {
  id: string; rule_id: string | null; kind: "change" | "import" | "tuning"; title: string; reason: string;
  proposed: RuleInput | null; base: RuleInput | null; comparison: Comparison | null;
  evidence: { problems?: string[]; warnings?: string[]; similar?: string[]; needs?: Record<string, string>; alerts?: { id: string; title: string }[]; other_explanations?: string[]; enough_data?: boolean; origin?: Record<string, unknown> };
  status: keyof typeof STATES; created_by: string; created_at: string; decided_by: string; decided_at: string | null; decision: string; trial_until: string | null; trial_hits: Hit[];
}
interface ImportResult { title: string; source_id: string; result: "new" | "update" | "same" | "unsupported"; problems: string[]; warnings: string[]; query: string; similar: string[] }

const STATES = {
  open: { kind: "new", label: "Waits for a review" }, trial: { kind: "warn", label: "On trial" }, approved: { kind: "good", label: "Approved" },
  rejected: { kind: "idle", label: "Rejected" }, rolled_back: { kind: "idle", label: "Taken back" },
} as const;
const KINDS = { change: "Change by a person", import: "Imported", tuning: "From harmless alerts" };
const RESULTS = {
  new: { kind: "good", label: "New" }, update: { kind: "warn", label: "Changes a rule" }, same: { kind: "idle", label: "Already here" }, unsupported: { kind: "bad", label: "Cannot be used" },
} as const;

function Hits({ title, hits }: { title: string; hits: Hit[] }) {
  if (!hits.length) return null;
  return (
    <>
      <h3>{title}</h3>
      <Rows head={["Group", "First event (UTC)", "Last event (UTC)"]} empty="" rows={hits.map((h) => ({ key: `${h.group}${h.first_seen}`, cells: [
        <LogLink key="l" query={h.query} range={evidenceRange({ start: h.first_seen, end: h.last_seen })}>{h.group || "All events"}</LogLink>, formatDateTime(h.first_seen), formatDateTime(h.last_seen),
      ] }))} />
    </>
  );
}

function Compared({ found }: { found: Comparison }) {
  return (
    <section>
      <h3>On the events of {found.hours >= 48 ? `${Math.round(found.hours / 24)} days` : `${found.hours} hours`}</h3>
      <Rows head={["", "Rule as it is", "Proposed rule"]} numeric={[1, 2]} empty="" rows={[
        { key: "m", cells: ["Matches", found.before, found.after] },
        { key: "d", cells: ["Matches in a day", found.per_day_before, found.per_day_after] },
        { key: "t", cells: ["Time to evaluate, ms", found.ms_before, found.ms_after] },
      ]} />
      <p>{formatNumber(found.unchanged)} stay, {formatNumber(found.added)} would be new, {formatNumber(found.removed)} would be gone.</p>
      {found.lost_confirmed.length > 0 && (
        <div role="alert">
          <Status kind="bad">The proposed rule misses {counted(found.lost_confirmed.length, "alert")} that people confirmed as real</Status>
          <ul>{found.lost_confirmed.map((a) => <li key={a.alert_id}><Link to={`/alerts/${a.alert_id}`}>{a.title}</Link></li>)}</ul>
        </div>
      )}
      <Hits title="Would be new" hits={found.added_examples} />
      <Hits title="Would be gone" hits={found.removed_examples} />
    </section>
  );
}

// What differs, one line for each part. The logic of a rule is an object, so its parts are compared one by one.
const parts = (rule: object | null | undefined) => Object.entries(rule ?? {}).flatMap(([k, v]) =>
  k === "logic" && v ? Object.entries(v as object) : [[k, v] as [string, unknown]]);
const changes = (p: Proposal) => {
  if (!p.base || !p.proposed) return [];
  const [before, after] = [new Map(parts(p.base)), new Map(parts(p.proposed))];
  return [...new Set([...before.keys(), ...after.keys()])]
    .map((name) => ({ name, before: JSON.stringify(before.get(name)) ?? "nothing", after: JSON.stringify(after.get(name)) ?? "nothing" }))
    .filter((c) => c.name !== "origin" && c.before !== c.after);
};

function ProposalDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const client = useQueryClient();
  const canEdit = useCan("detections:write");
  const { user } = useSession();
  const [note, setNote] = useState("");
  const [accept, setAccept] = useState(false);
  const found = useQuery({ queryKey: ["proposals", id], queryFn: () => api.get<Proposal>(`/detection-proposals/${id}`) });
  const act = useMutation({
    mutationFn: ({ what, body }: { what: string; body?: object }) => api.post(`/detection-proposals/${id}/${what}`, body),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["proposals"] });
      void client.invalidateQueries({ queryKey: ["rules"] });
    },
  });
  const p = found.data;
  const isOpen = p?.status === "open" || p?.status === "trial";
  const isOwn = p?.created_by === user.email;
  return (
    <Dialog side title={p?.title ?? "Proposal"} onClose={onClose}>
      <ErrorNote error={found.error} />
      {found.isPending && <Loading />}
      {p && (
        <>
          <p><Status kind={STATES[p.status].kind}>{STATES[p.status].label}</Status></p>
          <p>{p.reason}</p>
          <p className="hint">{KINDS[p.kind]}, by {p.created_by} on {formatDateTime(p.created_at)} UTC.{p.decided_by && ` Decided by ${p.decided_by}${p.decision && `: ${p.decision}`}`}</p>
          {p.evidence.problems?.map((text) => <p key={text}><Status kind="bad">{text}</Status></p>)}
          {!!p.evidence.warnings?.length && <><h3>To check before it is used</h3><ul>{p.evidence.warnings.map((w) => <li key={w}>{w}</li>)}</ul></>}
          {!!p.evidence.similar?.length && <p>Looks for much of the same: {p.evidence.similar.join(", ")}.</p>}
          {!!p.evidence.alerts?.length && <><h3>Alerts that people closed as harmless</h3><ul>{p.evidence.alerts.map((a) => <li key={a.id}><Link to={`/alerts/${a.id}`}>{a.title}</Link></li>)}</ul></>}
          {!!p.evidence.other_explanations?.length && <><h3>Think about this too</h3><ul>{p.evidence.other_explanations.map((t) => <li key={t}>{t}</li>)}</ul></>}
          {p.evidence.enough_data === false && <p><Status kind="warn">Only a few alerts say so</Status></p>}
          {changes(p).length > 0 && (
            <>
              <h3>What changes</h3>
              <dl className="details">{changes(p).map((c) => <div key={c.name}><dt>{c.name.replaceAll("_", " ")}</dt><dd><code>{c.before}</code> becomes <code>{c.after}</code></dd></div>)}</dl>
            </>
          )}
          {!p.base && p.proposed && <><h3>The rule</h3><pre className="wrap">{JSON.stringify(p.proposed.logic, null, 1)}</pre></>}
          {p.comparison && <Compared found={p.comparison} />}
          {p.trial_until && <p className="hint">On trial until {formatDateTime(p.trial_until)} UTC, with {counted(p.trial_hits.length, "match", "matches")} so far. No alerts are raised.</p>}
          <Hits title="Matches of the trial" hits={p.trial_hits} />
          {typeof p.evidence.origin?.text === "string" && <details className="sql"><summary>Original rule<span>{String(p.evidence.origin.author || "no author")}, {String(p.evidence.origin.license || "no license named")}</span></summary><pre className="wrap">{p.evidence.origin.text}</pre></details>}
          <ErrorNote error={act.error} />
          {canEdit && (isOpen || p.status === "approved") && (
            <>
              <Field label="Note" hint={isOpen ? "Needed for a rejection" : "Why is it taken back?"}>{(field) => <textarea id={field} rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />}</Field>
              {isOpen && !!p.comparison?.lost_confirmed.length && <label className="check"><input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} />I looked at the confirmed alerts, and the rule may miss them</label>}
              <div className="actions">
                {isOpen && p.proposed && !isOwn && <button type="button" className="primary" disabled={act.isPending} onClick={() => act.mutate({ what: "approve", body: { note, accept_lost: accept } })}>Approve and turn on</button>}
                {p.status === "open" && p.proposed && !isOwn && <button type="button" disabled={act.isPending} onClick={() => act.mutate({ what: "trial?days=7" })}>Try for 7 days without alerts</button>}
                {isOpen && p.proposed && <button type="button" disabled={act.isPending} onClick={() => act.mutate({ what: "compare?hours=720" })}>Compare on 30 days</button>}
                {isOpen && <button type="button" disabled={act.isPending || note.trim().length < 3} onClick={() => act.mutate({ what: "reject", body: { note } })}>Reject</button>}
                {p.status === "approved" && <button type="button" className="danger" disabled={act.isPending || note.trim().length < 3} onClick={() => act.mutate({ what: "roll-back", body: { note } })}>Take back</button>}
              </div>
              {isOpen && isOwn && <p className="hint">Somebody else has to approve your proposal.</p>}
            </>
          )}
        </>
      )}
    </Dialog>
  );
}

function ImportDialog({ onClose }: { onClose: () => void }) {
  const client = useQueryClient();
  const [text, setText] = useState("");
  const [name, setName] = useState("");
  const send = useMutation({
    mutationFn: (dry_run: boolean) => api.post<ImportResult[]>("/detection-proposals/sigma", { text, file_name: name, dry_run }),
    onSuccess: (_, dry) => {
      if (!dry) void client.invalidateQueries({ queryKey: ["proposals"] });
    },
  });
  const isDone = send.isSuccess && send.variables === false;
  return (
    <Dialog side title="Import Sigma rules" onClose={onClose}>
      <p className="hint">Imported rules are proposals. They run after another person has approved them. What cannot be written exactly is not imported, and the reason is shown.</p>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        send.mutate(true);
      }}>
        <Field label="File">{(id) => <input id={id} type="file" accept=".yml,.yaml" onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) void file.text().then((content) => { setText(content); setName(file.name); send.reset(); });
        }} />}</Field>
        <Field label="Or the text">{(id) => <textarea id={id} required rows={10} spellCheck={false} maxLength={200000} value={text} onChange={(e) => { setText(e.target.value); send.reset(); }} />}</Field>
        <ErrorNote error={send.error} />
        {send.data && <Rows head={["Rule", "Result"]} empty="" rows={send.data.map((r, i) => ({ key: r.source_id + i, cells: [
          <>{r.title}{r.query && <span className="sub wrap-text"><code>{r.query}</code></span>}{[...r.problems, ...r.warnings].map((w) => <span key={w} className="sub wrap-text">{w}</span>)}{r.similar.length > 0 && <span className="sub wrap-text">Similar: {r.similar.join(", ")}</span>}</>,
          <Status key="s" kind={RESULTS[r.result].kind}>{RESULTS[r.result].label}</Status>,
        ] }))} />}
        {isDone && <p role="status"><Status kind="good">Imported as proposals</Status></p>}
        <div className="actions">
          <button type="submit" disabled={send.isPending || !text.trim()}>Show what would happen</button>
          {send.isSuccess && !isDone && <button type="button" className="primary" disabled={send.isPending} onClick={() => send.mutate(false)}>Import as proposals</button>}
        </div>
      </form>
    </Dialog>
  );
}

export function Proposals() {
  const client = useQueryClient();
  const canEdit = useCan("detections:write");
  const [open, setOpen] = useState("");
  const [importing, setImporting] = useState(false);
  const list = useQuery({ queryKey: ["proposals"], queryFn: () => api.get<Proposal[]>("/detection-proposals"), refetchInterval: 60_000 });
  const suggest = useMutation({ mutationFn: () => api.post<Proposal[]>("/detection-proposals/suggest"), onSuccess: () => void client.invalidateQueries({ queryKey: ["proposals"] }) });
  return (
    <Panel title="Proposals" className="flush" actions={canEdit && <><button type="button" onClick={() => setImporting(true)}>Import Sigma rules</button><button type="button" disabled={suggest.isPending} onClick={() => suggest.mutate()}>Look at harmless alerts</button></>}>
      <p className="hint inset">A proposal changes nothing until another person has approved it. OriSOC looks at alerts that were closed as false positives every hour, and proposes narrow exceptions with an end.</p>
      <ErrorNote error={list.error ?? suggest.error} />
      {suggest.data && <p className="inset" role="status">{suggest.data.length ? counted(suggest.data.length, "new proposal") : "Nothing new to propose."}</p>}
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Rule", "Kind", "State", "Matches in a day", "By", "Made (UTC)"]} empty="No proposals." rows={list.data.map((p) => ({ key: p.id, cells: [
        <button key="t" type="button" className="link" onClick={() => setOpen(p.id)}>{p.title}</button>, KINDS[p.kind],
        p.evidence.problems?.length ? <Status key="s" kind="bad">Cannot be used</Status> : <Status key="s" kind={STATES[p.status].kind}>{STATES[p.status].label}</Status>,
        p.comparison ? `${p.comparison.per_day_before} to ${p.comparison.per_day_after}` : "", p.created_by, formatDateTime(p.created_at),
      ] }))} />}
      {open && <ProposalDialog id={open} onClose={() => setOpen("")} />}
      {importing && <ImportDialog onClose={() => setImporting(false)} />}
    </Panel>
  );
}
