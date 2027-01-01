import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../api";
import { FormDialog, useChange } from "../components/forms";
import { Rows } from "../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../components/ui";
import type { OnboardingData, OnboardingResult } from "../console";
import type { Stored } from "../governance";
import { formatMoment, formatNumber } from "../format";
import type { ParserInfo } from "../security";
import { useCan } from "../session";

const STATE: Record<string, { kind: "good" | "warn" | "idle" | "new"; label: string }> = { draft: { kind: "new", label: "Needs a sample" }, checked: { kind: "warn", label: "Checked, not in use" }, in_use: { kind: "good", label: "In use" }, taken_back: { kind: "idle", label: "Taken back" } };
const FILL = ["filled", "missing", "unknown", "redacted", "invalid"] as const;
const FILL_WORDS = { filled: "Has a value", missing: "Missing", unknown: "Sent as unknown", redacted: "Hidden by the sender", invalid: "Not valid" };
type Item = Stored<OnboardingData>;

/** What came out of a sample. The four ways to have no value stay apart. */
export function SampleResult({ result }: { result: OnboardingResult }) {
  const fields = Object.entries(result.fields);
  return (
    <div className="stack">
      <p>{result.is_ready ? <Status kind="good">Everything that you expect is there</Status> : <Status kind="warn">Something is missing</Status>} {formatNumber(result.read)} of {formatNumber(result.records)} records could be read. {Object.entries(result.formats).map(([f, n]) => `${n} ${f}`).join(", ")}.</p>
      {result.problems.length > 0 && <ul className="bullets">{result.problems.map((p) => <li key={p}>{p}</li>)}</ul>}
      <Rows label="Fields of the sample" head={["Field", ...FILL.map((f) => FILL_WORDS[f])]} numeric={[1, 2, 3, 4, 5]} empty="No field." rows={fields.map(([name, counts]) => ({ key: name, cells: [<code key="n">{name}</code>, ...FILL.map((f) => counts[f] ?? 0)] }))} />
      <p className="hint">{formatNumber(result.detections.work_count)} rules can work with these fields. {formatNumber(result.detections.lack_count)} rules read this source but lack a field.</p>
      {result.detections.lack_fields.length > 0 && (
        <details>
          <summary>Rules that lack a field</summary>
          <ul className="plain">{result.detections.lack_fields.map((f) => <li key={f.rule}><code>{f.rule}</code> {f.name}: no {f.missing.join(", ")}</li>)}</ul>
        </details>
      )}
    </div>
  );
}

function Source({ item, parsers, onClose }: { item: Item; parsers: string[]; onClose: () => void }) {
  const canWrite = useCan("sources:write");
  const watched = useQuery({ queryKey: ["onboarding", item.id], refetchInterval: 15_000, queryFn: () => api.get<{ record: Item; events: number; unread?: number; problems: string[] }>(`/onboarding/${item.id}`) });
  const r = watched.data?.record ?? item;
  const [text, setText] = useState(""), [parser, setParser] = useState(item.data.settings.parser), [zone, setZone] = useState(item.data.settings.timezone || "UTC"), [expected, setExpected] = useState((item.data.expected.length ? item.data.expected : ["timestamp", "host"]).join(", "));
  const [accepted, setAccepted] = useState(""), [key, setKey] = useState(""), [back, setBack] = useState(false);
  const check = useChange(() => api.post(`/onboarding/${item.id}/check`, { text, parser, timezone: zone, expected: expected.split(",").map((f) => f.trim()).filter(Boolean) }), ["onboarding"]);
  const promote = useChange(() => api.post<{ record: Item; key: string }>(`/onboarding/${item.id}/promote`, { accepted }), ["onboarding", "sources"], (v) => setKey(v.key));
  const result = r.data.result && "records" in r.data.result ? r.data.result : null;
  return (
    <Dialog side title={r.name} onClose={onClose}>
      <p><Status kind={STATE[r.status]?.kind ?? "idle"}>{STATE[r.status]?.label ?? r.status}</Status></p>
      <ErrorNote error={watched.error ?? check.error ?? promote.error} />
      {key && <div className="note note-warn"><span>The key of this source is shown only now: <code className="wrap-text">{key}</code></span></div>}
      {r.status === "in_use" && watched.data && <section><h3>Since it is in use</h3><p>{formatNumber(watched.data.events)} events, {formatNumber(watched.data.unread ?? 0)} that cannot be read.</p>{watched.data.problems.length > 0 && <ul className="bullets">{watched.data.problems.map((p) => <li key={p}>{p}</li>)}</ul>}{canWrite && <div className="actions"><button type="button" className="danger" onClick={() => setBack(true)}>Take it back</button></div>}</section>}
      {canWrite && ["draft", "checked"].includes(r.status) && <form onSubmit={(e) => {
        e.preventDefault();
        check.mutate(undefined);
      }}>
        <h3>1. A sample</h3><p className="hint">Nothing of the sample is kept, and nothing of it reaches the logs or the rules. Remove passwords and customer data anyway.</p>
        <Field label="Records">{(id) => <textarea id={id} className="code" required rows={7} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
        <div className="form-row"><Field label="Read as">{(id) => <select id={id} value={parser} onChange={(e) => setParser(e.target.value)}>{[...new Set(["auto", parser, ...parsers])].map((p) => <option key={p}>{p}</option>)}</select>}</Field><Field label="Time zone of records without one">{(id) => <input id={id} value={zone} onChange={(e) => setZone(e.target.value)} />}</Field></div>
        <Field label="Fields that each record should have" hint="With commas">{(id) => <input id={id} value={expected} onChange={(e) => setExpected(e.target.value)} />}</Field>
        <div className="actions"><button type="submit" disabled={check.isPending}>Look at the sample</button></div>
      </form>}
      {result && <><h3>2. What comes out of it</h3><SampleResult result={result} /></>}
      {canWrite && r.status === "checked" && <><h3>3. Use it</h3>{!result?.is_ready && <Field label="Why it may go on although something is missing">{(id) => <input id={id} value={accepted} onChange={(e) => setAccepted(e.target.value)} />}</Field>}
        <div className="actions"><button type="button" className="primary" disabled={promote.isPending || (!result?.is_ready && accepted.length < 5)} onClick={() => promote.mutate(undefined)}>Put it into use</button></div></>}
      {back && <FormDialog title="Take it back" onClose={() => setBack(false)} submit="Take it back" keys={["onboarding", "sources"]} fields={[{ name: "why", label: "Why", required: true, hint: "A new source is turned off. A source that was there before gets its old settings back. Events that came in stay." }]} save={(v) => api.post(`/onboarding/${item.id}/roll-back`, v)} />}
    </Dialog>
  );
}

export default function Onboarding() {
  const canWrite = useCan("sources:write");
  const found = useQuery({ queryKey: ["onboarding"], queryFn: () => api.get<{ items: Item[] }>("/onboarding") });
  const parsers = useQuery({ queryKey: ["parsers"], queryFn: () => api.get<ParserInfo[] | { parsers: ParserInfo[] }>("/parsers") });
  const names = (Array.isArray(parsers.data) ? parsers.data : parsers.data?.parsers ?? []).map((p) => p.name);
  const [open, setOpen] = useState<Item | null>(null), [isNew, setNew] = useState(false);
  return (
    <>
      <header className="page-head"><h1>New sources</h1>{canWrite && <div className="actions"><button type="button" className="primary" onClick={() => setNew(true)}>Connect a source</button></div>}</header>
      <p className="hint">A source is checked with a sample before it is used: can it be read, is the time right, which fields are missing, and which rules can work with it. Then it can be taken back.</p>
      <ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.data && <Panel className="flush"><Rows head={["Source", "Read as", "State", "Changed (UTC)"]} empty="No source is on its way." rows={found.data.items.map((i) => ({ key: i.id, cells: [<button key="b" type="button" className="link" onClick={() => setOpen(i)}>{i.name}</button>, i.data.settings.parser, <Status key="s" kind={STATE[i.status]?.kind ?? "idle"}>{STATE[i.status]?.label ?? i.status}</Status>, formatMoment(i.updated_at)] }))} /></Panel>}
      {open && <Source item={open} parsers={names} onClose={() => setOpen(null)} />}
      {isNew && <FormDialog title="Connect a source" onClose={() => setNew(false)} submit="Begin" keys={["onboarding"]} initial={{ transport: "http", parser: "auto", timezone: "UTC", retention_days: 90 }} fields={[{ name: "name", label: "Name", required: true }, { name: "transport", label: "It comes by", kind: "select", options: ["http", "syslog"] }, { name: "parser", label: "Read as", kind: "select", options: ["auto", ...names.filter((n) => n !== "auto")] }, { name: "senders", label: "Addresses of the senders", kind: "lines", hint: "For syslog" }, { name: "timezone", label: "Time zone of records without one" }, { name: "retention_days", label: "Days to keep", kind: "number", min: 1 }]} save={(v) => api.post("/onboarding", { settings: v })} />}
    </>
  );
}
