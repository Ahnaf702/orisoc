import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, StepButton, useChange } from "../../components/forms";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import type { ControlOverview, ControlResult, ControlRow, ExceptionRow } from "../../console";
import { formatDateTime, formatMoment } from "../../format";
import { useCan, useSession } from "../../session";
import { ControlState, percent, proof, proofText, ScoreBar, stateLabel } from "./words";

function Detail({ row, onClose }: { row: ControlRow; onClose: () => void }) {
  const canWrite = useCan("compliance:write"), canApprove = useCan("compliance:approve");
  const { user } = useSession();
  const c = row.control;
  const results = useQuery({ queryKey: ["compliance", "results", c.id], queryFn: () => api.get<ControlResult[]>(`/compliance/controls/${c.id}/results`) });
  const [ask, setAsk] = useState<"" | "result" | "exception" | "setting">("");
  return (
    <Dialog side title={`${c.id} ${c.title}`} onClose={onClose}>
      <p><ControlState state={row.state} /> {c.critical && <Status kind="bad">critical</Status>}</p>
      {row.result && <p>{row.result.summary}</p>}
      {row.exception && <p className="note note-warn">Accepted until {formatDateTime(row.exception.until)} UTC by {row.exception.decided_by}: {row.exception.reason} The control still counts as not passed.</p>}
      {row.result && (row.result.measured.failing?.length ?? 0) > 0 && <><h3>What did not pass</h3><ul className="bullets">{row.result.measured.failing?.slice(0, 20).map((f) => <li key={f.item}>{f.item}{f.why && `: ${f.why}`}</li>)}</ul></>}
      <dl className="details">
        <div><dt>Purpose</dt><dd>{c.purpose}</dd></div><div><dt>Risk</dt><dd>{c.risk}</dd></div><div><dt>How it is tested</dt><dd>{c.test}</dd></div><div><dt>What is counted</dt><dd>{c.population}</dd></div>
        <div><dt>Target</dt><dd>{c.target === null ? "A person judges" : `${c.target}%`}</dd></div><div><dt>Measured</dt><dd>{c.check ? `each ${c.every_hours} hours by OriSOC` : "by a person"}, valid for {c.valid_days} days</dd></div><div><dt>Owner, reviewer</dt><dd>{row.owner}, {row.reviewer}</dd></div>
        {Object.entries(c.parts).map(([who, text]) => <div key={who}><dt>Part of the {who}</dt><dd>{text}</dd></div>)}
      </dl>
      {canWrite && <div className="actions">{c.check && <StepButton label="Measure it now" keys={["compliance", "findings"]} work={() => api.post(`/compliance/controls/${c.id}/measure`)} />}{!c.check && <button type="button" onClick={() => setAsk("result")}>Enter a result</button>}<button type="button" onClick={() => setAsk("exception")}>Ask for an exception</button><button type="button" onClick={() => setAsk("setting")}>Owner and target</button></div>}
      <h3>Results</h3><ErrorNote error={results.error} />{results.isPending && <Loading />}
      {results.data && <Rows head={["Measured (UTC)", "State", "What was found", "By", ""]} empty="Nobody tested it yet." rows={results.data.map((r) => ({ key: r.id, cells: [formatMoment(r.measured_at), <ControlState key="s" state={r.state} />, <span key="t" className="wrap-text">{r.summary}{r.evidence.length > 0 && <span className="sub">{proofText(r.evidence)}</span>}</span>, r.made_by,
        r.method !== "manual" ? "" : r.reviewed_by ? `reviewed by ${r.reviewed_by}` : canApprove && r.made_by !== user.email ? <StepButton key="r" label="I reviewed it" keys={["compliance"]} work={() => api.post(`/compliance/results/${r.id}/review`)} /> : "waits for a review"] }))} />}
      {ask === "result" && <FormDialog title={`Result for ${c.id}`} onClose={() => setAsk("")} submit="Enter it" keys={["compliance"]} fields={[{ name: "state", label: "Result", kind: "select", options: ["passed", "partial", "failed"] }, { name: "summary", label: "What you did and found", kind: "area", required: true }, { name: "population", label: "How many there are", kind: "number", min: 0, required: true }, { name: "passed", label: "How many passed", kind: "number", min: 0, required: true },
        { name: "start", label: "From (UTC)", kind: "time", required: true }, { name: "end", label: "To (UTC)", kind: "time", required: true }, { name: "evidence", label: "Evidence", kind: "lines", required: true, hint: "Numbers or names of documents, one on each line. Nothing secret." }]} save={(v) => api.post(`/compliance/controls/${c.id}/results`, { ...v, evidence: proof(v.evidence as string[]) })} />}
      {ask === "exception" && <FormDialog title={`Exception for ${c.id}`} onClose={() => setAsk("")} submit="Ask for it" keys={["compliance"]} fields={[{ name: "reason", label: "Why it cannot pass now", kind: "area", required: true }, { name: "risk", label: "The risk that stays", kind: "area", required: true }, { name: "compensating", label: "What is done instead", kind: "area" }, { name: "until", label: "Until (UTC)", kind: "time", required: true }]} save={(v) => api.post(`/compliance/controls/${c.id}/exceptions`, v)} />}
      {ask === "setting" && <FormDialog title={`Setting of ${c.id}`} onClose={() => setAsk("")} submit="Save" keys={["compliance"]} initial={{ owner: row.owner, reviewer: row.reviewer, target: c.target, applies: row.state !== "not_applicable" }} fields={[{ name: "owner", label: "Owner" }, { name: "reviewer", label: "Reviewer" }, { name: "target", label: "Target, %", kind: "number", min: 0, max: 100 }, { name: "applies", label: "It applies to us. Anything else needs a second person", kind: "check" }, { name: "why", label: "Why it does not apply", kind: "area" }]} save={(v) => api.put(`/compliance/controls/${c.id}/setting`, v)} />}
    </Dialog>
  );
}

export function Controls() {
  const isAdmin = useCan("users:manage"), canApprove = useCan("compliance:approve");
  const found = useQuery({ queryKey: ["compliance", "controls"], queryFn: () => api.get<ControlOverview>("/compliance/controls") });
  const [words, setWords] = useState(""), [state, setState] = useState(""), [open, setOpen] = useState("");
  const turn = useChange((on: boolean) => api.put("/compliance/measuring", { on }), ["compliance"]);
  const d = found.data;
  const rows = (d?.controls ?? []).filter((r) => (!state || r.state === state) && `${r.control.id} ${r.control.title} ${r.owner}`.toLowerCase().includes(words.toLowerCase()));
  const chosen = d?.controls.find((r) => r.control.id + r.scope === open);
  return (
    <>
      <ErrorNote error={found.error ?? turn.error} />{found.isPending && <Loading />}
      {d && <>
        <Panel title="All controls" actions={isAdmin && (d.is_on ? <ConfirmButton label="Stop measuring" confirm="Stop all measurements" onConfirm={() => turn.mutate(false)} /> : <button type="button" className="primary" onClick={() => turn.mutate(true)}>Measure by itself</button>)}>
          {!d.is_on && <p className="note note-warn">OriSOC measures nothing by itself until somebody turns it on. Old results run out and then count as too old.</p>}
          <ScoreBar score={d.score} />
          <p className="hint">{d.score.passed} of {d.score.applicable} that apply passed ({percent(d.score.passed_percent)}). {d.score.failed_critical.length > 0 && `Critical and not passed: ${d.score.failed_critical.join(", ")}.`}</p>
          {d.pending_applicability.length > 0 && <div className="note note-warn"><span>Somebody says that these do not apply:</span>{d.pending_applicability.map((c) => <span key={c} className="actions">{c}{canApprove && <><StepButton label={`${c} does not apply`} keys={["compliance"]} work={() => api.post(`/compliance/controls/${c}/setting/decision`, { approve: true })} /><StepButton label="It applies" keys={["compliance"]} work={() => api.post(`/compliance/controls/${c}/setting/decision`, { approve: false })} /></>}</span>)}</div>}
        </Panel>
        <div className="search"><input type="search" aria-label="Find a control" placeholder="Find a control" value={words} onChange={(e) => setWords(e.target.value)} /><select aria-label="State" value={state} onChange={(e) => setState(e.target.value)}><option value="">Every state</option>{(["failed", "partial", "unknown", "stale", "untested", "passed", "not_applicable"] as const).map((s) => <option key={s} value={s}>{stateLabel(s)}</option>)}</select></div>
        <Panel className="flush"><Rows head={["Control", "State", "What was found", "Valid until (UTC)", "Owner"]} empty="No control fits." rows={rows.map((r) => ({ key: r.control.id + r.scope, cells: [
          <><button type="button" className="link" onClick={() => setOpen(r.control.id + r.scope)}>{r.control.id}</button> {r.control.title}{r.scope && <span className="sub">only {r.scope}</span>}</>, <><ControlState state={r.state} />{r.exception && <span className="sub">accepted until {formatMoment(r.exception.until)}</span>}{r.control.critical && <span className="sub">critical</span>}</>,
          <span key="w" className="wrap-text">{r.result?.summary ?? ""}</span>, r.result ? formatMoment(r.result.valid_until) : "", r.owner] }))} /></Panel>
      </>}
      {chosen && <Detail row={chosen} onClose={() => setOpen("")} />}
    </>
  );
}

export function Exceptions() {
  const canApprove = useCan("compliance:approve"), canWrite = useCan("compliance:write");
  const { user } = useSession();
  const found = useQuery({ queryKey: ["compliance", "exceptions"], queryFn: () => api.get<ExceptionRow[]>("/compliance/exceptions") });
  return (
    <Panel className="flush" title="Accepted and asked exceptions"><p className="hint inset">An exception has an end. It explains a failure and never hides it.</p><ErrorNote error={found.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Control", "Why", "Risk that stays", "Until (UTC)", "State", ""]} empty="No exception." rows={found.data.map((e) => ({ key: e.id, cells: [e.control, <span key="r" className="wrap-text">{e.reason}{e.compensating && <span className="sub">Instead: {e.compensating}</span>}</span>, <span key="k" className="wrap-text">{e.risk}</span>, formatDateTime(e.until),
        e.ended_at ? "Ended" : e.is_over ? <Status key="s" kind="bad">Over</Status> : <><Status kind={e.status === "approved" ? "good" : e.status === "rejected" ? "bad" : "warn"}>{e.status}</Status><span className="sub">asked by {e.asked_by}{e.decided_by && `, decided by ${e.decided_by}`}</span></>,
        <div key="a" className="actions">{!["approved", "rejected"].includes(e.status) && canApprove && e.asked_by !== user.email && <><StepButton label="Accept" keys={["compliance"]} work={() => api.post(`/compliance/exceptions/${e.id}/decision`, { approve: true })} /><StepButton label="Refuse" keys={["compliance"]} work={() => api.post(`/compliance/exceptions/${e.id}/decision`, { approve: false })} /></>}
          {e.status === "approved" && !e.ended_at && !e.is_over && canWrite && <StepButton label="End it" keys={["compliance"]} work={() => api.post(`/compliance/exceptions/${e.id}/end`)} />}</div>] }))} />}
    </Panel>
  );
}
