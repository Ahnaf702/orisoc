import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { api } from "../../api";
import { FormDialog, StepButton, useChange } from "../../components/forms";
import { ConfirmButton, DownloadButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import type { ReportLink, ReportRun, Snapshot } from "../../console";
import { formatDateTime } from "../../format";
import { useCan, useSession } from "../../session";
import { RUN } from "./Reporting";
import { SnapshotView } from "./SnapshotView";

const FORMS = ["pdf", "docx", "xlsx", "csv", "html", "json", "zip"];

function Links({ run, onClose }: { run: ReportRun; onClose: () => void }) {
  const found = useQuery({ queryKey: ["reporting", "links", run.id], queryFn: () => api.get<ReportLink[]>(`/reporting/runs/${run.id}/links`) });
  const revoke = useChange((id: string) => api.delete(`/reporting/links/${id}`), ["reporting"]);
  const [asks, setAsks] = useState(false);
  return (
    <Dialog side title="Links to this report" onClose={onClose}>
      <p className="hint">A link works for one person who signs in, for a time and a number of uses. Its use is written down.</p>
      <ErrorNote error={found.error ?? revoke.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["For", "Ends (UTC)", "Used", ""]} empty="No link yet." rows={found.data.map((l) => ({ key: l.id, cells: [`${l.recipient} (${l.form})`, formatDateTime(l.expires_at), `${l.uses} of ${l.max_uses}`, l.revoked_at ? "taken back" : <ConfirmButton key="r" label="Take back" confirm="Take this link back" onConfirm={() => revoke.mutate(l.id)} />] }))} />}
      <div className="actions"><button type="button" className="primary" onClick={() => setAsks(true)}>New link</button></div>
      {asks && <FormDialog title="New link" onClose={() => setAsks(false)} submit="Make the link" keys={["reporting"]} initial={{ hours: 72, max_uses: 5, form: "pdf" }} fields={[{ name: "recipient", label: "For", required: true, hint: "The address of an account" }, { name: "form", label: "Format", kind: "select", options: FORMS }, { name: "hours", label: "Hours", kind: "number", min: 1, max: 720 }, { name: "max_uses", label: "Uses", kind: "number", min: 1, max: 100 },
        { name: "release", label: "Release it to somebody who lacks the rights for its data", kind: "check" }, { name: "why", label: "Why it is released", kind: "area" }]} save={(v) => api.post(`/reporting/runs/${run.id}/links`, v)} />}
    </Dialog>
  );
}

function Words({ run, onClose }: { run: ReportRun; onClose: () => void }) {
  const [sentences, setSentences] = useState(run.narrative?.sentences ?? []);
  const save = useChange(() => api.put(`/reporting/runs/${run.id}/narrative`, { sentences }), ["reporting"], onClose);
  const set = (at: number, change: Partial<(typeof sentences)[number]>) => setSentences(sentences.map((s, i) => (i === at ? { ...s, ...change } : s)));
  return (
    <Dialog side title="Sentences at the start" onClose={onClose}>
      <p className="hint">Each number has to be in the part that the sentence names, such as P2. A sentence that does not fit is refused.</p>
      {sentences.map((s, i) => <fieldset key={i}><legend>Sentence {i + 1}</legend>
        <Field label="Text">{(id) => <textarea id={id} className="text" rows={2} value={s.text} onChange={(e) => set(i, { text: e.target.value })} />}</Field>
        <Field label="Parts">{(id) => <input id={id} value={s.cites.join(", ")} onChange={(e) => set(i, { cites: e.target.value.split(",").map((c) => c.trim()).filter(Boolean) })} />}</Field>
        <button type="button" className="link" onClick={() => setSentences(sentences.filter((_, j) => j !== i))}>Remove</button></fieldset>)}
      <ErrorNote error={save.error} />
      <div className="actions"><button type="button" onClick={() => setSentences([...sentences, { text: "", cites: ["P1"] }])}>Add a sentence</button><button type="button" className="primary" disabled={save.isPending} onClick={() => save.mutate(undefined)}>Save</button></div>
    </Dialog>
  );
}

export default function ReportPage() {
  const { id = "" } = useParams();
  const go = useNavigate();
  const { user } = useSession();
  const canApprove = useCan("reports:approve"), canShare = useCan("reports:share"), canWrite = useCan("reports:author"), canPlan = useCan("reports:write"), canMake = useCan("exports:read");
  const row = useQuery({ queryKey: ["reporting", "run", id], refetchInterval: (q) => (["queued", "running"].includes(q.state.data?.status ?? "") ? 2000 : false), queryFn: () => api.get<ReportRun>(`/reporting/runs/${id}`) });
  const isReady = Boolean(row.data?.sha256);
  const found = useQuery({ queryKey: ["reporting", "content", id, row.data?.status], enabled: isReady, queryFn: () => api.get<{ snapshot: Snapshot; is_intact: boolean }>(`/reporting/runs/${id}/content`) });
  const [open, setOpen] = useState<"" | "links" | "words" | "correct" | "access">("");
  const [language, setLanguage] = useState("");
  const remove = useChange(() => api.delete(`/reporting/runs/${id}`), ["reporting"], () => void go("/reporting"));
  const access = useQuery({ queryKey: ["reporting", "access", id], enabled: open === "access", queryFn: () => api.get<{ ts: string; actor: string; what: string; form: string }[]>(`/reporting/runs/${id}/access`) });
  const r = row.data;
  if (row.isPending) return <Loading height={300} />;
  if (!r) return <><ErrorNote error={row.error} /><p><Link to="/reporting">All reports</Link></p></>;
  const spoken = language || r.language;
  const waits = r.status === "draft" || r.status === "reviewed";
  return (
    <>
      <header className="page-head"><div><h1>{spoken === "bn" && found.data?.snapshot.title_bn ? found.data.snapshot.title_bn : r.title}</h1><p className="hint">Made by {r.made_by}, {formatDateTime(r.made_at)} UTC{r.revision > 1 && `, revision ${r.revision}: ${r.why}`}</p></div>
        <div className="actions no-print"><Link className="button" to="/reporting">All reports</Link>{canShare && isReady && <button type="button" onClick={() => setOpen("links")}>Links</button>}{canPlan && <button type="button" onClick={() => setOpen("access")}>Who opened it</button>}</div></header>
      <Panel>
        <p><Status kind={RUN[r.status].kind}>{RUN[r.status].label}</Status> {r.problem}</p>
        {r.reviewed_by && <p className="hint">Reviewed by {r.reviewed_by}{r.approved_by && `, approved by ${r.approved_by} at ${formatDateTime(r.approved_at ?? "")} UTC`}.</p>}
        {r.sha256 && <p className="hint">Sum of the snapshot: <code>{r.sha256}</code> {found.data && (found.data.is_intact ? <Status kind="good">fits</Status> : <Status kind="bad">the stored snapshot was changed</Status>)}</p>}
        {waits && r.made_by === user.email && <p className="hint">Somebody else reviews and approves it.</p>}
        <div className="actions no-print">
          {["queued", "running"].includes(r.status) && canMake && <StepButton label="Stop it" keys={["reporting"]} work={() => api.post(`/reporting/runs/${id}/cancel`)} />}
          {r.status === "draft" && canApprove && r.made_by !== user.email && <StepButton label="I reviewed it" keys={["reporting"]} work={() => api.post(`/reporting/runs/${id}/review`)} />}
          {r.status === "reviewed" && canApprove && r.made_by !== user.email && <StepButton primary label="Approve it as final" keys={["reporting"]} work={() => api.post(`/reporting/runs/${id}/approve`)} />}
          {r.status === "draft" && canWrite && <button type="button" onClick={() => setOpen("words")}>Change the sentences</button>}
          {["reviewed", "final"].includes(r.status) && canMake && <button type="button" onClick={() => setOpen("correct")}>Correct it</button>}
          {canPlan && !["final", "superseded"].includes(r.status) && <ConfirmButton label="Delete" confirm="Delete this report" onConfirm={() => remove.mutate(undefined)} />}
        </div>
        <ErrorNote error={remove.error} />
        {isReady && <div className="actions no-print"><select aria-label="Language of the file" value={spoken} onChange={(e) => setLanguage(e.target.value)}><option value="en">English</option><option value="bn">বাংলা (Bengali)</option></select>
          {FORMS.map((f) => <DownloadButton key={f} path={`/reporting/runs/${id}/file.${f}?language=${spoken}`} name={`${r.template}-${r.to_ts.slice(0, 10)}.${f}`}>{f === "zip" ? "All with proof (zip)" : f}</DownloadButton>)}</div>}
      </Panel>
      {["queued", "running"].includes(r.status) && <Loading />}
      {r.narrative && r.narrative.sentences.length > 0 && <Panel title="In short">
        <ul className="bullets" lang={r.language}>{r.narrative.sentences.map((s, i) => <li key={i}>{s.text}{s.cites.map((c) => <a key={c} className="ref" href={`#${c}`}>{c}</a>)}</li>)}</ul>
        <p className="hint">{r.narrative.model ? `Written by the language model ${r.narrative.model}, and each number was checked.` : "Written by fixed rules, without a language model."} {r.narrative.rejected.length > 0 && `${r.narrative.rejected.length} sentences did not fit the figures and were left out.`} {r.narrative.note}</p>
      </Panel>}
      <ErrorNote error={found.error} />
      {found.data && <SnapshotView snapshot={found.data.snapshot} bengali={spoken === "bn"} />}
      {open === "links" && <Links run={r} onClose={() => setOpen("")} />}
      {open === "words" && <Words run={r} onClose={() => setOpen("")} />}
      {open === "correct" && <FormDialog title="Correct this report" onClose={() => setOpen("")} submit="Make a corrected one" keys={["reporting"]} fields={[{ name: "why", label: "What was wrong", kind: "area", required: true }, { name: "remarks", label: "Remarks", kind: "area" }, { name: "read_again", label: "Count again with the data of now. Otherwise the figures stay as they are.", kind: "check" }]}
        save={async (v) => {
          const made = await api.post<ReportRun>(`/reporting/runs/${id}/correct`, v);
          void go(`/reporting/${made.id}`);
        }} />}
      {open === "access" && <Dialog side title="Who opened it" onClose={() => setOpen("")}><ErrorNote error={access.error} />{access.data && <Rows head={["When (UTC)", "Who", "What"]} empty="Nobody." rows={access.data.map((a, i) => ({ key: String(i), cells: [formatDateTime(a.ts), a.actor, `${a.what} ${a.form}`] }))} />}</Dialog>}
    </>
  );
}
