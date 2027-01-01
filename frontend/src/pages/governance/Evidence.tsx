import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, StepButton, useChange, type FieldSpec } from "../../components/forms";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Loading, Panel, Status, Tabs } from "../../components/ui";
import { formatDateTime, formatNumber } from "../../format";
import type { Archive, ArchiveTarget, CustodyEntry, Hold, SigningKey, Stored } from "../../governance";
import { useCan } from "../../session";

const VIEWS = [
  { value: "holds", label: "Holds" }, { value: "custody", label: "Chain of custody" }, { value: "archives", label: "Archives and keys" }, { value: "drift", label: "Changed settings" },
] as const;
type View = (typeof VIEWS)[number]["value"];
const HOLD = { active: { kind: "good", label: "Kept" }, release_asked: { kind: "warn", label: "Release waits" }, released: { kind: "idle", label: "Released" } } as const;

function Events({ hold, onClose }: { hold: Hold; onClose: () => void }) {
  const events = useQuery({ queryKey: ["holds", hold.id, "events"], queryFn: () => api.get<Record<string, unknown>[]>(`/evidence/holds/${hold.id}/events?limit=200`) });
  return (
    <Dialog side title={hold.name} onClose={onClose}>
      <p>{hold.reason}</p>
      <p className="hint">{hold.reference}. {formatNumber(hold.events)} events from {formatDateTime(hold.from_ts)} to {formatDateTime(hold.to_ts)} UTC. The first 200 are shown.</p>
      <ErrorNote error={events.error} />
      {events.isPending && <Loading />}
      {events.data && <Rows head={["Time (UTC)", "Source", "Event"]} empty="No event matches this hold." rows={events.data.map((e, i) => ({ key: String(i), cells: [formatDateTime(String(e.timestamp ?? "")), String(e.source_name ?? ""), <span key="r" className="raw wrap-text">{String(e.raw ?? e.message ?? "")}</span>] }))} />}
    </Dialog>
  );
}

function Holds() {
  const canKeep = useCan("users:manage");
  const list = useQuery({ queryKey: ["holds"], queryFn: () => api.get<Hold[]>("/evidence/holds") });
  const [open, setOpen] = useState<Hold | null>(null);
  const [make, setMake] = useState(false);
  const [release, setRelease] = useState<Hold | null>(null);
  const verify = useChange((id: string) => api.post<{ is_intact: boolean; events: number; problems: string[] }>(`/evidence/holds/${id}/verify`), ["custody"]);
  return (
    <Panel title="Holds" className="flush" actions={canKeep && <button type="button" onClick={() => setMake(true)}>New hold</button>}>
      <p className="hint inset">What a hold names stays, also when the retention of the log is over. Two people have to agree before it is released.</p>
      <ErrorNote error={list.error ?? verify.error} />
      {verify.data && <p className="inset" role="status">{verify.data.is_intact ? <Status kind="good">All {formatNumber(verify.data.events)} events are as they were</Status> : <><Status kind="bad">Something is different</Status> {verify.data.problems.join(" ")}</>}</p>}
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Name", "Why", "Events", "State", ""]} numeric={[2]} empty="No hold yet." rows={list.data.map((h) => ({ key: h.id, cells: [
        <><button type="button" className="link" onClick={() => setOpen(h)}>{h.name}</button><span className="sub">{h.reference}</span></>, <>{h.reason}<span className="sub"><code>{h.query || "everything"}</code></span></>, formatNumber(h.events),
        <><Status kind={HOLD[h.status].kind}>{HOLD[h.status].label}</Status>{h.release_by && <span className="sub">{h.release_by}: {h.release_why}</span>}{h.problem && <span className="sub"><Status kind="bad">{h.problem}</Status></span>}</>,
        h.status !== "released" && <div key="a" className="actions">
          <button type="button" disabled={verify.isPending} onClick={() => verify.mutate(h.id)}>Check</button>
          {canKeep && h.status === "active" && <button type="button" onClick={() => setRelease(h)}>Release</button>}
          {canKeep && h.status === "release_asked" && <><StepButton primary label="Agree" keys={["holds", "custody"]} work={() => api.post(`/evidence/holds/${h.id}/release/decision`, { approve: true })} /><StepButton label="Keep it" keys={["holds", "custody"]} work={() => api.post(`/evidence/holds/${h.id}/release/decision`, { approve: false })} /></>}
        </div>,
      ] }))} />}
      {open && <Events hold={open} onClose={() => setOpen(null)} />}
      {make && <FormDialog title="New hold" onClose={() => setMake(false)} submit="Keep these events" keys={["holds", "custody"]}
        fields={[{ name: "name", label: "Name", required: true }, { name: "reference", label: "Order or file number", required: true }, { name: "reason", label: "Why", kind: "area", required: true }, { name: "query", label: "Search", hint: "As on the Logs page. Empty means every event of the period." }, { name: "start", label: "From (UTC)", kind: "time", required: true }, { name: "end", label: "To (UTC)", kind: "time", required: true }]}
        save={(v) => api.post("/evidence/holds", v)} />}
      {release && <FormDialog title={`Release ${release.name}`} onClose={() => setRelease(null)} submit="Ask for the release" keys={["holds", "custody"]} fields={[{ name: "why", label: "Why it is not needed any more", kind: "area", required: true }]} save={(v) => api.post(`/evidence/holds/${release.id}/release`, v)} />}
    </Panel>
  );
}

function CustodyLog() {
  const log = useQuery({ queryKey: ["custody"], queryFn: () => api.get<{ is_intact: boolean; entries: number; broken_at: number | null; log: CustodyEntry[] }>("/evidence/custody") });
  return (
    <Panel title="Chain of custody" className="flush">
      <p className="hint inset">Each step carries the sum of the step before it, so a changed or removed step is found.</p>
      <ErrorNote error={log.error} />
      {log.isPending && <Loading />}
      {log.data && <>
        <p className="inset">{log.data.is_intact ? <Status kind="good">All {log.data.entries} steps fit together</Status> : <Status kind="bad">The chain breaks at step {log.data.broken_at}</Status>}</p>
        <Rows head={["Time (UTC)", "About", "Step", "Who", "Sum"]} empty="No step yet." rows={log.data.log.map((e) => ({ key: String(e.id), cells: [formatDateTime(e.ts), e.subject, e.step, e.actor, <code key="h">{e.hash.slice(0, 16)}</code>] }))} />
      </>}
    </Panel>
  );
}

const TARGET: FieldSpec[] = [
  { name: "name", label: "Name", required: true },
  { name: "kind", label: "Storage", kind: "select", options: [{ value: "s3", label: "Object storage (S3 protocol)" }, { value: "webhdfs", label: "HDFS (WebHDFS)" }] },
  { name: "is_enabled", label: "Send files to it", kind: "check", hint: "Off until you turn it on. Packages can contain personal data." },
  { name: "endpoint", label: "Address", required: true }, { name: "bucket", label: "Bucket" }, { name: "region", label: "Region" }, { name: "folder", label: "Folder" },
  { name: "username", label: "Access key or user name" }, { name: "credential", label: "Credential", hint: "The name of a credential from Integrations" },
  { name: "keep_days", label: "Locked for days", kind: "number", min: 0, hint: "The storage itself refuses to delete it in this time. 0: without a lock." },
  { name: "mode", label: "Kind of lock", kind: "select", options: ["COMPLIANCE", "GOVERNANCE"] },
];

function Archives() {
  const isPlatform = useCan("tenants:manage");
  const canKeep = useCan("users:manage");
  const found = useQuery({ queryKey: ["archives"], queryFn: () => api.get<{ targets: Stored<ArchiveTarget>[]; archives: Archive[] }>("/evidence/archives") });
  const keys = useQuery({ queryKey: ["signing-keys"], queryFn: () => api.get<SigningKey[]>("/evidence/keys") });
  const [edit, setEdit] = useState<Stored<ArchiveTarget> | "new" | null>(null);
  return (
    <>
      <Panel title="Storage for archives" className="flush" actions={isPlatform && <button type="button" onClick={() => setEdit("new")}>Add storage</button>}>
        <ErrorNote error={found.error} />
        {found.data && <Rows head={["Name", "Address", "Lock", "State"]} empty="No storage yet. Packages can still be downloaded." rows={found.data.targets.map((t) => ({ key: t.id, cells: [
          isPlatform ? <button key="n" type="button" className="link" onClick={() => setEdit(t)}>{t.name}</button> : t.name, t.data.endpoint, t.data.keep_days ? `${t.data.keep_days} days` : "none", t.data.is_enabled ? <Status kind="good">On</Status> : <Status kind="idle">Off</Status>,
        ] }))} />}
      </Panel>
      <Panel title="Archived packages" className="flush">
        {found.data && <Rows head={["Package", "Stored (UTC)", "Kept until", "Last check", ""]} empty="No package yet. Archive one from the page of a case." rows={found.data.archives.map((a) => ({ key: a.id, cells: [
          <>{a.object}<span className="sub"><code>{a.sha256.slice(0, 16)}</code></span></>, formatDateTime(a.created_at), a.keep_until ? <>{formatDateTime(a.keep_until)}<span className="sub">{a.is_locked ? "Locked by the storage" : "No lock confirmed"}</span></> : "no limit", a.verified_at ? `${formatDateTime(a.verified_at)}: ${a.verdict}` : "not yet",
          <StepButton key="v" label="Check" keys={["archives", "custody"]} work={() => api.post(`/evidence/archives/${a.id}/verify`)} />,
        ] }))} />}
      </Panel>
      <Panel title="Keys for signatures" className="flush" actions={canKeep && <StepButton label="Use a new key" keys={["signing-keys"]} work={() => api.post("/evidence/keys")} />}>
        <p className="hint inset">Every package carries a signature. Give these public keys to whoever checks it, on another way than the package itself. Old keys stay, so older packages can still be checked.</p>
        <ErrorNote error={keys.error} />
        {keys.data && <Rows head={["Key", "Public part", "Since (UTC)", "State"]} empty="The first signature makes a key." rows={keys.data.map((k) => ({ key: k.id, cells: [k.id, <code key="p" className="raw">{k.public_key}</code>, formatDateTime(k.created_at), k.retired_at ? <Status kind="idle">Retired</Status> : <Status kind="good">In use</Status>] }))} />}
      </Panel>
      {edit && <FormDialog title={edit === "new" ? "New storage" : edit.name} onClose={() => setEdit(null)} submit="Save" keys={["archives"]} fields={TARGET}
        initial={edit === "new" ? { region: "us-east-1", folder: "orisoc", keep_days: 365 } : { name: edit.name, ...edit.data }}
        save={(v) => (edit === "new" ? api.post("/evidence/archives/targets", v) : api.put(`/evidence/archives/targets/${edit.id}`, v))} />}
    </>
  );
}

interface DriftState { version?: string; baseline: { taken_at: string; by: string; note: string } | null; differences: { part: string; item: string; change: string }[] }

function Drift() {
  const canKeep = useCan("users:manage");
  const state = useQuery({ queryKey: ["drift"], queryFn: () => api.get<DriftState>("/evidence/drift") });
  const [accept, setAccept] = useState(false);
  return (
    <Panel title="Settings that changed" className="flush" actions={canKeep && <button type="button" onClick={() => setAccept(true)}>Accept the settings as they are</button>}>
      <p className="hint inset">Compared with the settings that somebody looked at and accepted: rules, roles, policies, log sources and retention.{state.data?.version && ` This is OriSOC ${state.data.version}.`}</p>
      <ErrorNote error={state.error} />
      {state.isPending && <Loading />}
      {state.data?.baseline && <p className="inset">Accepted by {state.data.baseline.by} on {formatDateTime(state.data.baseline.taken_at)} UTC: {state.data.baseline.note}</p>}
      {state.data && !state.data.baseline && <p className="empty">Nobody has accepted the settings yet. Look at them once, then accept them, and OriSOC shows every later change here.</p>}
      {state.data?.baseline && <Rows head={["Part", "What", "Change"]} empty="Nothing changed since then." rows={state.data.differences.map((d) => ({ key: d.part + d.item, cells: [d.part.replaceAll("_", " "), d.item, d.change] }))} />}
      {accept && <FormDialog title="Accept these settings" onClose={() => setAccept(false)} submit="Accept" keys={["drift"]} fields={[{ name: "note", label: "What you looked at", kind: "area", required: true }]} save={(v) => api.post("/evidence/drift/baseline", v)} />}
    </Panel>
  );
}

export default function Evidence() {
  const [view, setView] = useState<View>("holds");
  const Shown = { holds: Holds, custody: CustodyLog, archives: Archives, drift: Drift }[view];
  return (
    <>
      <header className="page-head"><h1>Evidence</h1><Tabs label="View" value={view} options={[...VIEWS]} onChange={setView} /></header>
      <Shown />
    </>
  );
}
