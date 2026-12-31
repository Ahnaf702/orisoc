import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "../api";
import { ConfirmButton, Rows } from "../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../components/ui";
import { formatDateTime, formatNumber } from "../format";
import { useCan } from "../session";

type Topic = "alert" | "report" | "case" | "source" | "platform";
interface Channel { id: string; name: string; kind: "email" | "webhook"; recipients: string[]; credential: string; is_enabled: boolean }
interface Route { id: string; topic: Topic; min_severity: string; owner: string; after_minutes: number; channel: string; channel_id: string }
interface Silence { id: string; topic: string; matching: string; reason: string; starts_at: string; ends_at: string; created_by: string }
interface Settings { channels: Channel[]; routes: Route[]; silences: Silence[]; has_mail: boolean; server_webhook: boolean; figures: { waiting: number; failed: number } }
interface Message { id: string; created_at: string; topic: Topic; channel: string; severity: string; subject: string; status: keyof typeof STATES; attempts: number; next_try: string; accepted_at: string | null; problem: string }
interface Run { id: string; sent_at: string; stored_at: string | null; found_at: string | null; told_at: string | null; problem: string }

const TOPICS: Record<Topic, string> = { alert: "Security alerts", report: "Reports", case: "Cases", source: "Log sources", platform: "This platform" };
const SEVERITIES = ["informational", "low", "medium", "high", "critical"];
const STATES = {
  queued: { kind: "warn", label: "Waits" }, sending: { kind: "warn", label: "Is sent" }, accepted: { kind: "good", label: "Accepted" },
  failed: { kind: "bad", label: "Failed" }, unknown: { kind: "bad", label: "Unclear" }, silenced: { kind: "idle", label: "Maintenance" },
} as const;

const useReload = () => {
  const client = useQueryClient();
  return () => void client.invalidateQueries({ queryKey: ["messages"] });
};

function ChannelDialog({ channel, hasMail, onClose }: { channel: Channel | null; hasMail: boolean; onClose: () => void }) {
  const reload = useReload();
  const [form, setForm] = useState({ name: channel?.name ?? "", kind: channel?.kind ?? (hasMail ? "email" : "webhook"), recipients: channel?.recipients.join("\n") ?? "", credential: channel?.credential ?? "", is_enabled: channel?.is_enabled ?? true });
  const credentials = useQuery({ queryKey: ["credentials"], queryFn: () => api.get<{ name: string }[]>("/credentials") });
  const save = useMutation({
    mutationFn: () => {
      const body = { ...form, recipients: form.kind === "email" ? form.recipients.split(/[\s,;]+/).filter(Boolean) : [], credential: form.kind === "webhook" ? form.credential : "" };
      return channel ? api.put(`/messages/channels/${channel.id}`, body) : api.post("/messages/channels", body);
    },
    onSuccess: () => {
      reload();
      onClose();
    },
  });
  return (
    <Dialog title={channel ? `Change ${channel.name}` : "New channel"} onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}>
        <Field label="Name">{(id) => <input id={id} required maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
        <Field label="Way">{(id) => <select id={id} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as Channel["kind"] })}><option value="email">Mail</option><option value="webhook">Webhook, such as a chat</option></select>}</Field>
        {form.kind === "email" && !hasMail && <p className="hint">This server has no mail server yet. Set SMTP_HOST and SMTP_FROM in its settings first.</p>}
        {form.kind === "email"
          ? <Field label="Recipients" hint="One on each line. Everybody gets every message of this channel.">{(id) => <textarea id={id} required rows={4} value={form.recipients} onChange={(e) => setForm({ ...form, recipients: e.target.value })} />}</Field>
          : <Field label="Credential with the address" hint="The address often holds a secret, so it is stored encrypted under Integrations, Credentials.">{(id) => <select id={id} required value={form.credential} onChange={(e) => setForm({ ...form, credential: e.target.value })}><option value="">Choose one</option>{credentials.data?.map((c) => <option key={c.name}>{c.name}</option>)}</select>}</Field>}
        <label className="check"><input type="checkbox" checked={form.is_enabled} onChange={(e) => setForm({ ...form, is_enabled: e.target.checked })} />On</label>
        <ErrorNote error={save.error} />
        <div className="actions"><button type="submit" className="primary" disabled={save.isPending}>Save channel</button></div>
      </form>
    </Dialog>
  );
}

function Channels({ settings, canEdit }: { settings: Settings; canEdit: boolean }) {
  const reload = useReload();
  const [open, setOpen] = useState<Channel | "new" | null>(null);
  const [route, setRoute] = useState({ topic: "alert" as Topic, min_severity: "high", owner: "", after_minutes: 0, channel_id: "" });
  const test = useMutation({ mutationFn: (id: string) => api.post<Message>(`/messages/channels/${id}/test`), onSettled: reload });
  const remove = useMutation({ mutationFn: (path: string) => api.delete(path), onSuccess: reload });
  const add = useMutation({ mutationFn: () => api.post("/messages/routes", route), onSuccess: reload });
  return (
    <>
      <Panel title="Channels" className="flush" actions={canEdit && <button type="button" onClick={() => setOpen("new")}>Add channel</button>}>
        <ErrorNote error={test.error ?? remove.error} />
        <Rows head={["Name", "Way", "To", "State", ""]} empty="No channel yet. Nobody gets a message." rows={settings.channels.map((c) => ({ key: c.id, cells: [
          canEdit ? <button key="n" type="button" className="link" onClick={() => setOpen(c)}>{c.name}</button> : c.name,
          c.kind === "email" ? "Mail" : "Webhook", c.kind === "email" ? c.recipients.join(", ") : c.credential,
          c.is_enabled ? <Status key="s" kind="good">On</Status> : <Status key="s" kind="idle">Off</Status>,
          canEdit && <span key="a" className="actions"><button type="button" className="link" disabled={test.isPending} onClick={() => test.mutate(c.id)}>Send test</button><ConfirmButton label="Delete" confirm="Delete with its routes" busy={remove.isPending} onConfirm={() => remove.mutate(`/messages/channels/${c.id}`)} /></span>,
        ] }))} />
        {test.data && <p className="inset inset-bottom" role="status"><Status kind={STATES[test.data.status].kind}>{test.data.channel}: {test.data.status === "accepted" ? "The receiver took the test message." : test.data.problem}</Status></p>}
        {settings.server_webhook && <p className="hint inset inset-bottom">The webhook in the settings of the server also gets alerts, as before.</p>}
      </Panel>
      <Panel title="What goes where" className="flush">
        <Rows head={["About", "From severity", "Only work of", "When", "Channel", ""]} empty="No route yet. Channels get nothing." rows={settings.routes.map((r) => ({ key: r.id, cells: [
          TOPICS[r.topic], r.min_severity, r.owner || "everybody", r.after_minutes ? `Nobody took it for ${r.after_minutes} minutes` : "At once", r.channel,
          canEdit && <ConfirmButton key="d" label="Delete" confirm="Delete route" busy={remove.isPending} onConfirm={() => remove.mutate(`/messages/routes/${r.id}`)} />,
        ] }))} />
        {canEdit && settings.channels.length > 0 && (
          <form className="inset inset-bottom" onSubmit={(event: FormEvent) => {
            event.preventDefault();
            add.mutate();
          }}>
            <div className="form-row">
              <Field label="About">{(id) => <select id={id} value={route.topic} onChange={(e) => setRoute({ ...route, topic: e.target.value as Topic, after_minutes: 0, min_severity: e.target.value === "alert" ? "high" : "informational" })}>{Object.entries(TOPICS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>}</Field>
              <Field label="From severity">{(id) => <select id={id} value={route.min_severity} onChange={(e) => setRoute({ ...route, min_severity: e.target.value })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>}</Field>
              {route.topic === "alert" && <Field label="After minutes without anybody" hint="0 sends at once">{(id) => <input id={id} type="number" min={0} max={1440} value={route.after_minutes} onChange={(e) => setRoute({ ...route, after_minutes: Number(e.target.value) })} />}</Field>}
              <Field label="Only work of" hint="Mail address, or empty">{(id) => <input id={id} value={route.owner} onChange={(e) => setRoute({ ...route, owner: e.target.value })} />}</Field>
              <Field label="Channel">{(id) => <select id={id} required value={route.channel_id} onChange={(e) => setRoute({ ...route, channel_id: e.target.value })}><option value="">Choose one</option>{settings.channels.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select>}</Field>
            </div>
            <ErrorNote error={add.error} />
            <div className="actions"><button type="submit" disabled={add.isPending}>Add route</button></div>
          </form>
        )}
      </Panel>
      {open && <ChannelDialog channel={open === "new" ? null : open} hasMail={settings.has_mail} onClose={() => setOpen(null)} />}
    </>
  );
}

function Maintenance({ settings, canEdit }: { settings: Settings; canEdit: boolean }) {
  const reload = useReload();
  const [form, setForm] = useState({ topic: "", matching: "", reason: "", hours: 2 });
  const add = useMutation({
    mutationFn: () => {
      const { hours, ...rest } = form;
      return api.post("/messages/silences", { ...rest, starts_at: new Date().toISOString(), ends_at: new Date(Date.now() + hours * 3_600_000).toISOString() });
    },
    onSuccess: reload,
  });
  const end = useMutation({ mutationFn: (id: string) => api.delete(`/messages/silences/${id}`), onSuccess: reload });
  return (
    <Panel title="Maintenance periods" className="flush">
      <p className="hint inset">Alerts are still raised. Only the messages about them stay here.</p>
      <Rows head={["About", "With the text", "Reason", "From (UTC)", "Until (UTC)", "By", ""]} empty="No maintenance in the last 30 days." rows={settings.silences.map((s) => ({ key: s.id, cells: [
        TOPICS[s.topic as Topic] ?? "Everything", s.matching || "any", s.reason, formatDateTime(s.starts_at), formatDateTime(s.ends_at), s.created_by,
        canEdit && new Date(s.ends_at) > new Date() && <button key="e" type="button" className="link" disabled={end.isPending} onClick={() => end.mutate(s.id)}>End now</button>,
      ] }))} />
      {canEdit && (
        <form className="inset inset-bottom" onSubmit={(event: FormEvent) => {
          event.preventDefault();
          add.mutate();
        }}>
          <div className="form-row">
            <Field label="About">{(id) => <select id={id} value={form.topic} onChange={(e) => setForm({ ...form, topic: e.target.value })}><option value="">Everything</option>{Object.entries(TOPICS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>}</Field>
            <Field label="With the text" hint="In the subject, or empty">{(id) => <input id={id} maxLength={200} value={form.matching} onChange={(e) => setForm({ ...form, matching: e.target.value })} />}</Field>
            <Field label="Hours from now">{(id) => <input id={id} type="number" min={1} max={744} value={form.hours} onChange={(e) => setForm({ ...form, hours: Number(e.target.value) })} />}</Field>
            <Field label="Reason">{(id) => <input id={id} required minLength={3} maxLength={500} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />}</Field>
          </div>
          <ErrorNote error={add.error ?? end.error} />
          <div className="actions"><button type="submit" disabled={add.isPending}>Start maintenance</button></div>
        </form>
      )}
    </Panel>
  );
}

function History({ canEdit }: { canEdit: boolean }) {
  const reload = useReload();
  const [status, setStatus] = useState("");
  const list = useQuery({ queryKey: ["messages", "history", status], queryFn: () => api.get<Message[]>(`/messages?status=${status}`), refetchInterval: 15_000 });
  const again = useMutation({ mutationFn: (id: string) => api.post(`/messages/${id}/again`), onSuccess: reload });
  return (
    <Panel title="History" className="flush" actions={<select aria-label="State" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">All states</option>{Object.entries(STATES).map(([v, s]) => <option key={v} value={v}>{s.label}</option>)}</select>}>
      <p className="hint inset">Accepted means that the mail server or the webhook took the message. Unclear means that the connection ended before it said so.</p>
      <ErrorNote error={list.error ?? again.error} />
      {list.isPending && <Loading />}
      {list.data && <Rows head={["Written (UTC)", "Subject", "Channel", "State", "Attempts", ""]} numeric={[4]} empty="No messages." rows={list.data.map((m) => ({ key: m.id, cells: [
        formatDateTime(m.created_at), m.subject, m.channel,
        <><Status kind={STATES[m.status].kind}>{STATES[m.status].label}</Status>{m.problem && <span className="sub wrap-text">{m.problem}{m.status === "queued" && ` Next attempt at ${formatDateTime(m.next_try)}.`}</span>}</>,
        m.attempts,
        canEdit && !["accepted", "sending"].includes(m.status) && <button key="a" type="button" className="link" disabled={again.isPending} onClick={() => again.mutate(m.id)}>Send now</button>,
      ] }))} />}
    </Panel>
  );
}

const seconds = (from: string, to: string | null) => (to ? `${formatNumber(Math.max(0, (new Date(to).getTime() - new Date(from).getTime()) / 1000))} s` : "");

function Check() {
  const check = useQuery({ queryKey: ["messages", "check"], queryFn: () => api.get<{ minutes: number; runs: Run[] }>("/platform-check"), refetchInterval: 30_000 });
  return (
    <Panel title="Test event" className="flush">
      <p className="hint inset">{check.data?.minutes ? `Every ${check.data.minutes} minutes a harmless event goes through the collector, the parser, the storage, a rule and the messages. It raises no alert.` : "Off. Set CANARY_MINUTES in the settings of the server to send a harmless event through every stage regularly."}</p>
      <ErrorNote error={check.error} />
      {check.data && <Rows head={["Sent (UTC)", "Stored after", "Found by a rule after", "Message accepted after", "Result"]} numeric={[1, 2, 3]} empty="No test event yet." rows={check.data.runs.map((r) => ({ key: r.id, cells: [
        formatDateTime(r.sent_at), seconds(r.sent_at, r.stored_at), seconds(r.sent_at, r.found_at), seconds(r.sent_at, r.told_at),
        r.problem ? <Status key="p" kind="bad">{r.problem}</Status> : r.told_at ? <Status key="p" kind="good">Came through</Status> : <Status key="p" kind="warn">On its way</Status>,
      ] }))} />}
    </Panel>
  );
}

type Section = "channels" | "history" | "maintenance" | "check";

export default function Messages() {
  const canEdit = useCan("sources:write");
  const [tab, setTab] = useState<Section>("channels");
  const settings = useQuery({ queryKey: ["messages", "settings"], queryFn: () => api.get<Settings>("/messages/settings") });
  const f = settings.data?.figures;
  return (
    <>
      <header className="page-head"><h1>Messages</h1></header>
      <ErrorNote error={settings.error} />
      {f && (f.waiting > 0 || f.failed > 0) && <p role="status"><Status kind={f.failed ? "bad" : "warn"}>{f.failed ? `${f.failed} messages of the last day failed` : `${f.waiting} messages wait`}</Status></p>}
      <Tabs label="Section" value={tab} onChange={setTab} options={[{ value: "channels", label: "Channels and routes" }, { value: "history", label: "History" }, { value: "maintenance", label: "Maintenance" }, { value: "check", label: "Test event" }]} />
      {settings.isPending && <Loading />}
      {settings.data && tab === "channels" && <Channels settings={settings.data} canEdit={canEdit} />}
      {settings.data && tab === "maintenance" && <Maintenance settings={settings.data} canEdit={canEdit} />}
      {tab === "history" && <History canEdit={canEdit} />}
      {tab === "check" && <Check />}
    </>
  );
}
