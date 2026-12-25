import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../api";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../components/ui";
import { formatDateTime, formatNumber } from "../format";
import { useSession } from "../session";
import type { AuditPage, Role, User } from "../types";

const ROLES: { value: Role; label: string }[] = [
  { value: "viewer", label: "Viewer: dashboards and saved views" },
  { value: "analyst", label: "Analyst: also events, exports, Ask and imports" },
  { value: "admin", label: "Admin: also users, schemas and the audit log" },
];

function UserForm({ user, onDone }: { user: User | null; onDone: () => void }) {
  const client = useQueryClient();
  const [form, setForm] = useState({
    email: user?.email ?? "", display_name: user?.display_name ?? "",
    role: user?.role ?? ("viewer" as Role), is_active: user?.is_active ?? true, password: "",
  });
  const save = useMutation({
    mutationFn: () => {
      const { email, password, is_active, ...rest } = form;
      return user
        ? api.patch(`/users/${user.id}`, { ...rest, is_active, ...(password && { password }) })
        : api.post("/users", { ...rest, email, password });
    },
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["users"] });
      onDone();
    },
  });
  return (
    <form onSubmit={(e) => {
      e.preventDefault();
      save.mutate();
    }}>
      {!user && (
        <Field label="Email">
          {(id) => <input id={id} type="email" required value={form.email} autoComplete="off"
            onChange={(e) => setForm({ ...form, email: e.target.value })} />}
        </Field>
      )}
      <Field label="Name">
        {(id) => <input id={id} required maxLength={80} value={form.display_name}
          onChange={(e) => setForm({ ...form, display_name: e.target.value })} />}
      </Field>
      <Field label="Role">
        {(id) => (
          <select id={id} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
            {ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
          </select>
        )}
      </Field>
      <Field label={user ? "New password" : "Password"}
        hint={user ? "Leave empty to keep the current one. At least 12 characters." : "At least 12 characters."}>
        {(id) => <input id={id} type="password" minLength={12} required={!user} value={form.password}
          autoComplete="new-password" onChange={(e) => setForm({ ...form, password: e.target.value })} />}
      </Field>
      {user && (
        <label className="check">
          <input type="checkbox" checked={form.is_active}
            onChange={(e) => setForm({ ...form, is_active: e.target.checked })} />
          Can sign in
        </label>
      )}
      <ErrorNote error={save.error} />
      <button type="submit" className="primary" disabled={save.isPending}>
        {user ? "Save user" : "Create user"}
      </button>
    </form>
  );
}

function Users() {
  const session = useSession();
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users") });
  return (
    <Panel title="Users" className="flush"
      actions={<button type="button" onClick={() => setEditing("new")}>New user</button>}>
      <ErrorNote error={users.error} retry={() => void users.refetch()} />
      {users.isPending && <Loading />}
      {users.data && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>State</th></tr></thead>
            <tbody>
              {users.data.map((u) => (
                <tr key={u.id}>
                  <td>
                    <button type="button" className="link" onClick={() => setEditing(u)}>{u.display_name}</button>
                    {u.id === session.user.id && " (you)"}
                  </td>
                  <td>{u.email}</td>
                  <td>{u.role}</td>
                  <td><Status kind={u.is_active ? "good" : "idle"}>{u.is_active ? "active" : "off"}</Status></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <Dialog title={editing === "new" ? "New user" : editing.email} onClose={() => setEditing(null)}>
          <UserForm user={editing === "new" ? null : editing} onDone={() => setEditing(null)} />
        </Dialog>
      )}
    </Panel>
  );
}

const ACTIONS = [
  "auth.login", "auth.logout", "access.denied", "alert.update", "alert.enrich", "alert.summary",
  "assistant.ask", "dataset.load", "detection.create", "detection.update", "detection.delete",
  "event.view", "export.events", "export.timeseries", "export.breakdown", "export.rejects",
  "export.logs", "export.report", "ingest.events", "ingest.file", "intel.lookup", "intel.add",
  "intel.import", "intel.remove", "intel.sync", "log.view", "parser.create", "parser.update",
  "parser.delete", "schema.create", "schema.update", "source.create", "source.update",
  "source.rotate_key", "source.delete", "user.create", "user.update", "view.create",
  "view.update", "view.delete",
];

function Audit() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [open, setOpen] = useState<AuditPage["entries"][number] | null>(null);
  const url = `/audit?${new URLSearchParams({ page: String(page), action, outcome }).toString()}`;
  const audit = useQuery({
    queryKey: [url],
    queryFn: () => api.get<AuditPage>(url),
    placeholderData: keepPreviousData,
    staleTime: 0,
  });
  const data = audit.data;
  const last = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;
  return (
    <Panel title="Audit log" className="flush" actions={
      <>
        <select aria-label="Action" value={action} onChange={(e) => {
          setAction(e.target.value);
          setPage(1);
        }}>
          <option value="">All actions</option>
          {ACTIONS.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
        <select aria-label="Outcome" value={outcome} onChange={(e) => {
          setOutcome(e.target.value);
          setPage(1);
        }}>
          <option value="">All outcomes</option>
          <option value="success">success</option>
          <option value="denied">denied</option>
          <option value="failure">failure</option>
        </select>
      </>
    }>
      <ErrorNote error={audit.error} retry={() => void audit.refetch()} />
      {audit.isPending && <Loading />}
      {data?.entries.length === 0 && <Empty>No matching records.</Empty>}
      {data && data.entries.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Time (UTC)</th><th>Who</th><th>Action</th><th>Outcome</th><th>What</th><th>IP</th></tr></thead>
              <tbody>
                {data.entries.map((e) => (
                  <tr key={e.event_id}>
                    <td>
                      <button type="button" className="link" onClick={() => setOpen(e)}>{formatDateTime(e.ts)}</button>
                    </td>
                    <td>{e.actor_email}</td>
                    <td>{e.action}</td>
                    <td><Status kind={e.outcome === "success" ? "good" : e.outcome === "denied" ? "warn" : "bad"}>{e.outcome}</Status></td>
                    <td className="raw">{e.resource || String(e.details.question ?? "")}</td>
                    <td>{e.ip}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="pager">
            <span>{formatNumber(data.total)} records. Page {page} of {last}</span>
            <div className="actions">
              <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
              <button type="button" disabled={page >= last} onClick={() => setPage(page + 1)}>Next</button>
            </div>
          </div>
        </>
      )}
      {open && (
        <Dialog side title={open.action} onClose={() => setOpen(null)}>
          <pre>{JSON.stringify(open, null, 2)}</pre>
        </Dialog>
      )}
    </Panel>
  );
}

export default function Admin() {
  const [tab, setTab] = useState<"users" | "audit">("users");
  return (
    <>
      <header className="page-head"><h1>Admin</h1></header>
      <Tabs label="Admin section" value={tab} onChange={setTab} options={[
        { value: "users", label: "Users" },
        { value: "audit", label: "Audit log" },
      ]} />
      {tab === "users" ? <Users /> : <Audit />}
    </>
  );
}
