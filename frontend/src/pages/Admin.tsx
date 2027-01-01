import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../api";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status, Tabs } from "../components/ui";
import { formatDateTime, formatNumber } from "../format";
import { ConfirmButton, Rows } from "../components/soc";
import { useCan, useSession } from "../session";
import { SignInPolicy, UserSignIn } from "./SignInPolicy";
import type { RoleInfo, Tenant } from "../soc";
import type { AuditPage, Role, User } from "../types";

const ABOUT: Record<string, string> = {
  viewer: "Viewer: dashboards and reports", analyst: "Analyst: also logs, alerts, cases, hunting and response requests",
  admin: "Admin: also users, rules, sources, approvals and the audit log",
};
/** The permissions in groups, so that a role can be put together on one screen. */
export const PERMISSIONS: Record<string, string[]> = {
  "Security": ["soc:read", "logs:read", "alerts:read", "alerts:write", "cases:read", "cases:write", "behavior:read", "assets:read", "assets:write"],
  "Detection": ["detections:read", "detections:write", "intel:read", "intel:write", "sources:read", "sources:write"],
  "Response": ["response:read", "response:request", "response:approve"],
  "Reports and boards": ["reports:read", "reports:write", "reports:author", "reports:approve", "reports:share", "exports:read", "dashboards:read", "views:write", "boards:publish"],
  "Compliance and audits": ["compliance:read", "compliance:write", "compliance:approve", "restricted:read", "audits:read", "audits:write", "audit:read", "audit:evidence"],
  "Assistants and data": ["assistant:use", "mcp:use", "events:read", "ingest:write", "schemas:read", "schemas:write"],
  "Administration": ["users:manage", "ai:manage"],
};

function UserForm({ user, onDone }: { user: User | null; onDone: () => void }) {
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api.get<RoleInfo[]>("/roles") });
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
            {(roles.data ?? [{ name: form.role, description: "" }]).map((r) => <option key={r.name} value={r.name}>{ABOUT[r.name] ?? (r.description ? `${r.name}: ${r.description}` : r.name)}</option>)}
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
          {editing !== "new" && <UserSignIn userId={editing.id} />}
        </Dialog>
      )}
    </Panel>
  );
}

function RoleDialog({ role, onClose }: { role: RoleInfo | null; onClose: () => void }) {
  const client = useQueryClient();
  const session = useSession();
  const [name, setName] = useState(role?.name ?? "");
  const [description, setDescription] = useState(role?.description ?? "");
  const [chosen, setChosen] = useState<string[]>(role?.permissions ?? ["soc:read", "dashboards:read"]);
  const [begin, setBegin] = useState("");
  const templates = useQuery({ queryKey: ["roles", "templates"], enabled: !role, queryFn: () => api.get<{ name: string; description: string; permissions: string[] }[]>("/roles/templates") });
  const done = () => {
    void client.invalidateQueries({ queryKey: ["roles"] });
    onClose();
  };
  const save = useMutation({ mutationFn: () => api.put(`/roles/${encodeURIComponent(name)}`, { description, permissions: chosen }), onSuccess: done });
  const remove = useMutation({ mutationFn: () => api.delete(`/roles/${encodeURIComponent(name)}`), onSuccess: done });
  const isFixed = role?.is_builtin ?? false;
  return (
    <Dialog title={role ? role.name : "New role"} onClose={onClose}>
      <form onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}>
        <fieldset disabled={isFixed}>
          {isFixed && <p className="hint">This role comes with OriSOC and cannot be changed.</p>}
          {!role && templates.data && <Field label="Begin with" hint={templates.data.find((t) => t.name === begin)?.description}>{(id) => (
            <select id={id} value={begin} onChange={(e) => {
              const t = templates.data.find((v) => v.name === e.target.value);
              setBegin(e.target.value);
              if (!t) return;
              setName(t.name);
              setDescription(t.description);
              setChosen(t.permissions.filter((p) => session.permissions.includes(p)));
            }}><option value="">nothing</option>{templates.data.map((t) => <option key={t.name} value={t.name}>{t.name.replaceAll("-", " ")}</option>)}</select>
          )}</Field>}
          {begin && templates.data?.find((t) => t.name === begin)?.permissions.some((p) => !session.permissions.includes(p)) && <p className="note note-warn">You lack some rights of this template, so they are left out.</p>}
          {!role && <Field label="Name" hint="Small letters, digits and dashes">{(id) => <input id={id} required pattern="[a-z][a-z0-9_\-]{1,39}" value={name} onChange={(e) => setName(e.target.value)} />}</Field>}
          <Field label="Description">{(id) => <input id={id} maxLength={200} value={description} onChange={(e) => setDescription(e.target.value)} />}</Field>
          {Object.entries(PERMISSIONS).map(([group, items]) => (
            <div key={group}>
              <h3>{group}</h3>
              <div className="checks">
                {items.map((p) => (
                  <label key={p} className="check" title={session.permissions.includes(p) ? undefined : "You do not have this right yourself"}>
                    <input type="checkbox" checked={chosen.includes(p)} disabled={!session.permissions.includes(p) && !chosen.includes(p)}
                      onChange={(e) => setChosen(e.target.checked ? [...chosen, p] : chosen.filter((c) => c !== p))} />
                    <code>{p}</code>
                  </label>
                ))}
              </div>
            </div>
          ))}
        </fieldset>
        <ErrorNote error={save.error ?? remove.error} />
        {!isFixed && (
          <div className="actions">
            <button type="submit" className="primary" disabled={!chosen.length || save.isPending}>Save role</button>
            {role && <ConfirmButton label="Delete" confirm="Delete role" busy={remove.isPending} onConfirm={() => remove.mutate()} />}
          </div>
        )}
      </form>
    </Dialog>
  );
}

function Roles() {
  const [open, setOpen] = useState<RoleInfo | "new" | null>(null);
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api.get<RoleInfo[]>("/roles") });
  return (
    <Panel title="Roles" className="flush" actions={<button type="button" onClick={() => setOpen("new")}>New role</button>}>
      <ErrorNote error={roles.error} />
      {roles.isPending && <Loading />}
      {roles.data && (
        <Rows head={["Role", "What it is for", "Rights"]} numeric={[2]} empty="No roles"
          rows={roles.data.map((r) => ({ key: r.name, cells: [<button key="n" type="button" className="link" onClick={() => setOpen(r)}>{r.name}</button>, ABOUT[r.name] ?? r.description, r.permissions.length] }))} />
      )}
      {open && <RoleDialog role={open === "new" ? null : open} onClose={() => setOpen(null)} />}
    </Panel>
  );
}

const TENANT_STATES = { active: { kind: "good", label: "Active" }, pending: { kind: "warn", label: "Waiting for its databases" }, suspended: { kind: "idle", label: "Suspended" } } as const;

function TenantDialog({ tenant, onClose }: { tenant: Tenant | null; onClose: () => void }) {
  const client = useQueryClient();
  const [form, setForm] = useState({ slug: tenant?.slug ?? "", name: tenant?.name ?? "", eps_limit: tenant?.eps_limit ?? 0, status: tenant?.status ?? ("active" as Tenant["status"]) });
  const save = useMutation({
    mutationFn: () => {
      const { slug, ...rest } = form;
      return tenant ? api.put(`/tenants/${slug}`, rest) : api.post("/tenants", form);
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["tenants"] });
      onClose();
    },
  });
  return (
    <Dialog title={tenant ? tenant.name : "New tenant"} onClose={onClose}>
      <form onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}>
        {!tenant && <Field label="Short name" hint="Part of the database name and of every key. It cannot be changed later.">{(id) => <input id={id} required pattern="[a-z][a-z0-9_]{1,19}" value={form.slug} onChange={(e) => setForm({ ...form, slug: e.target.value })} />}</Field>}
        <Field label="Name">{(id) => <input id={id} required minLength={2} maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
        <Field label="Events a second, at most" hint="0 means no limit">{(id) => <input id={id} type="number" min={0} max={1000000} required value={form.eps_limit} onChange={(e) => setForm({ ...form, eps_limit: Number(e.target.value) })} />}</Field>
        {tenant && tenant.status !== "pending" && tenant.slug !== "default" && (
          <Field label="State">
            {(id) => (
              <select id={id} value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value as Tenant["status"] })}>
                <option value="active">Active</option>
                <option value="suspended">Suspended</option>
              </select>
            )}
          </Field>
        )}
        <ErrorNote error={save.error} />
        <button type="submit" className="primary" disabled={save.isPending}>Save tenant</button>
      </form>
    </Dialog>
  );
}

function Tenants() {
  const [open, setOpen] = useState<Tenant | "new" | null>(null);
  const tenants = useQuery({ queryKey: ["tenants"], queryFn: () => api.get<Tenant[]>("/tenants"), refetchInterval: 15_000 });
  return (
    <Panel title="Tenants" className="flush" actions={<button type="button" onClick={() => setOpen("new")}>New tenant</button>}>
      <ErrorNote error={tenants.error} />
      {tenants.data?.some((t) => t.status === "pending") && (
        <p className="note note-warn inset">A new tenant gets its own databases from the migration job, because this web server has no right to create them. Run <code>docker compose run --rm migrate</code>.</p>
      )}
      {tenants.data && (
        <Rows head={["Name", "Short name", "State", "Events a second"]} numeric={[3]} empty="No tenants"
          rows={tenants.data.map((t) => ({
            key: t.slug,
            cells: [
              <button key="n" type="button" className="link" onClick={() => setOpen(t)}>{t.name}</button>, <code key="s">{t.slug}</code>,
              <Status key="t" kind={TENANT_STATES[t.status].kind}>{TENANT_STATES[t.status].label}</Status>, t.eps_limit ? formatNumber(t.eps_limit) : "No limit",
            ],
          }))} />
      )}
      {open && <TenantDialog tenant={open === "new" ? null : open} onClose={() => setOpen(null)} />}
    </Panel>
  );
}

const ACTIONS = [
  "auth.login", "auth.logout", "auth.emergency", "auth.policy", "auth.recovery_code", "auth.second_factor_on", "auth.second_factor_off", "auth.sso", "token.create", "token.revoke", "access.denied", "alert.update", "alert.enrich", "alert.summary",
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
  const [tab, setTab] = useState<"users" | "roles" | "sign-in" | "tenants" | "audit">("users");
  const canTenants = useCan("tenants:manage");
  const canAudit = useCan("audit:read");
  return (
    <>
      <header className="page-head"><h1>Admin</h1></header>
      <Tabs label="Admin section" value={tab} onChange={setTab} options={[
        { value: "users", label: "Users" },
        { value: "roles", label: "Roles" },
        { value: "sign-in", label: "Sign-in" },
        ...(canTenants ? [{ value: "tenants" as const, label: "Tenants" }] : []),
        ...(canAudit ? [{ value: "audit" as const, label: "Audit log" }] : []),
      ]} />
      {tab === "users" ? <Users /> : tab === "roles" ? <Roles /> : tab === "sign-in" ? <SignInPolicy /> : tab === "tenants" ? <Tenants /> : <Audit />}
    </>
  );
}
