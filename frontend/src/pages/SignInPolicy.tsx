import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../api";
import { ConfirmButton, Rows } from "../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../components/ui";
import { formatDateTime } from "../format";
import { useSession } from "../session";
import type { RoleInfo } from "../soc";

interface Sso {
  is_enabled: boolean; name: string; issuer: string; client_id: string; credential: string; scopes: string;
  groups_claim: string; roles: { group: string; role: string }[]; create_users: boolean; second_factor_values: string[];
}
interface Policy {
  second_factor: "optional" | "privileged" | "everyone";
  passwords: "everyone" | "emergency";
  emergency_accounts: string[];
  idle_minutes: number;
  proof_minutes: number;
  sso: Sso;
}
interface Token { id: string; name: string; permissions: string[]; created_by: string; expires_at: string; last_used: string | null; revoked_at: string | null }

const words = (text: string) => text.split(/[\s,]+/).filter(Boolean);
const toRoles = (text: string) => text.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => {
  const at = line.lastIndexOf("=");
  return { group: line.slice(0, at).trim(), role: line.slice(at + 1).trim() };
});

function PolicyForm({ policy }: { policy: Policy & { updated_by?: string } }) {
  const client = useQueryClient();
  const [form, setForm] = useState<Policy>({
    second_factor: policy.second_factor, passwords: policy.passwords, emergency_accounts: policy.emergency_accounts,
    idle_minutes: policy.idle_minutes, proof_minutes: policy.proof_minutes, sso: policy.sso,
  });
  const [roles, setRoles] = useState(policy.sso.roles.map((r) => `${r.group} = ${r.role}`).join("\n"));
  const known = useQuery({ queryKey: ["roles"], queryFn: () => api.get<RoleInfo[]>("/roles") });
  const save = useMutation({
    mutationFn: () => api.put("/auth-policy", { ...form, sso: { ...form.sso, roles: toRoles(roles) } }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["auth-policy"] }),
  });
  const sso = (change: Partial<Sso>) => setForm({ ...form, sso: { ...form.sso, ...change } });
  const callback = `${window.location.origin}/api/v1/auth/sso/callback`;
  return (
    <form onSubmit={(e) => {
      e.preventDefault();
      save.mutate();
    }}>
      <Panel title="Accounts and sessions">
        <Field label="Second factor" hint="Roles that can change users, rules, sources, response or AI settings count as privileged.">
          {(id) => (
            <select id={id} value={form.second_factor} onChange={(e) => setForm({ ...form, second_factor: e.target.value as Policy["second_factor"] })}>
              <option value="optional">Everybody can set one up</option>
              <option value="privileged">Needed for privileged roles</option>
              <option value="everyone">Needed for everybody</option>
            </select>
          )}
        </Field>
        <Field label="End a session after minutes without use" hint="0: only the length of the session counts">{(id) => <input id={id} type="number" min={0} max={1440} required value={form.idle_minutes} onChange={(e) => setForm({ ...form, idle_minutes: Number(e.target.value) })} />}</Field>
        <Field label="Ask again for the password after minutes" hint="Before changes to accounts and policies, and before approvals. 0: never">{(id) => <input id={id} type="number" min={0} max={480} required value={form.proof_minutes} onChange={(e) => setForm({ ...form, proof_minutes: Number(e.target.value) })} />}</Field>
      </Panel>
      <Panel title="Single sign-on (OpenID Connect)">
        <label className="check"><input type="checkbox" checked={form.sso.is_enabled} onChange={(e) => sso({ is_enabled: e.target.checked })} />Offer single sign-on</label>
        <p className="hint">Register this address at your identity provider: <code>{callback}</code></p>
        <Field label="Text of the button">{(id) => <input id={id} required maxLength={60} value={form.sso.name} onChange={(e) => sso({ name: e.target.value })} />}</Field>
        <Field label="Issuer" hint="The address before /.well-known/openid-configuration">{(id) => <input id={id} type="url" value={form.sso.issuer} onChange={(e) => sso({ issuer: e.target.value })} />}</Field>
        <Field label="Client id">{(id) => <input id={id} value={form.sso.client_id} onChange={(e) => sso({ client_id: e.target.value })} />}</Field>
        <Field label="Client secret" hint="The name of a credential from Integrations. Empty for a public client.">{(id) => <input id={id} value={form.sso.credential} onChange={(e) => sso({ credential: e.target.value })} />}</Field>
        <Field label="Scopes">{(id) => <input id={id} value={form.sso.scopes} onChange={(e) => sso({ scopes: e.target.value })} />}</Field>
        <Field label="Claim with the groups">{(id) => <input id={id} value={form.sso.groups_claim} onChange={(e) => sso({ groups_claim: e.target.value })} />}</Field>
        <Field label="Roles" hint={`One line each: group = role. The first match decides, and nobody else gets in. Roles: ${(known.data ?? []).map((r) => r.name).join(", ")}`}>
          {(id) => <textarea id={id} rows={4} value={roles} placeholder={"soc-admins = admin\nsoc-analysts = analyst"} onChange={(e) => setRoles(e.target.value)} />}
        </Field>
        <Field label="Values of amr or acr that prove a second factor" hint="As your provider documents them">{(id) => <input id={id} value={form.sso.second_factor_values.join(" ")} onChange={(e) => sso({ second_factor_values: words(e.target.value) })} />}</Field>
        <label className="check"><input type="checkbox" checked={form.sso.create_users} onChange={(e) => sso({ create_users: e.target.checked })} />Create an account at the first sign-in</label>
      </Panel>
      <Panel title="Passwords">
        <Field label="Who may use a password">
          {(id) => (
            <select id={id} value={form.passwords} onChange={(e) => setForm({ ...form, passwords: e.target.value as Policy["passwords"] })}>
              <option value="everyone">Every account of OriSOC</option>
              <option value="emergency">Only emergency accounts</option>
            </select>
          )}
        </Field>
        <Field label="Emergency accounts" hint="For the day when the identity provider fails. At least one administrator. Each use is recorded.">{(id) => <input id={id} value={form.emergency_accounts.join(" ")} onChange={(e) => setForm({ ...form, emergency_accounts: words(e.target.value) })} />}</Field>
        <ErrorNote error={save.error} />
        <div className="actions">
          <button type="submit" className="primary" disabled={save.isPending}>Save</button>
          {save.isSuccess && <Status kind="good">Saved</Status>}
        </div>
      </Panel>
    </form>
  );
}

const HUMAN = ["users:manage", "tenants:manage", "response:approve", "ai:manage"];

function Tokens() {
  const session = useSession();
  const client = useQueryClient();
  const [isOpen, setOpen] = useState(false);
  const [form, setForm] = useState({ name: "", days: 90, permissions: ["alerts:read"] });
  const tokens = useQuery({ queryKey: ["api-tokens"], queryFn: () => api.get<Token[]>("/api-tokens") });
  const refresh = () => void client.invalidateQueries({ queryKey: ["api-tokens"] });
  const create = useMutation({ mutationFn: () => api.post<{ value: string }>("/api-tokens", form), onSuccess: refresh });
  const revoke = useMutation({ mutationFn: (id: string) => api.delete(`/api-tokens/${id}`), onSuccess: refresh });
  const close = () => {
    setOpen(false);
    create.reset();
  };
  return (
    <Panel title="Tokens for other systems" className="flush" actions={<button type="button" onClick={() => setOpen(true)}>New token</button>}>
      <ErrorNote error={tokens.error ?? revoke.error} />
      {tokens.isPending && <Loading />}
      {tokens.data && (
        <Rows head={["Name", "Rights", "Created by", "Last used (UTC)", "Expires (UTC)", ""]} empty="No tokens"
          rows={tokens.data.map((t) => ({ key: t.id, cells: [
            t.name, <span key="p" className="raw">{t.permissions.join(", ")}</span>, t.created_by, t.last_used ? formatDateTime(t.last_used) : "never", formatDateTime(t.expires_at),
            t.revoked_at ? <Status key="s" kind="idle">revoked</Status> : <ConfirmButton key="r" label="Revoke" confirm="Revoke this token" busy={revoke.isPending} onConfirm={() => revoke.mutate(t.id)} />,
          ] }))} />
      )}
      {isOpen && (
        <Dialog title="New token" onClose={close}>
          {create.data ? (
            <>
              <p>Copy the token now. <strong>It is not shown again.</strong> Send it as <code>Authorization: Bearer ...</code></p>
              <pre>{create.data.value}</pre>
              <button type="button" className="primary" onClick={close}>I have copied it</button>
            </>
          ) : (
            <form onSubmit={(e) => {
              e.preventDefault();
              create.mutate();
            }}>
              <Field label="Name" hint="The system that will use it">{(id) => <input id={id} required minLength={2} maxLength={60} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
              <Field label="Valid for days">{(id) => <input id={id} type="number" min={1} max={730} required value={form.days} onChange={(e) => setForm({ ...form, days: Number(e.target.value) })} />}</Field>
              <div className="checks">
                {session.permissions.filter((p) => !HUMAN.includes(p)).map((p) => (
                  <label key={p} className="check">
                    <input type="checkbox" checked={form.permissions.includes(p)} onChange={(e) => setForm({ ...form, permissions: e.target.checked ? [...form.permissions, p] : form.permissions.filter((x) => x !== p) })} />
                    <code>{p}</code>
                  </label>
                ))}
              </div>
              <ErrorNote error={create.error} />
              <button type="submit" className="primary" disabled={!form.permissions.length || create.isPending}>Create token</button>
            </form>
          )}
        </Dialog>
      )}
    </Panel>
  );
}

export function SignInPolicy() {
  const policy = useQuery({ queryKey: ["auth-policy"], queryFn: () => api.get<Policy>("/auth-policy") });
  return (
    <>
      <ErrorNote error={policy.error} retry={() => void policy.refetch()} />
      {policy.isPending && <Loading />}
      {policy.data && <PolicyForm policy={policy.data} />}
      <Tokens />
    </>
  );
}

/** For one account: what it signs in with, and the ways to help somebody who lost a phone. */
export function UserSignIn({ userId }: { userId: string }) {
  const client = useQueryClient();
  const key = ["user-sign-in", userId];
  const state = useQuery({ queryKey: key, queryFn: () => api.get<{ second_factor: { is_on: boolean }; identities: { email: string; issuer: string }[]; sessions: unknown[] }>(`/users/${userId}/sign-in`) });
  const act = useMutation({ mutationFn: (what: string) => api.delete(`/users/${userId}/${what}`), onSuccess: () => void client.invalidateQueries({ queryKey: key }) });
  const data = state.data;
  if (!data) return <ErrorNote error={state.error} />;
  return (
    <>
      <h3>Sign-in</h3>
      <p>{data.second_factor.is_on ? "Second factor on" : "No second factor"}, {data.sessions.length} open sessions{data.identities.map((i) => `, connected with ${i.email}`)}</p>
      <ErrorNote error={act.error} />
      <div className="actions">
        {data.sessions.length > 0 && <ConfirmButton label="End sessions" confirm="End all sessions" busy={act.isPending} onConfirm={() => act.mutate("sessions")} />}
        {data.second_factor.is_on && <ConfirmButton label="Reset second factor" confirm="Reset it" busy={act.isPending} onConfirm={() => act.mutate("second-factor")} />}
        {data.identities.length > 0 && <ConfirmButton label="Disconnect single sign-on" confirm="Disconnect" busy={act.isPending} onConfirm={() => act.mutate("identities")} />}
      </div>
    </>
  );
}
