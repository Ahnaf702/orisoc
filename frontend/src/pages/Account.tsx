import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";

import { api, onProofNeeded } from "../api";
import { ConfirmButton, Rows } from "../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../components/ui";
import { formatDateTime } from "../format";
import { useSession } from "../session";

interface AccountData {
  second_factor: { is_on: boolean; recovery_left: number };
  can_enroll: boolean;
  identities: { issuer: string; email: string; last_login: string | null }[];
  sessions: { id: string; method: string; factors: string[]; ip: string; agent: string; last_seen: string; is_current: boolean }[];
  sso: string;
  method: string;
}

/** Set up a second factor: scan, type a code, keep the recovery codes. */
export function Enroll({ onDone }: { onDone: () => void }) {
  const [code, setCode] = useState("");
  const begin = useMutation({ mutationFn: () => api.post<{ secret: string; qr: string }>("/auth/second-factor") });
  const confirm = useMutation({ mutationFn: () => api.post<{ recovery_codes: string[] }>("/auth/second-factor/confirm", { code }) });
  const started = useRef(false);
  const start = begin.mutate;
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    start();
  }, [start]);
  if (confirm.data) {
    return (
      <>
        <p>The second factor is on. Keep these recovery codes in a safe place. Each works once, when you do not have your phone. <strong>They are not shown again.</strong></p>
        <pre>{confirm.data.recovery_codes.join("\n")}</pre>
        <div className="actions">
          <button type="button" onClick={() => void navigator.clipboard.writeText(confirm.data.recovery_codes.join("\n"))}>Copy</button>
          <button type="button" className="primary" onClick={onDone}>I have kept them</button>
        </div>
      </>
    );
  }
  return (
    <form onSubmit={(e) => {
      e.preventDefault();
      confirm.mutate();
    }}>
      {begin.isPending && <Loading />}
      <ErrorNote error={begin.error} />
      {begin.data && (
        <>
          <p>Scan this with an authenticator app, or type the key into it.</p>
          <img className="qr" alt="QR code for the authenticator app" src={`data:image/svg+xml;utf8,${encodeURIComponent(begin.data.qr)}`} />
          <p><code>{begin.data.secret.replace(/(.{4})/g, "$1 ").trim()}</code></p>
          <Field label="Code that the app shows">
            {(id) => <input id={id} required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" value={code} onChange={(e) => setCode(e.target.value)} />}
          </Field>
          <ErrorNote error={confirm.error} />
          <button type="submit" className="primary" disabled={confirm.isPending}>Turn on</button>
        </>
      )}
    </form>
  );
}

/** Shown instead of the application until a second factor exists. */
export function MustEnroll({ onSignOut }: { onSignOut: () => void }) {
  const client = useQueryClient();
  return (
    <main className="login">
      <div className="panel">
        <h1>Set up a second factor</h1>
        <p>Your role can change what others see, so it needs more than a password.</p>
        <Enroll onDone={() => void client.invalidateQueries({ queryKey: ["session"] })} />
        <button type="button" className="link" onClick={onSignOut}>Sign out</button>
      </div>
    </main>
  );
}

/** Asks for the password once more when the server wants a fresh proof. */
export function ProofDialog() {
  const [answer, setAnswer] = useState<((ok: boolean) => void) | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const account = useQuery({ queryKey: ["account"], queryFn: () => api.get<AccountData>("/auth/account"), enabled: answer !== null });
  useEffect(() => {
    onProofNeeded(() => new Promise<boolean>((resolve) => setAnswer(() => resolve)));
    return () => onProofNeeded(null);
  }, []);
  const finish = (ok: boolean) => {
    answer?.(ok);
    setAnswer(null);
    setPassword("");
    setCode("");
  };
  const prove = useMutation({ mutationFn: () => api.post("/auth/prove", { password, code }), onSuccess: () => finish(true) });
  if (!answer) return null;
  const isSso = account.data?.method === "sso";
  return (
    <Dialog title="Is it you?" onClose={() => finish(false)}>
      {isSso ? (
        <>
          <p>This change needs a fresh sign-in at your identity provider. Your input on this page is lost.</p>
          <a className="button primary" href="/api/v1/auth/sso/start?again=true">Sign in again</a>
        </>
      ) : (
        <form onSubmit={(e) => {
          e.preventDefault();
          prove.mutate();
        }}>
          <p>This change has wide effects, so confirm it with your password.</p>
          <Field label="Password">{(id) => <input id={id} type="password" autoComplete="current-password" autoFocus required value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
          {account.data?.second_factor.is_on && <Field label="Code">{(id) => <input id={id} autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} />}</Field>}
          <ErrorNote error={prove.error} />
          <button type="submit" className="primary" disabled={prove.isPending}>Confirm</button>
        </form>
      )}
    </Dialog>
  );
}

function RemoveFactor({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const remove = useMutation({ mutationFn: () => api.post("/auth/second-factor/remove", { password, code }), onSuccess: onDone });
  return (
    <form onSubmit={(e) => {
      e.preventDefault();
      remove.mutate();
    }}>
      <Field label="Password">{(id) => <input id={id} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
      <Field label="Code">{(id) => <input id={id} autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} />}</Field>
      <ErrorNote error={remove.error} />
      <button type="submit" className="danger" disabled={remove.isPending}>Turn off</button>
    </form>
  );
}

export default function Account() {
  const { user } = useSession();
  const client = useQueryClient();
  const [open, setOpen] = useState<"enroll" | "remove" | null>(null);
  const account = useQuery({ queryKey: ["account"], queryFn: () => api.get<AccountData>("/auth/account") });
  const refresh = () => void client.invalidateQueries({ queryKey: ["account"] });
  const end = useMutation({ mutationFn: (id: string) => api.delete(`/auth/sessions/${id}`), onSuccess: refresh });
  const done = () => {
    setOpen(null);
    refresh();
  };
  const data = account.data;
  return (
    <>
      <header className="page-head"><h1>Account</h1></header>
      <p>{user.display_name}, {user.email}, {user.role}</p>
      <ErrorNote error={account.error} retry={() => void account.refetch()} />
      {account.isPending && <Loading />}
      {data && (
        <>
          <Panel title="Second factor" actions={data.second_factor.is_on
            ? <button type="button" onClick={() => setOpen("remove")}>Turn off</button>
            : <button type="button" className="primary" disabled={!data.can_enroll} onClick={() => setOpen("enroll")}>Set up</button>}>
            {data.second_factor.is_on
              ? <p><Status kind="good">On</Status> {data.second_factor.recovery_left} recovery codes are left.</p>
              : <p><Status kind="warn">Off</Status> {data.can_enroll ? "A code from your phone protects the account when somebody learns the password." : "This server has no CREDENTIALS_KEY yet, so it cannot store the secret."}</p>}
          </Panel>
          {(data.sso || data.identities.length > 0) && (
            <Panel title="Single sign-on" actions={data.sso && data.identities.length === 0 ? <a className="button" href="/api/v1/auth/sso/link">Connect with {data.sso}</a> : undefined}>
              {data.identities.length === 0 ? <p>This account is not connected.</p> : data.identities.map((i) => <p key={i.issuer}><Status kind="good">Connected</Status> {i.email} at {i.issuer}</p>)}
            </Panel>
          )}
          <Panel title="Where you are signed in" className="flush">
            <ErrorNote error={end.error} />
            <Rows head={["Last seen (UTC)", "Address", "Browser", "Signed in with", ""]} empty="No sessions"
              rows={data.sessions.map((s) => ({ key: s.id, cells: [
                formatDateTime(s.last_seen), s.ip, <span key="a" className="browser" title={s.agent}>{s.agent}</span>,
                `${s.method === "sso" ? "single sign-on" : "password"}${s.factors.includes("second") ? ", second factor" : ""}`,
                s.is_current ? "This one" : <ConfirmButton key="e" label="End" confirm="End this session" busy={end.isPending} onConfirm={() => end.mutate(s.id)} />,
              ] }))} />
          </Panel>
        </>
      )}
      {open === "enroll" && <Dialog title="Set up a second factor" onClose={done}><Enroll onDone={done} /></Dialog>}
      {open === "remove" && <Dialog title="Turn off the second factor" onClose={done}><RemoveFactor onDone={done} /></Dialog>}
    </>
  );
}
