import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api, ApiError } from "../api";
import { ErrorNote, Field, Mark } from "../components/ui";
import { setSession } from "../session";
import type { Session } from "../types";

/** Another tenant than the first one has its own address: /?tenant=name */
const query = () => new URLSearchParams(window.location.search);

export function Login() {
  const client = useQueryClient();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [needsCode, setNeedsCode] = useState(false);
  const tenant = query().get("tenant") ?? "default";
  const [refused, setRefused] = useState(query().get("sign_in_error") ?? "");
  const options = useQuery({
    queryKey: ["sign-in-options", tenant], retry: false,
    queryFn: () => api.get<{ sso: string }>(`/auth/options?tenant=${encodeURIComponent(tenant)}`),
  });
  const signIn = useMutation({
    mutationFn: () => api.post<Session>("/auth/login", { email, password, ...(needsCode && { code }) }),
    onSuccess: (session) => {
      if (window.location.search) window.history.replaceState(null, "", window.location.pathname);
      setSession(client, session);
    },
    onError: (error) => {
      if (error instanceof ApiError && error.code === "second_factor_required") setNeedsCode(true);
    },
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setRefused("");
    signIn.mutate();
  };
  const isAsking = signIn.error instanceof ApiError && signIn.error.code === "second_factor_required";
  return (
    <main className="login">
      <form onSubmit={submit}>
        <h1 className="login-brand"><Mark />OriSOC</h1>
        <p>AI-Powered Security Operations Center</p>
        {refused && <div className="note note-error" role="alert"><span>{refused}</span></div>}
        {options.data?.sso && !needsCode && (
          <>
            <a className="button primary" href={`/api/v1/auth/sso/start?tenant=${encodeURIComponent(tenant)}`}>{options.data.sso}</a>
            <p className="hint">Or with an account of OriSOC:</p>
          </>
        )}
        <Field label="Email">
          {(id) => (
            <input id={id} type="email" autoComplete="username" required value={email} readOnly={needsCode}
              onChange={(e) => setEmail(e.target.value)} />
          )}
        </Field>
        <Field label="Password">
          {(id) => (
            <input id={id} type="password" autoComplete="current-password" required value={password} readOnly={needsCode}
              onChange={(e) => setPassword(e.target.value)} />
          )}
        </Field>
        {needsCode && (
          <Field label="Code" hint="From your authenticator app, or a recovery code">
            {(id) => (
              <input id={id} autoFocus autoComplete="one-time-code" inputMode="text" required minLength={6} maxLength={40} value={code}
                onChange={(e) => setCode(e.target.value)} />
            )}
          </Field>
        )}
        {!isAsking && <ErrorNote error={signIn.error} />}
        <button type="submit" className={options.data?.sso && !needsCode ? undefined : "primary"} disabled={signIn.isPending}>
          {signIn.isPending ? "Signing in" : "Sign in"}
        </button>
        {needsCode && <button type="button" className="link" onClick={() => {
          setNeedsCode(false);
          setCode("");
          signIn.reset();
        }}>Use another account</button>}
      </form>
    </main>
  );
}
