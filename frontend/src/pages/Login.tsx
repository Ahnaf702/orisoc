import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api } from "../api";
import { ErrorNote, Field, Mark } from "../components/ui";
import { setSession } from "../session";
import type { Session } from "../types";

export function Login() {
  const client = useQueryClient();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const signIn = useMutation({
    mutationFn: () => api.post<Session>("/auth/login", { email, password }),
    onSuccess: (session) => setSession(client, session),
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    signIn.mutate();
  };
  return (
    <main className="login">
      <form onSubmit={submit}>
        <h1 className="login-brand"><Mark />OriSOC</h1>
        <p>AI-Powered Security Operations Center</p>
        <Field label="Email">
          {(id) => (
            <input id={id} type="email" autoComplete="username" required value={email}
              onChange={(e) => setEmail(e.target.value)} />
          )}
        </Field>
        <Field label="Password">
          {(id) => (
            <input id={id} type="password" autoComplete="current-password" required value={password}
              onChange={(e) => setPassword(e.target.value)} />
          )}
        </Field>
        <ErrorNote error={signIn.error} />
        <button type="submit" className="primary" disabled={signIn.isPending}>
          {signIn.isPending ? "Signing in" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
