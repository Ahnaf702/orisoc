import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { createContext, useContext } from "react";

import { api, ApiError } from "./api";
import type { Session } from "./types";

export const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession needs a signed-in user");
  return session;
}

export function useCan(permission: string): boolean {
  return useSession().permissions.includes(permission);
}

export function useSessionQuery() {
  return useQuery({
    queryKey: ["session"],
    queryFn: async () => {
      try {
        return await api.get<Session>("/auth/me");
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) return null;
        throw error;
      }
    },
    staleTime: Infinity,
  });
}

/** Swap the session and forget everything that was loaded for the previous user. */
export function setSession(client: QueryClient, session: Session | null) {
  // The session query itself must stay: the mounted app listens to it.
  client.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
  client.setQueryData(["session"], session);
}

export function useSignOut() {
  const client = useQueryClient();
  return async () => {
    try {
      await api.post("/auth/logout");
    } finally {
      setSession(client, null);
    }
  };
}
