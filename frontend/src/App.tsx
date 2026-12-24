import { lazy, Suspense } from "react";
import { Navigate, NavLink, Route, Routes } from "react-router-dom";

import { ErrorNote, Loading } from "./components/ui";
import { Login } from "./pages/Login";
import { SessionContext, useSessionQuery, useSignOut } from "./session";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Explorer = lazy(() => import("./pages/Explorer"));
const Assistant = lazy(() => import("./pages/Assistant"));
const Data = lazy(() => import("./pages/Data"));
const Admin = lazy(() => import("./pages/Admin"));

const PAGES = [
  { path: "/dashboard", label: "Dashboard", needs: "dashboards:read", page: Dashboard },
  { path: "/events", label: "Events", needs: "events:read", page: Explorer },
  { path: "/ask", label: "Ask", needs: "assistant:use", page: Assistant },
  { path: "/data", label: "Data", needs: "ingest:write", page: Data },
  { path: "/admin", label: "Admin", needs: "users:manage", page: Admin },
];

export function App() {
  const session = useSessionQuery();
  const signOut = useSignOut();
  if (session.isPending) return <Loading height={400} />;
  if (session.isError) {
    return (
      <main className="page">
        <ErrorNote error={session.error} retry={() => void session.refetch()} />
      </main>
    );
  }
  if (!session.data) return <Login />;

  const { user, permissions } = session.data;
  const pages = PAGES.filter((p) => permissions.includes(p.needs));
  return (
    <SessionContext.Provider value={session.data}>
      <div className="shell">
        <nav className="rail" aria-label="Main">
          <span className="brand">Eventscope</span>
          <div className="rail-links">
            {pages.map((p) => (
              <NavLink key={p.path} to={p.path}>
                {p.label}
              </NavLink>
            ))}
          </div>
          <div className="rail-user">
            <span>{user.display_name}</span>
            <span className="rail-role">{user.role}</span>
            <button type="button" onClick={() => void signOut()}>
              Sign out
            </button>
          </div>
        </nav>
        <main className="page">
          <Suspense fallback={<Loading height={400} />}>
            <Routes>
              {pages.map((p) => (
                <Route key={p.path} path={p.path} element={<p.page />} />
              ))}
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
            </Routes>
          </Suspense>
        </main>
      </div>
    </SessionContext.Provider>
  );
}
