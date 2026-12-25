import { lazy, Suspense, useEffect, useRef } from "react";
import { Navigate, NavLink, Route, Routes, useLocation } from "react-router-dom";

import { ErrorNote, Loading } from "./components/ui";
import { Login } from "./pages/Login";
import { SessionContext, useSessionQuery, useSignOut } from "./session";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Explorer = lazy(() => import("./pages/Explorer"));
const Assistant = lazy(() => import("./pages/Assistant"));
const Data = lazy(() => import("./pages/Data"));
const Admin = lazy(() => import("./pages/Admin"));
const SecurityOverview = lazy(() => import("./pages/security/Overview"));
const Alerts = lazy(() => import("./pages/security/Alerts"));
const AlertDetail = lazy(() => import("./pages/security/AlertDetail"));
const Logs = lazy(() => import("./pages/security/Logs"));
const Detections = lazy(() => import("./pages/security/Detections"));
const Intel = lazy(() => import("./pages/security/Intel"));
const Sources = lazy(() => import("./pages/security/Sources"));
const Report = lazy(() => import("./pages/security/Report"));

const PAGES = [
  { path: "/security", label: "Overview", group: "Security", needs: "soc:read", page: SecurityOverview },
  { path: "/alerts", label: "Alerts", group: "Security", needs: "alerts:read", page: Alerts },
  { path: "/logs", label: "Logs", group: "Security", needs: "logs:read", page: Logs },
  { path: "/detections", label: "Detections", group: "Security", needs: "detections:read", page: Detections },
  { path: "/intel", label: "Threat intelligence", group: "Security", needs: "intel:read", page: Intel },
  { path: "/sources", label: "Log sources", group: "Security", needs: "sources:read", page: Sources },
  { path: "/report", label: "Report", group: "Security", needs: "soc:read", page: Report },
  { path: "/dashboard", label: "Dashboard", group: "Analytics", needs: "dashboards:read", page: Dashboard },
  { path: "/events", label: "Events", group: "Analytics", needs: "events:read", page: Explorer },
  { path: "/data", label: "Data", group: "Analytics", needs: "ingest:write", page: Data },
  { path: "/ask", label: "Ask", group: "Both", needs: "assistant:use", page: Assistant },
  { path: "/admin", label: "Admin", group: "Both", needs: "users:manage", page: Admin },
];
const GROUPS = ["Security", "Analytics", "Both"];

export function App() {
  const session = useSessionQuery();
  const signOut = useSignOut();
  const { pathname } = useLocation();
  const links = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // On a phone the links scroll sideways, and the current one can be outside the screen.
    links.current?.querySelector(".active")?.scrollIntoView?.({ block: "nearest", inline: "center" });
  }, [pathname, session.data]);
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
  const home = pages[0]?.path ?? "/dashboard";
  return (
    <SessionContext.Provider value={session.data}>
      <div className="shell">
        <nav className="rail" aria-label="Main">
          <span className="brand">Eventscope</span>
          <div className="rail-links" ref={links}>
            {GROUPS.map((group) => ({ group, items: pages.filter((p) => p.group === group) }))
              .filter(({ items }) => items.length > 0)
              .map(({ group, items }) => (
                <div key={group} className="rail-group" role="group" aria-label={group === "Both" ? "Tools" : group}>
                  {group !== "Both" && <span className="rail-title">{group}</span>}
                  {items.map((p) => <NavLink key={p.path} to={p.path}>{p.label}</NavLink>)}
                </div>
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
              {permissions.includes("alerts:read") && <Route path="/alerts/:id" element={<AlertDetail />} />}
              <Route path="*" element={<Navigate to={home} replace />} />
            </Routes>
          </Suspense>
        </main>
      </div>
    </SessionContext.Provider>
  );
}
