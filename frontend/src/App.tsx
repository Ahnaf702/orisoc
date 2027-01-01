import { useQuery, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { Navigate, NavLink, Route, Routes, useLocation } from "react-router-dom";

import { ErrorNote, Loading, Mark, PageBoundary } from "./components/ui";
import { api, openTenant } from "./api";
import { MustEnroll, ProofDialog } from "./pages/Account";
import { Login } from "./pages/Login";
import { chooseTheme, savedTheme } from "./theme";
import { SessionContext, useSessionQuery, useSignOut } from "./session";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Explorer = lazy(() => import("./pages/Explorer"));
const Assistant = lazy(() => import("./pages/Assistant"));
const Data = lazy(() => import("./pages/Data"));
const Account = lazy(() => import("./pages/Account"));
const Admin = lazy(() => import("./pages/Admin"));
const SecurityOverview = lazy(() => import("./pages/security/Overview"));
const Alerts = lazy(() => import("./pages/security/Alerts"));
const AlertDetail = lazy(() => import("./pages/security/AlertDetail"));
const Logs = lazy(() => import("./pages/security/Logs"));
const Detections = lazy(() => import("./pages/security/Detections"));
const Intel = lazy(() => import("./pages/security/Intel"));
const Sources = lazy(() => import("./pages/security/Sources"));
const Reports = lazy(() => import("./pages/security/Reports"));
const Live = lazy(() => import("./pages/security/Live"));
const Cases = lazy(() => import("./pages/security/Cases"));
const CaseDetail = lazy(() => import("./pages/security/CaseDetail"));
const Hunting = lazy(() => import("./pages/security/Hunting"));
const Behavior = lazy(() => import("./pages/security/Behavior"));
const Network = lazy(() => import("./pages/security/Network"));
const Inventory = lazy(() => import("./pages/security/Inventory"));
const AssetDetail = lazy(() => import("./pages/security/AssetDetail"));
const Response = lazy(() => import("./pages/security/Response"));
const SocAssistant = lazy(() => import("./pages/security/SocAssistant"));
const Integrations = lazy(() => import("./pages/security/Integrations"));
const Messages = lazy(() => import("./pages/Messages"));
const Knowledge = lazy(() => import("./pages/security/Knowledge"));
const Chains = lazy(() => import("./pages/security/Chains"));
const ChainPage = lazy(() => import("./pages/security/Chains").then((m) => ({ default: m.ChainPage })));
const AiSettings = lazy(() => import("./pages/AiSettings"));

const Access = lazy(() => import("./pages/governance/Access"));
const EvidencePage = lazy(() => import("./pages/governance/Evidence"));
const Payments = lazy(() => import("./pages/governance/Payments"));
const Assurance = lazy(() => import("./pages/governance/Assurance"));
const Playbooks = lazy(() => import("./pages/governance/Playbooks"));
const SearchBoards = lazy(() => import("./pages/governance/Boards"));
const BoardList = lazy(() => import("./pages/boards/BoardList"));
const BoardPage = lazy(() => import("./pages/boards/BoardPage"));
const Reporting = lazy(() => import("./pages/reporting/Reporting"));
const ReportPage = lazy(() => import("./pages/reporting/ReportPage"));
const Compliance = lazy(() => import("./pages/compliance/Compliance"));
const Audits = lazy(() => import("./pages/compliance/Audits"));
const AuditPage = lazy(() => import("./pages/compliance/AuditPage"));
const Onboarding = lazy(() => import("./pages/Onboarding"));
const Connect = lazy(() => import("./pages/Connect"));
const Notebooks = lazy(() => import("./pages/governance/Notebooks"));
const Duty = lazy(() => import("./pages/governance/Duty"));
const Drafts = lazy(() => import("./pages/governance/Drafts"));
const Usage = lazy(() => import("./pages/governance/Usage"));

const PAGES = [
  { path: "/security", label: "Overview", group: "Watch", needs: "soc:read", page: SecurityOverview },
  { path: "/live", label: "Live events", group: "Watch", needs: "logs:read", page: Live },
  { path: "/alerts", label: "Alerts", group: "Watch", needs: "alerts:read", page: Alerts },
  { path: "/cases", label: "Cases", group: "Watch", needs: "cases:read", page: Cases },
  { path: "/chains", label: "Attack chains", group: "Watch", needs: "alerts:read", page: Chains },
  { path: "/boards", label: "Boards", group: "Watch", needs: "dashboards:read", page: BoardList },
  { path: "/duty", label: "Duty", group: "Watch", needs: "cases:read", page: Duty },
  { path: "/assistant", label: "Assistant", group: "Investigate", needs: "assistant:use", page: SocAssistant },
  { path: "/drafts", label: "Drafts", group: "Investigate", needs: "assistant:use", page: Drafts },
  { path: "/logs", label: "Logs", group: "Investigate", needs: "logs:read", page: Logs },
  { path: "/hunting", label: "Hunting", group: "Investigate", needs: "logs:read", page: Hunting },
  { path: "/notebooks", label: "Notebooks", group: "Investigate", needs: "logs:read", page: Notebooks },
  { path: "/behavior", label: "Behavior", group: "Investigate", needs: "behavior:read", page: Behavior },
  { path: "/network", label: "Network", group: "Investigate", needs: "logs:read", page: Network },
  { path: "/knowledge", label: "Knowledge", group: "Investigate", needs: "cases:read", page: Knowledge },
  { path: "/ask", label: "Questions as SQL", group: "Analytics", needs: "assistant:use", page: Assistant },
  { path: "/detections", label: "Detections", group: "Protect", needs: "detections:read", page: Detections },
  { path: "/intel", label: "Threat intelligence", group: "Protect", needs: "intel:read", page: Intel },
  { path: "/response", label: "Response", group: "Protect", needs: "response:read", page: Response },
  { path: "/playbooks", label: "Playbooks", group: "Protect", needs: "response:read", page: Playbooks },
  { path: "/payments", label: "Payments", group: "Protect", needs: "sources:read", page: Payments },
  { path: "/inventory", label: "Assets", group: "Protect", needs: "assets:read", page: Inventory },
  { path: "/integrations", label: "Integrations", group: "Manage", needs: "sources:read", page: Integrations },
  { path: "/sources", label: "Log sources", group: "Manage", needs: "sources:read", page: Sources },
  { path: "/onboarding", label: "New sources", group: "Manage", needs: "sources:read", page: Onboarding },
  { path: "/connect", label: "MCP and API", group: "Manage", needs: "sources:read", page: Connect },
  { path: "/messages", label: "Messages", group: "Manage", needs: "sources:read", page: Messages },
  { path: "/report", label: "Quick reports", group: "Govern", needs: "soc:read", page: Reports },
  { path: "/ai-settings", label: "AI settings", group: "Manage", needs: "ai:manage", page: AiSettings },
  { path: "/access", label: "Access", group: "Govern", needs: "users:manage", page: Access },
  { path: "/compliance", label: "Compliance", group: "Govern", needs: "compliance:read", page: Compliance },
  { path: "/audits", label: "Audits", group: "Govern", needs: "reports:read", page: Audits },
  { path: "/reporting", label: "Reporting", group: "Govern", needs: "reports:read", page: Reporting },
  { path: "/evidence", label: "Evidence", group: "Govern", needs: "audit:read", page: EvidencePage },
  { path: "/assurance", label: "Assurance", group: "Govern", needs: "audit:evidence", page: Assurance },
  { path: "/usage", label: "Use and service", group: "Govern", needs: "reports:read", page: Usage },
  { path: "/admin", label: "Admin", group: "Manage", needs: "users:manage", page: Admin },
  { path: "/dashboard", label: "Dashboard", group: "Analytics", needs: "dashboards:read", page: Dashboard },
  { path: "/events", label: "Events", group: "Analytics", needs: "events:read", page: Explorer },
  { path: "/data", label: "Data", group: "Analytics", needs: "ingest:write", page: Data },
];
const GROUPS = ["Watch", "Investigate", "Protect", "Govern", "Manage", "Analytics"];
const DETAILS = [
  { path: "/boards/:id", needs: "dashboards:read", page: BoardPage },
  { path: "/search-boards", needs: "logs:read", page: SearchBoards },
  { path: "/reporting/:id", needs: "reports:read", page: ReportPage },
  { path: "/audits/:id", needs: "audit:evidence", page: AuditPage },
  { path: "/alerts/:id", needs: "alerts:read", page: AlertDetail },
  { path: "/chains/:id", needs: "alerts:read", page: ChainPage },
  { path: "/cases/:id", needs: "cases:read", page: CaseDetail },
  { path: "/inventory/:id", needs: "assets:read", page: AssetDetail },
];

/** The start of a person: the own board, the board of the role, or the first page. */
function Begin({ home, canBoards }: { home: string; canBoards: boolean }) {
  const boards = useQuery({ queryKey: ["landing"], enabled: canBoards, retry: false, queryFn: () => api.get<{ landing: string | null }>("/console-boards") });
  if (canBoards && boards.isPending) return <Loading height={400} />;
  return <Navigate to={boards.data?.landing ? `/boards/${boards.data.landing}` : home} replace />;
}

export function App() {
  const session = useSessionQuery();
  const signOut = useSignOut();
  const client = useQueryClient();
  const [theme, setTheme] = useState(savedTheme);
  const [tenant, setTenant] = useState("");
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
  if (session.data.must_enroll) return <MustEnroll onSignOut={() => void signOut()} />;

  const { user, permissions, tenants = [] } = session.data;
  const change = (slug: string) => {
    openTenant(slug === session.data?.tenant?.slug ? "" : slug);
    setTenant(slug);
    // Nothing of one tenant may stay on the screen of another.
    client.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
  };
  const pages = PAGES.filter((p) => permissions.includes(p.needs));
  const home = pages[0]?.path ?? "/dashboard";
  return (
    <SessionContext.Provider value={session.data}>
      <ProofDialog />
      <div className="shell">
        <a className="skip" href="#content">Go to the content</a>
        <nav className="rail" aria-label="Main">
          <span className="brand"><Mark />OriSOC</span>
          {tenants.length > 1 && (
            <select className="tenant" aria-label="Tenant" value={tenant || session.data.tenant?.slug} onChange={(e) => change(e.target.value)}>
              {tenants.map((t) => <option key={t.slug} value={t.slug}>{t.name}</option>)}
            </select>
          )}
          <div className="rail-links" ref={links}>
            {GROUPS.map((group) => ({ group, items: pages.filter((p) => p.group === group) }))
              .filter(({ items }) => items.length > 0)
              .map(({ group, items }) => (
                <div key={group} className="rail-group" role="group" aria-label={group}>
                  <span className="rail-title">{group}</span>
                  {items.map((p) => <NavLink key={p.path} to={p.path}>{p.label}</NavLink>)}
                </div>
              ))}
          </div>
          <div className="rail-user">
            <span>{user.display_name}</span>
            <span className="rail-role">{user.role}</span>
            <NavLink to="/account">Account</NavLink>
            <button type="button" onClick={() => {
              const next = theme === "dark" ? "light" : "dark";
              chooseTheme(next);
              setTheme(next);
            }}>
              {theme === "dark" ? "Light theme" : "Dark theme"}
            </button>
            <button type="button" onClick={() => {
              openTenant("");
              void signOut();
            }}>
              Sign out
            </button>
          </div>
        </nav>
        <main className="page" id="content" tabIndex={-1} key={tenant}>
          <PageBoundary key={pathname}><Suspense fallback={<Loading height={400} />}>
            <Routes>
              {pages.map((p) => (
                <Route key={p.path} path={p.path} element={<p.page />} />
              ))}
              {DETAILS.filter((p) => permissions.includes(p.needs)).map((p) => <Route key={p.path} path={p.path} element={<p.page />} />)}
              <Route path="/" element={<Begin home={home} canBoards={permissions.includes("dashboards:read")} />} />
              <Route path="/account" element={<Account />} />
              <Route path="*" element={<Navigate to={home} replace />} />
            </Routes>
          </Suspense></PageBoundary>
        </main>
      </div>
    </SessionContext.Provider>
  );
}
