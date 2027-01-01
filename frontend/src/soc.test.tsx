import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { openTenant } from "./api";
import { savedTheme, showTheme } from "./theme";
import { App } from "./App";
import { fromText } from "./pages/security/Inputs";
import { quote } from "./security";
import { buildQuery, bytes, reasonParts } from "./soc";

interface Call {
  path: string;
  method: string;
  body: string;
  tenant: string | undefined;
}
const calls: Call[] = [];
type Routes = Record<string, unknown>;

function serve(routes: Routes) {
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
    const full = url.replace("/api/v1", "");
    const path = full.split("?")[0] ?? "";
    calls.push({ path: full, method: init.method ?? "", body: String(init.body), tenant: (init.headers as Record<string, string>)["X-OriSOC-Tenant"] });
    const key = `${init.method ?? ""} ${path}` in routes ? `${init.method ?? ""} ${path}` : path;
    const found = key in routes;
    const value = routes[key];
    const body = typeof value === "function" ? (value as () => unknown)() : value;
    return Promise.resolve(new Response(JSON.stringify(found ? body : { error: { message: `No ${path}` } }), { status: found ? 200 : 404 }));
  });
}
function show(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><App /></MemoryRouter></QueryClientProvider>);
}
const session = (permissions: string[], tenants = [{ slug: "default", name: "Default" }]) => ({
  user: { id: "1", email: "ana@example.com", display_name: "Ana", role: "analyst", is_active: true },
  permissions, tenant: { slug: "default", name: "Default" }, tenants,
});
const analysis = {
  subject: "Case #7", written_by: "local", model: "", note: "", limits: ["Only stored events are counted."],
  observations: [{ text: "68 failed logons", at: "2026-12-25T04:53:12Z", events: ["49847508-cb00-5f5a-9d16-bb389711de7e"], query: "action:logon" }],
  hypotheses: ["A password was guessed."], recommendations: ["Reset the password."],
};
const item = {
  id: "c1", number: 7, title: "Intrusion", description: "", severity: "critical", status: "investigating", escalation: 1, assignee: "",
  risk_score: 97, mitre: ["T1110"], resolution: "", closing_note: "", created_by: "ana@example.com", created_at: "2026-12-25T05:00:00Z",
  updated_at: "2026-12-25T05:00:00Z", closed_at: null, alert_count: 0, evidence_count: 0,
};
const caseDetail = {
  case: item, alerts: [], evidence: [], actions: [],
  activity: [{ id: 1, ts: "2026-12-25T05:01:00Z", kind: "analysis", actor: "ana@example.com", text: "Analysis", data: analysis }],
  timeline: [{ at: "2026-12-25T04:53:12Z", until: "2026-12-25T04:57:30Z", kind: "alert", title: "Brute force", ref: "a1", count: 69, severity: "high", mitre: [] }],
};
const catalog = {
  mode: "simulation", adapters: {}, programs: [],
  kinds: [{ kind: "block_ip", title: "Block an address", target: "ip", needs: [], adapters: ["simulation"], can_undo: true },
    { kind: "add_to_group", title: "Add to a group", target: "user", needs: ["group"], adapters: ["simulation"], can_undo: true }],
};
const action = {
  id: "r1", kind: "block_ip", title: "Block an address", target: "203.0.113.45", parameters: {}, reason: "Attack", mode: "live", adapter: "platform",
  status: "waiting", case_id: null, alert_id: null, requested_by: "ana@example.com", requested_at: "2026-12-25T05:00:00Z", decided_by: "", decided_at: null,
  finished_at: null, result: "", can_undo: false,
};

beforeEach(() => {
  calls.length = 0;
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
});
afterEach(() => {
  cleanup();
  openTenant("");
  vi.unstubAllGlobals();
});

describe("helpers", () => {
  it("builds searches that the server understands", () => {
    expect(buildQuery([
      { field: "action", how: "is", value: "logon, logoff" }, { field: "user", how: "not", value: "svc backup" },
      { field: "command_line", how: "contains", value: '-enc "x*' }, { field: "host", how: "starts", value: "web" }, { field: "src_ip", how: "is", value: " " },
    ], quote)).toBe('action:logon,logoff -user:"svc backup" command_line:"*-enc \\"x\\**" host:"web*"');
  });
  it("splits reasons and writes sizes", () => {
    expect(reasonParts("+15 critical importance")).toEqual({ points: "+15", text: "critical importance" });
    expect([0, 999, 1500, 2_600_000_000].map(bytes)).toEqual(["0 bytes", "999 bytes", "1.5 KB", "2.6 GB"]);
  });
  it("turns form text into the types of the schema", () => {
    expect(fromText({ type: "array" }, "a\n\n b ")).toEqual(["a", "b"]);
    expect(fromText({ type: "object" }, "name = host.name\nowner=a=b")).toEqual({ name: "host.name", owner: "a=b" });
    expect([fromText({ type: "integer" }, "9092"), fromText({ type: "boolean" }, "true")]).toEqual([9092, true]);
  });
});

describe("cases", () => {
  it("keeps observations apart from hypotheses, and closes only with a reason", async () => {
    serve({
      "/auth/me": session(["cases:read", "cases:write", "alerts:read"]), "/cases/c1": caseDetail, "/alerts/people": [], "PATCH /cases/c1": item,
    });
    show("/cases/c1");
    const observed = (await screen.findByRole("heading", { name: "Observed" })).closest("section");
    expect(within(observed as HTMLElement).getByText(/68 failed logons/)).toBeInTheDocument();
    expect(within(observed as HTMLElement).getByRole("link", { name: "49847508" })).toHaveAttribute("href", expect.stringContaining("event_id%3A49847508-cb00"));
    expect(within(observed as HTMLElement).queryByText("A password was guessed.")).toBeNull();
    await userEvent.selectOptions(screen.getByLabelText("Status"), "closed");
    await userEvent.click(screen.getByRole("button", { name: "Close case" }));
    expect(calls.some((c) => c.method === "PATCH")).toBe(false);
    await userEvent.selectOptions(screen.getByLabelText("What was it?"), "true_positive");
    await userEvent.type(screen.getByLabelText("Closing note"), "Reset");
    await userEvent.click(screen.getByRole("button", { name: "Close case" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PATCH")?.body).toBe(
      JSON.stringify({ status: "closed", resolution: "true_positive", closing_note: "Reset" })));
  });
});

describe("response", () => {
  const routes = {
    "/response/catalog": catalog, "/response/actions": [action],
    "/response/actions/r1": { action, steps: [{ ts: "2026-12-25T05:00:00Z", step: "requested", actor: "ana@example.com", details: {} }] },
  };
  it("simulates unless somebody chooses otherwise, and says so", async () => {
    serve({
      ...routes, "/auth/me": session(["response:read", "response:request"]),
      "POST /response/actions": { ...action, mode: "simulation", status: "done", result: "Simulated. Nothing was changed." },
    });
    show("/response");
    expect(await screen.findByText(/This server simulates every action/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "New action" }));
    await userEvent.selectOptions(await screen.findByLabelText("Action"), "add_to_group");
    await userEvent.type(screen.getByLabelText("Account"), "bob");
    await userEvent.type(screen.getByLabelText("Group"), "Blocked");
    await userEvent.type(screen.getByLabelText("Reason"), "Taken over");
    expect(screen.queryByText("This platform")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Simulate" }));
    expect(await screen.findByText("Simulated. Nothing was changed.")).toBeInTheDocument();
    const sent = JSON.parse(calls.find((c) => c.method === "POST")?.body ?? "{}") as Record<string, unknown>;
    expect(sent).toMatchObject({ kind: "add_to_group", adapter: "simulation", target: "bob", parameters: { group: "Blocked" } });
  });
  it("shows the decision only to people who may approve", async () => {
    serve({ ...routes, "/auth/me": session(["response:read"]) });
    show("/response");
    await userEvent.click(await screen.findByRole("button", { name: "Block an address" }));
    expect(await screen.findByText("Asked for")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull();
    cleanup();
    serve({ ...routes, "/auth/me": session(["response:read", "response:approve"]), "/response/blocklists": {} });
    show("/response");
    await userEvent.click(await screen.findByRole("button", { name: "Block an address" }));
    expect(await screen.findByRole("button", { name: "Approve and carry out" })).toBeInTheDocument();
    expect(screen.getByText(/another person has to decide/)).toBeInTheDocument();
  });
});

describe("tenants", () => {
  it("names the opened tenant in every request and forgets the other one", async () => {
    const page = { cases: [item], total: 1, page: 1, page_size: 50, by_status: {} };
    let first = true;
    serve({
      "/auth/me": session(["cases:read"], [{ slug: "default", name: "Default" }, { slug: "acme", name: "Acme" }]),
      "/cases": () => (first ? page : { ...page, cases: [], total: 0 }),
    });
    show("/cases");
    expect(await screen.findByText("Intrusion")).toBeInTheDocument();
    first = false;
    calls.length = 0;
    await userEvent.selectOptions(screen.getByLabelText("Tenant"), "acme");
    expect(await screen.findByText(/No cases match/)).toBeInTheDocument();
    expect(screen.queryByText("Intrusion")).toBeNull();
    expect(calls.length).toBeGreaterThan(0);
    expect(calls.every((c) => c.tenant === "acme")).toBe(true);
  });
});

describe("theme", () => {
  it("is sky blue until somebody chooses, and only a choice is remembered", async () => {
    localStorage.clear();
    serve({ "/auth/me": session(["cases:read"]), "/cases": { cases: [], total: 0, page: 1, page_size: 50, by_status: {} } });
    show("/cases");
    await userEvent.click(await screen.findByRole("button", { name: "Dark theme" }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(localStorage.getItem("orisoc-theme")).toBe("dark");
    expect(savedTheme()).toBe("dark"); // a choice of an earlier version stays
    await userEvent.click(screen.getByRole("button", { name: "Light theme" }));
    expect(document.documentElement.dataset.theme).toBe("light");
    localStorage.clear();
    showTheme(savedTheme());
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(localStorage.getItem("orisoc-theme")).toBeNull();
  });
});
