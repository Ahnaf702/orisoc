import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";
import { dayProblems } from "./pages/governance/Payments";
import { EXAMPLE } from "./pages/governance/Playbooks";
import { bytes, inWords } from "./pages/governance/Usage";

const calls: { path: string; method: string; body: Record<string, unknown> | undefined }[] = [];
function show(path: string, permissions: string[], routes: Record<string, unknown>, role = "admin") {
  const session = { user: { id: "1", email: "ana@example.com", display_name: "Ana", role, is_active: true }, permissions, tenant: { slug: "default", name: "Default" }, tenants: [{ slug: "default", name: "Default" }] };
  const known: Record<string, unknown> = { "/auth/me": session, ...routes };
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
    const full = url.replace("/api/v1", "");
    const plain = full.split("?")[0] ?? "";
    const method = init.method ?? "GET";
    calls.push({ path: full, method, body: init.body ? JSON.parse(String(init.body)) as Record<string, unknown> : undefined });
    const key = `${method} ${plain}` in known ? `${method} ${plain}` : plain;
    const found = known[key] as { refused?: object } | undefined;
    return Promise.resolve(new Response(JSON.stringify(found?.refused ?? found ?? { error: { message: `No ${plain}` } }), { status: found === undefined ? 404 : found?.refused ? 409 : 200 }));
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><App /></MemoryRouter></QueryClientProvider>);
}
const sent = (method: string, path: string) => calls.find((c) => c.method === method && c.path.startsWith(path));
beforeEach(() => {
  calls.length = 0;
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  Element.prototype.scrollIntoView = vi.fn();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const stored = (name: string, data: object, more = {}) => ({ id: name, name, status: "active", version: 3, data, created_by: "ben@example.com", created_at: "2027-01-01T08:00:00Z", updated_by: "ben@example.com", updated_at: "2027-01-01T08:00:00Z", ...more });

describe("words", () => {
  it("says what is wrong with a day", () => {
    expect(dayProblems({ figures: { stored: 8, records: 8, duplicates: 1, missing: 3, gaps: [[4, 5], [9, 9]], late: 0, clock_ahead: 2, out_of_order: 0, wrong: ["3 numbers are missing."], claim: null } }))
      .toEqual(["3 numbers are missing.", "Missing numbers: 4 to 5, 9", "1 came twice", "2 from a clock that is ahead"]);
  });
  it("gives a range for the disks, and no figure without enough days", () => {
    expect(inWords({ state: "unknown", why: "It needs 14 days of figures, and there are 3.", free_bytes: 1, total_bytes: 2 })).toMatch(/needs 14 days/);
    expect(inWords({ state: "grows", bytes_a_day: 2e9, earliest_days: 20, likely_days: 50, latest_days: 90, free_bytes: 1e11, total_bytes: 2e11 })).toBe("The free space is likely used in 50 days. After fast and slow days: between 20 and 90 days. It grows by about 2 GB a day.");
    expect(bytes(0)).toBe("0 B");
  });
});

describe("Access", () => {
  it("approves a request for rights and shows who decided", async () => {
    show("/access", ["users:manage"], {
      "/access/elevations": [{ id: "e1", email: "omid@example.com", permissions: ["response:approve"], reason: "Night of the update", ticket: "CHG-7", minutes: 60, status: "waiting", requested_at: "2027-01-01T08:00:00Z", decided_by: "", ends_at: null, reviewed_by: "", review_note: "" }],
      "POST /access/elevations/e1/decision": {},
    });
    await userEvent.click(await screen.findByRole("button", { name: "Approve" }));
    await waitFor(() => expect(sent("POST", "/access/elevations/e1/decision")?.body).toEqual({ approve: true }));
  });
  it("needs a reason to keep an account", async () => {
    show("/access", ["users:manage"], {
      "/access/elevations": [], "/access/reviews": [{ id: "r1", title: "First quarter", due_at: "2027-01-14T00:00:00Z", created_by: "ana@example.com", closed_at: null, items: 1, open: 1, removed: 0 }],
      "/access/reviews/r1": [{ id: "i1", kind: "account", subject: "lena@example.com", role: "analyst", facts: { permissions: ["logs:read"], unused: true, second_factor: false }, decision: "", note: "", decided_by: "", done: false }],
      "POST /access/reviews/items/i1": {},
    });
    await userEvent.click(await screen.findByRole("button", { name: "Reviews" }));
    await userEvent.click(await screen.findByRole("button", { name: "First quarter" }));
    expect(await screen.findByText("Not used for 60 days")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Keep" }));
    await userEvent.type(await screen.findByLabelText("Why it is still needed"), "Back from leave");
    await userEvent.click(screen.getAllByRole("button", { name: "Keep" }).at(-1) as HTMLElement);
    await waitFor(() => expect(sent("POST", "/access/reviews/items/i1")?.body).toEqual({ note: "Back from leave", decision: "keep" }));
  });
});

describe("Evidence", () => {
  it("shows a changed copy of a hold", async () => {
    show("/evidence", ["audit:read", "users:manage"], {
      "/evidence/holds": [{ id: "h1", name: "Order 12", reason: "Order of the court", reference: "12/2027", query: "user:lena", from_ts: "2026-12-01T00:00:00Z", to_ts: "2026-12-31T00:00:00Z", status: "active", events: 42, created_by: "ana@example.com", release_by: "", release_why: "", released_by: "", problem: "" }],
      "POST /evidence/holds/h1/verify": { is_intact: false, events: 41, problems: ["Of the copy of 2027-01-01, 41 of 42 events exist."], checked_at: "2027-01-01T09:00:00Z" },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Check" }));
    expect(await screen.findByText(/41 of 42 events exist/)).toBeTruthy();
  });
});

describe("Playbooks", () => {
  it("does not let the writer put a playbook into use", async () => {
    const draft = stored("Lock an account", EXAMPLE, { status: "draft", updated_by: "ana@example.com" });
    show("/playbooks", ["response:read", "response:request", "response:approve"], { "/playbooks": { paused: false, playbooks: [draft], runs: [] } });
    await userEvent.click(await screen.findByRole("button", { name: "Lock an account" }));
    expect(await screen.findByText("Another person puts it into use.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Put it into use" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "List" }));
    expect(screen.getByRole("button", { name: "Did the person do this?" })).toBeTruthy();
    expect(screen.getByText("No: Lock the account")).toBeTruthy();
  });
  it("answers the question of a run", async () => {
    const run = { id: "r1", name: "Lock an account", version: 2, status: "waiting", step: "ask", wake_at: null, case_id: null, started_by: "platform", started_at: "2027-01-01T08:00:00Z", finished_at: null, result: "" };
    show("/playbooks", ["response:read", "response:request"], { "/playbooks": { paused: true, playbooks: [], runs: [run] }, "/playbooks/runs/r1": { run, definition: EXAMPLE, steps: [] }, "POST /playbooks/runs/r1/answer": run });
    expect(await screen.findByText(/All playbooks are stopped/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Lock an account" }));
    await userEvent.click(await screen.findByRole("button", { name: "Yes" }));
    await waitFor(() => expect(sent("POST", "/playbooks/runs/r1/answer")?.body).toEqual({ step: "ask", answer: "Yes" }));
  });
});

const draft = {
  id: "d1234567", workflow: "triage", subject: "Locked", status: "open", created_at: "2027-01-01T08:00:00Z", provider: "", model: "",
  content: { summary: "Two failures, then a success.", facts: [{ text: "69 events", refs: ["E1"] }], hypotheses: [{ text: "Guessed password", refs: ["E1"] }], missing: ["No logs of the VPN"], checks: [], limits: [], searches: ["user:lena"], evidence: [{ ref: "E1", kind: "events", title: "Sign-ins", text: "69", query: "user:lena", link: "", start: null, end: null }], abstained: false, removed: 1, written_by: "model", provider: "Local", model: "m", prompt_version: "abc", note: "" },
};
describe("Drafts", () => {
  it("separates facts from guesses and needs a decision", async () => {
    show("/drafts", ["assistant:use"], { "/assistant/workflows": [{ name: "triage", title: "Alert triage", task: "Is it harmful?", allowed: true }], "/assistant/drafts": [draft], "POST /assistant/drafts/d1234567/decision": draft });
    await userEvent.click(await screen.findByRole("button", { name: "Alert triage: Locked" }));
    expect(await screen.findByText("Not proven. Check them.")).toBeTruthy();
    expect(screen.getByText(/1 statements without evidence were taken out/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Accept" }));
    await waitFor(() => expect(sent("POST", "/assistant/drafts/d1234567/decision")?.body).toEqual({ status: "accepted" }));
  });
});

describe("Hosted models", () => {
  it("are not used before somebody approved them", async () => {
    const provider = { id: "p1", name: "Hosted", kind: "openai_compatible", base_url: "https://models.example", model: "m-1", credential: "", is_local: false, priority: 1, max_tokens: 100, temperature: null, timeout_seconds: 9, retries: 0, json_mode: true, is_enabled: true, last_error: "", paused_until: null, approved_by: "", approved_until: null, purposes: [], data_class: "" };
    show("/ai-settings", ["ai:manage", "tenants:manage"], { "/ai/providers": [provider], "/ai/usage": { providers: [] }, "POST /ai/providers/p1/approve": provider });
    expect(await screen.findByText("Not approved")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Approve" }));
    const form = (await screen.findByText(/gets data of this tenant/)).closest("form") as HTMLElement;
    await userEvent.type(within(form).getByLabelText("Until (UTC)"), "2027-06-01T00:00");
    await userEvent.click(within(form).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(sent("POST", "/ai/providers/p1/approve")?.body).toMatchObject({ data_class: "question", until: "2027-06-01T00:00:00Z", terms: { training: "unknown" } }));
  });
});

describe("Exports", () => {
  it("offers to ask when a second person is needed", async () => {
    const page = { rows: [], total: 5000, page: 1, page_size: 50, last_page: 1, elapsed_ms: 1, rows_read: 1, histogram: { interval: "hour", buckets: [], counts: [] } };
    show("/logs?q=user:lena&start=2026-12-01T00:00:00Z&end=2026-12-31T00:00:00Z", ["logs:read", "exports:read"], {
      "/logs/search": page, "/logs/fields": [], "/logs/values": { field: "user", values: [], total: 0 }, "POST /logs/export": { refused: { error: { code: "approval_required", message: "An export of 5,000 events needs the approval of a second person." } } },
      "GET /logs/export/requests": [], "POST /logs/export/requests": { id: "x", records: 5000 },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Export CSV" }, { timeout: 4000 }));
    await userEvent.type(await screen.findByLabelText("What you need the file for"), "For the yearly audit");
    await userEvent.click(screen.getByRole("button", { name: "Ask for this export" }));
    await waitFor(() => expect(sent("POST", "/logs/export/requests")?.body).toMatchObject({ reason: "For the yearly audit", query: { query: "user:lena" } }));
  });
});

describe("Alerts", () => {
  it("asks for a reason when several are closed at once", async () => {
    const one = (id: string) => ({ id, rule_id: "r", rule_name: "R", title: `Alert ${id}`, description: "", severity: "low", status: "new", assignee: "", mitre: [], first_seen: "2027-01-01T08:00:00Z", last_seen: "2027-01-01T08:00:00Z", event_count: 1, entities: {}, evidence: [], threat_score: 0, confidence: 1, risk_score: 1, risk_reasons: [], created_at: "2027-01-01T08:00:00Z", acknowledged_at: null, closed_at: null });
    show("/alerts", ["alerts:read", "alerts:write"], { "/alerts": { alerts: [one("a"), one("b")], total: 2, page: 1, page_size: 50, open_by_severity: { low: 2 } }, "/alerts/people": [], "POST /alerts/bulk": { changed: 2, problems: [] } });
    await userEvent.click(await screen.findByLabelText("Choose all alerts of this page"));
    await userEvent.selectOptions(screen.getByLabelText("New status"), "false_positive");
    expect(screen.getByLabelText("Note")).toBeRequired();
    await userEvent.type(screen.getByLabelText("Note"), "Test of the scanner");
    await userEvent.click(screen.getByRole("button", { name: "Change them" }));
    await waitFor(() => expect(sent("POST", "/alerts/bulk")?.body).toEqual({ ids: ["a", "b"], change: { status: "false_positive", note: "Test of the scanner" } }));
    expect(await screen.findByText("2 alerts changed")).toBeTruthy();
  });
});

describe("Controls", () => {
  it("keeps the details that the form does not show", async () => {
    const control = { id: "c1", framework: "SOC 2", edition: "2017", control: "CC6.1", title: "Only known people", owner: "ana@example.com", in_scope: true, evidence: { sources: [], rules: [], searches: [] }, exceptions: "", review_days: 90, reviewed_at: null, reviewed_by: "", details: { objective: "Nobody unknown", risk: "", category: "access", nature: "both", frequency: "continuous", systems: ["OriSOC"], population: "accounts_created", outside: "" } };
    show("/report?tab=controls", ["soc:read", "reports:read", "reports:write"], { "/controls": [control], "/controls/c1/evidence": { control, state: "mapped", from: "2027-01-01T00:00:00Z", to: "2027-01-02T00:00:00Z", gaps: [], next_review: null, sources: [], rules: [], searches: [] }, "PUT /controls/c1": control });
    await userEvent.click(await screen.findByRole("button", { name: "CC6.1" }));
    await userEvent.click(await screen.findByRole("button", { name: "Change" }));
    await userEvent.type(await screen.findByLabelText("Risk"), "Data is read");
    await userEvent.click(screen.getByRole("button", { name: "Save control" }));
    await waitFor(() => expect(sent("PUT", "/controls/c1")?.body).toMatchObject({ details: { ...control.details, risk: "Data is read" } }));
  });
});

describe("An auditor", () => {
  it("sees only the evidence of the own period", async () => {
    show("/", ["audit:evidence"], {
      "/assurance/engagements": [{ name: "SOC 2, 2026", period_start: "2026-10-01T00:00:00Z", period_end: "2027-01-01T00:00:00Z", access_until: "2027-02-01T00:00:00Z" }],
      "/assurance": { statement: "This shows evidence. It is no statement about compliance.", controls: [{ control: { id: "c1", framework: "SOC 2", control: "CC6.1", title: "Access", owner: "" }, tests: [], gaps: ["Nobody tested the operation."], state: "gaps" }], companies: [], counts: { tested: 0, gaps: 1, out_of_scope: 0 } },
    }, "auditor");
    expect(await screen.findByText("Nobody tested the operation.")).toBeTruthy();
    expect(within(screen.getByRole("navigation")).getAllByRole("link").map((l) => l.textContent)).toEqual(["Assurance", "Account"]);
    expect(sent("GET", "/assurance?")?.path).toContain("start=2026-10-01T00%3A00%3A00Z&end=2027-01-01T00%3A00%3A00Z");
  });
});
