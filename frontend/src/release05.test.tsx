import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";

const calls: { path: string; method: string; body: unknown }[] = [];
function serve(routes: Record<string, unknown>) {
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
    const full = url.replace("/api/v1", "");
    const path = full.split("?")[0] ?? "";
    const method = init.method ?? "GET";
    calls.push({ path: full, method, body: init.body ? JSON.parse(String(init.body)) as unknown : undefined });
    const key = `${method} ${path}` in routes ? `${method} ${path}` : path;
    return Promise.resolve(new Response(JSON.stringify(key in routes ? routes[key] : { error: { message: `No ${path}` } }), { status: key in routes ? 200 : 404 }));
  });
}
function show(path: string, permissions: string[], routes: Record<string, unknown>) {
  const session = {
    user: { id: "1", email: "ana@example.com", display_name: "Ana", role: "analyst", is_active: true },
    permissions, tenant: { slug: "default", name: "Default" }, tenants: [{ slug: "default", name: "Default" }],
  };
  serve({ "/auth/me": session, ...routes });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><App /></MemoryRouter></QueryClientProvider>);
}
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
const sent = (method: string, path: string) => calls.find((c) => c.method === method && c.path.startsWith(path));

const document = {
  id: "d1", title: "Answer phishing", kind: "runbook", body: "Reset the token.", owner: "ana@example.com", needs: "cases:read", valid_until: null,
  revision: 2, status: "draft", approved_by: "", updated_by: "ben@example.com", updated_at: "2026-12-30T10:00:00Z",
};

describe("Knowledge", () => {
  it("lets somebody else than the author approve", async () => {
    show("/knowledge?id=d1", ["cases:read", "cases:write"], { "/documents": [document], "POST /documents/d1/approve": {} });
    await userEvent.click(await screen.findByRole("button", { name: "Approve" }));
    await waitFor(() => expect(sent("POST", "/documents/d1/approve")).toBeTruthy());
  });
  it("does not offer that to the author", async () => {
    show("/knowledge?id=d1", ["cases:read", "cases:write"], { "/documents": [{ ...document, updated_by: "ana@example.com" }] });
    expect(await screen.findByText("Somebody else has to approve your text.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  });
});

const channel = { id: "c1", name: "Team", kind: "email", recipients: ["soc@example.com"], credential: "", is_enabled: true };
const settings = { channels: [channel], routes: [], silences: [], has_mail: true, server_webhook: false, figures: { waiting: 0, failed: 1 } };

describe("Messages", () => {
  it("shows a failed test with its reason and adds a route", async () => {
    show("/messages", ["sources:read", "sources:write"], {
      "/messages/settings": settings, "POST /messages/channels/c1/test": { id: "m", channel: "Team", status: "failed", problem: "The mail server refused the message (550)." },
      "POST /messages/routes": [],
    });
    expect(await screen.findByText("1 messages of the last day failed")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Send test" }));
    expect(await screen.findByText(/refused the message \(550\)/)).toBeTruthy();
    await userEvent.selectOptions(screen.getByLabelText("Channel"), "c1");
    await userEvent.click(screen.getByRole("button", { name: "Add route" }));
    await waitFor(() => expect(sent("POST", "/messages/routes")?.body).toMatchObject({ topic: "alert", min_severity: "high", channel_id: "c1" }));
  });
  it("is only for reading without the right to change", async () => {
    show("/messages", ["sources:read"], { "/messages/settings": settings });
    expect(await screen.findByText("soc@example.com")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add channel" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Send test" })).toBeNull();
  });
});

const logic = { type: "threshold", query: "user:a", group_by: [], metric: "count", field: "", threshold: 1, window_minutes: 5 };
const proposal = {
  id: "p1", rule_id: "r1", kind: "tuning", title: "Exception for Scanner", reason: "4 of 5 harmless alerts", base: { logic, exceptions: [] },
  proposed: { logic, exceptions: [{ query: "host:scanner01", reason: "x", owner: "ana@example.com", expires: "2027-03-01" }] },
  evidence: { alerts: [{ id: "a1", title: "Scan by svc-scan" }], enough_data: false },
  comparison: {
    from: "", to: "", hours: 720, before: 5, after: 0, unchanged: 0, added: 0, removed: 5, added_examples: [], removed_examples: [],
    per_day_before: 0.2, per_day_after: 0, ms_before: 4, ms_after: 5, lost_confirmed: [{ alert_id: "a9", title: "Real attack" }],
  },
  status: "open", created_by: "OriSOC", created_at: "2026-12-30T10:00:00Z", decided_by: "", decided_at: null, decision: "", trial_until: null, trial_hits: [],
};

describe("Proposals", () => {
  const rights = ["detections:read", "detections:write"];
  const open = async (status = "open") => {
    show("/detections", rights, {
      "/detections": [], "/detection-proposals": [{ ...proposal, status }], "/detection-proposals/p1": { ...proposal, status },
      "POST /detection-proposals/p1/approve": {}, "POST /detection-proposals/p1/reject": {},
    });
    await userEvent.click(await screen.findByRole("button", { name: "Proposals" }));
    await userEvent.click(await screen.findByRole("button", { name: "Exception for Scanner" }));
    return within(await screen.findByRole("dialog"));
  };
  it("says which real alert would be missed, and needs a word about it", async () => {
    const dialog = await open();
    expect(await dialog.findByText("Real attack")).toBeTruthy();
    await userEvent.click(dialog.getByLabelText(/I looked at the confirmed alerts/));
    await userEvent.click(dialog.getByRole("button", { name: "Approve and turn on" }));
    await waitFor(() => expect(sent("POST", "/detection-proposals/p1/approve")?.body).toEqual({ note: "", accept_lost: true }));
  });
  it("rejects only with a reason", async () => {
    const dialog = await open();
    const reject = await dialog.findByRole("button", { name: "Reject" });
    expect(reject).toHaveProperty("disabled", true);
    await userEvent.type(dialog.getByLabelText("Note"), "Hides an attack");
    await userEvent.click(reject);
    await waitFor(() => expect(sent("POST", "/detection-proposals/p1/reject")?.body).toEqual({ note: "Hides an attack" }));
  });
  it("shows what an import would do before it does it", async () => {
    show("/detections", rights, {
      "/detections": [], "/detection-proposals": [],
      "POST /detection-proposals/sigma": [{ title: "Odd one", source_id: "1", result: "unsupported", problems: ["Not supported: the modifier re of X"], warnings: [], query: "", similar: [] }],
    });
    await userEvent.click(await screen.findByRole("button", { name: "Proposals" }));
    await userEvent.click(await screen.findByRole("button", { name: "Import Sigma rules" }));
    await userEvent.type(screen.getByLabelText("Or the text"), "title: x");
    await userEvent.click(screen.getByRole("button", { name: "Show what would happen" }));
    expect(await screen.findByText(/the modifier re of X/)).toBeTruthy();
    expect(sent("POST", "/detection-proposals/sigma")?.body).toMatchObject({ dry_run: true });
  });
});

describe("Coverage", () => {
  it("tells a live technique from one that only has a rule", async () => {
    const technique = { mapped: 1, tested: 1, states: {}, rules: 1, gap: "" };
    show("/detections", ["detections:read"], {
      "/detections": [], "/detections/coverage": { tactics: { "initial-access": "Initial access" }, rule_states: {}, techniques: { "initial-access": [
        { id: "T1078", name: "Valid accounts", state: "live", ...technique }, { id: "T1190", name: "Public application", state: "no_data", ...technique },
      ] } },
      "/hunts/techniques/T1190": { id: "T1190", name: "Public application", tactics: [], link: "https://x.example", rules: [{ id: "r" }] },
      "/detections/health": [{ rule_id: "r", code: "O", name: "Web attack", mitre: ["T1190"], state: "no_data", is_tested: true, source_types: [], needs: ["url"], last_run: null, gap: "No event of the last 24 hours can match category:web." }],
    });
    await userEvent.click(await screen.findByRole("button", { name: "ATT&CK coverage" }));
    await userEvent.click(await screen.findByRole("button", { name: /Public application/ }));
    expect(await screen.findByText(/can match category:web/)).toBeTruthy();
  });
});

const caseItem = {
  id: "k1", number: 7, title: "Export", description: "", severity: "high", status: "investigating", escalation: 1, assignee: "ana@example.com", risk_score: 50, mitre: [],
  resolution: "", closing_note: "", created_by: "ana@example.com", created_at: "2026-12-30T10:00:00Z", updated_at: "2026-12-30T10:00:00Z", closed_at: null, alert_count: 0, evidence_count: 0,
};

describe("Service levels and controls", () => {
  it("pauses the time of a case with a reason", async () => {
    show("/cases/k1", ["cases:read", "cases:write"], {
      "/cases/k1": { case: caseItem, alerts: [], evidence: [], activity: [], actions: [], timeline: [] }, "/cases/k1/related": [],
      "/cases/k1/service-levels": { is_enabled: true, pauses: [], timers: [{ step: "contain", target: 60, minutes: 90, state: "overdue", at: null }] },
      "POST /cases/k1/pause": {}, "POST /cases/k1/steps/contain": {},
    });
    expect(await screen.findByText("1 h 30 min")).toBeTruthy();
    await userEvent.type(screen.getByLabelText("Why does it wait?"), "Provider");
    await userEvent.click(screen.getByRole("button", { name: "Pause the time" }));
    await waitFor(() => expect(sent("POST", "/cases/k1/pause")?.body).toEqual({ reason: "Provider" }));
  });
  it("shows what is missing for a control, and lets nobody review that", async () => {
    const control = { id: "x", framework: "PCI DSS", edition: "4.0.1", control: "10.2.1", title: "Logs are on", owner: "", in_scope: true, evidence: { sources: ["Shop"], rules: [], searches: [] }, exceptions: "", review_days: 90, reviewed_at: null, reviewed_by: "" };
    show("/report?tab=controls", ["soc:read", "reports:read", "reports:write"], {
      "/controls": [control],
      "/controls/x/evidence": { control, state: "insufficient", from: "2026-12-01T00:00:00Z", to: "2026-12-31T00:00:00Z", gaps: ["Shop is silent now."], next_review: null, sources: [{ name: "Shop", events: 5, state: "silent" }], rules: [], searches: [] },
    });
    await userEvent.click(await screen.findByRole("button", { name: "10.2.1" }));
    expect(await screen.findByText("Shop is silent now.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "I reviewed this evidence" })).toHaveProperty("disabled", true);
  });
});
