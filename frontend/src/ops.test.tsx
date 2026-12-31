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
    const value = routes[key];
    const body = typeof value === "function" ? (value as () => unknown)() : value;
    return Promise.resolve(new Response(JSON.stringify(key in routes ? body : { error: { message: `No ${path}` } }), { status: key in routes ? 200 : 404 }));
  });
}
function show(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><App /></MemoryRouter></QueryClientProvider>);
}
const session = (...permissions: string[]) => ({
  user: { id: "1", email: "ana@example.com", display_name: "Ana", role: "analyst", is_active: true },
  permissions, tenant: { slug: "default", name: "Default" }, tenants: [{ slug: "default", name: "Default" }],
});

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

const EVENT = "49847508-cb00-5f5a-9d16-bb389711de7e";
const reply = {
  status: "done", question: "q", headline: "14 of 20 logons failed.", written_by: "rules", provider: "mock", model: "built-in rules",
  is_local: true, note: "", duration_ms: 1200, suggestions: ["Is there lateral movement?"],
  statements: [
    { kind: "fact", text: "alice failed 14 times.", refs: ["e1"] },
    { kind: "hypothesis", text: "The password may have been guessed.", refs: ["e1"] },
    { kind: "advice", text: "Ask alice.", refs: [] }, { kind: "limit", text: "Clocks can be wrong.", refs: [] },
  ],
  evidence: [{
    ref: "e1", kind: "events", title: "Failed logons", text: "14 events", first_seen: "2026-12-25T04:53:12Z", last_seen: "2026-12-25T04:57:12Z", count: 14,
    events: [{ id: EVENT, timestamp: "2026-12-25T04:53:12Z", source: "Windows domain", type: "windows", text: "Logon failed by alice" }],
    sources: ["Windows domain"], query: "action:logon user:alice", start: "2026-12-25T00:00:00Z", end: "2026-12-26T00:00:00Z", link: "", columns: [], rows: [],
  }],
  steps: [{ tool: "suspicious_logons", title: "Suspicious logons", arguments: {}, chosen_by: "rules", duration_ms: 90, evidence: ["e1"], error: "" }],
};
const about = {
  provider: "mock", model: "built-in rules", is_external: false, is_local: false, shares_alerts: false, shares_events: false, hides_names: true,
  tools: [], examples: ["Which open alerts are critical?"],
};

describe("assistant", () => {
  it("asks about an alert and shows facts, guesses and evidence apart", async () => {
    const user = userEvent.setup();
    let state = "working";
    serve({
      "/auth/me": session("assistant:use"), "/assistant/info": about, "GET /assistant/conversations": [],
      "POST /assistant/conversations": { id: "c1", title: "t", messages: [] },
      "/assistant/conversations/c1": () => ({
        id: "c1", title: "t", created_at: "2026-12-25T05:00:00Z", updated_at: "2026-12-25T05:00:00Z",
        messages: [{ id: 1, ts: "2026-12-25T05:00:00Z", role: "user", text: "What happened?", answer: null },
          { id: 2, ts: "2026-12-25T05:00:00Z", role: "assistant", text: "", answer: { ...reply, status: state } }],
      }),
    });
    show("/assistant?alert=a1");
    await user.type(await screen.findByLabelText("Your question"), "What happened?{Enter}");
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({ question: "What happened?", alert_id: "a1" });
    expect(await screen.findByText("Suspicious logons…")).toBeTruthy();
    state = "done";
    expect(await screen.findByText("14 of 20 logons failed.", {}, { timeout: 3000 })).toBeTruthy();
    const observed = screen.getByRole("heading", { name: "Observed" }).closest("section");
    const guesses = screen.getByRole("heading", { name: "May mean" }).closest("section");
    expect(within(observed as HTMLElement).getByText(/alice failed 14 times/)).toBeTruthy();
    expect(within(observed as HTMLElement).queryByText(/guessed/)).toBeNull();
    expect(within(guesses as HTMLElement).getByText(/may have been guessed/)).toBeTruthy();
    await user.click(within(observed as HTMLElement).getByRole("button", { name: "Show evidence e1" }));
    expect(screen.getByRole("link", { name: EVENT.slice(0, 8) }).getAttribute("href")).toContain(`event_id%3A${EVENT}`);
    expect(screen.getByRole("link", { name: "Open all 14 events" }).getAttribute("href")).toContain("action%3Alogon");
    await user.click(screen.getByRole("button", { name: "Is there lateral movement?" }));
    await waitFor(() => expect(calls.at(-1)?.path === "/assistant/conversations/c1/messages" || calls.some((c) => c.path.endsWith("/c1/messages"))).toBe(true));
  });
  it("says where a model runs and what it gets", async () => {
    serve({ "/auth/me": session("assistant:use"), "/assistant/conversations": [],
      "/assistant/info": { ...about, is_external: true, model: "big-model", shares_alerts: true } });
    show("/assistant");
    expect(await screen.findByText(/big-model runs at another company. It gets the question and summaries of alerts/)).toBeTruthy();
  });
});

const entry = {
  id: "acme-edr", vendor: "Acme", product: "EDR", category: "endpoint", via: ["rest", "syslog"], format: "JSON", normalizers: ["acme"],
  preset: "acme-edr", support: "profile", verified: "samples", status: "limited", note: "",
};
const kinds = [{
  kind: "http", title: "Web API", delivers: "logs", version: 1,
  schema: { required: ["url"], properties: { url: { type: "string", default: "" }, auth_file: { type: "string", default: "" } } },
}];
const instance = {
  id: "i1", kind: "input", name: "Acme cloud", way: "http", way_title: "Web API", delivers: "logs", integration: "acme-edr", vendor: "Acme", product: "EDR",
  parser: "acme", state: "failed", health: "bad", error: "The server refused the key.", error_kind: "auth", failures: 3, last_success: null, last_data: null,
  events_24h: 0, unparsed_24h: 0, partial_hour: 0, events_per_second: 0, delay_seconds: null, duration_ms: 20,
};

describe("integrations", () => {
  const base = {
    "/integrations/overview": {
      total: 1, states: { active: 0, silent: 0, waiting: 0, failed: 1, off: 0 }, events_24h: 0, unparsed_24h: 0, partial_hour: 0, events_per_second: 0,
      problems_24h: { auth: 3, network: 0 }, slowest_delay_seconds: null, hours: [],
    },
    "/integrations": [instance], "/inputs": [], "/inputs/catalog": kinds, "/credentials": [],
    "/integrations/catalog": {
      entries: [entry, { ...entry, id: "other", vendor: "Other", product: "Firewall", category: "firewall", status: "generic" }],
      numbers: { entries: 2, vendors: 2, status: { tested: 0, limited: 1, generic: 1, planned: 0 }, normalizers: { built_in: 1, profiles: 1 } },
      categories: { endpoint: "Endpoint protection", firewall: "Firewalls" }, ways: { rest: "API that OriSOC asks", syslog: "Syslog" },
      statuses: { tested: "a", limited: "b", generic: "c", planned: "d" },
    },
    "/integrations/catalog/acme-edr": {
      entry, status: "", ways: [{ way: "rest", title: "API that OriSOC asks", input: "http" }, { way: "syslog", title: "Syslog", input: "" }], normalizers: [],
      preset: { id: "acme-edr", title: "Acme alerts", kind: "http", docs: "https://acme.example", needs: "A key", secret: "API key", ask: { host: "Host name" } },
      configured: [],
    },
  };
  it("shows why an integration fails", async () => {
    serve({ ...base, "/auth/me": session("sources:read") });
    show("/integrations");
    expect(await screen.findByText(/Sign-in failed: The server refused the key/)).toBeTruthy();
    expect(screen.getByText("1 failed, 0 silent")).toBeTruthy();
  });
  it("connects a product with a preset, stores the key and tests the connection", async () => {
    const user = userEvent.setup();
    serve({
      ...base, "/auth/me": session("sources:read", "sources:write", "tenants:manage"), "PUT /credentials/acme-key": {},
      "POST /integrations/presets/acme-edr/settings": { kind: "http", settings: { url: "https://x.acme.example/alerts", auth_file: "acme-key" } },
      "POST /inputs/test": { id: "t1" },
      "/inputs/tests/t1": { id: "t1", status: "ok", result: { message: "Connected. 2 records were read.", preview: ["one"] } },
      "POST /inputs": {},
    });
    show("/integrations?view=catalog");
    await user.selectOptions(await screen.findByLabelText("All categories"), "endpoint");
    expect(screen.queryByText("Firewall")).toBeNull();
    await user.click(screen.getByRole("button", { name: "EDR" }));
    await user.type(await screen.findByLabelText("Host name"), "x.acme.example");
    await user.type(screen.getByLabelText("Name of the credential"), "acme-key");
    await user.type(screen.getByLabelText("API key"), "secret-1");
    await user.click(screen.getByRole("button", { name: "Continue to the settings" }));
    expect((await screen.findByLabelText<HTMLInputElement>("URL")).value).toBe("https://x.acme.example/alerts");
    expect(calls.find((c) => c.path === "/credentials/acme-key")?.body).toMatchObject({ value: "secret-1" });
    await user.click(screen.getByRole("button", { name: "Test the connection" }));
    expect(await screen.findByText("Connected. 2 records were read.")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Save input" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/inputs")).toBe(true));
    expect(calls.find((c) => c.method === "POST" && c.path === "/inputs")?.body).toMatchObject({ integration: "acme-edr", kind: "http" });
  });
});

describe("AI settings", () => {
  const policy = {
    use_models: true, allow_external: true, share_aggregates: false, share_alerts: false, share_events: false, share_free_text: false, hide_names: true, protected_words: [], hidden_fields: [], patterns: [],
    max_requests_per_hour: 0, max_tokens_per_day: 0, keep_log_days: 90, keep_conversations_days: 90, updated_by: "", updated_at: null, is_default: true,
  };
  it("changes what may leave", async () => {
    const user = userEvent.setup();
    serve({ "/auth/me": session("ai:manage"), "/ai/policy": policy, "PUT /ai/policy": policy, "/ai/providers": [], "/ai/usage": { providers: [] } });
    show("/ai-settings");
    await user.click(await screen.findByRole("button", { name: "Policy" }));
    await user.click(await screen.findByLabelText("Share summaries of alerts and cases"));
    await user.type(screen.getByLabelText("Fields that are never sent"), "command_line, message");
    await user.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toMatchObject({ share_alerts: true, share_events: false, hidden_fields: ["command_line", "message"] }));
    await user.click(screen.getByLabelText("Allow hosted models"));
    expect(screen.getByLabelText<HTMLInputElement>("Share fields of single events").disabled).toBe(true);
  });
  it("hides provider changes from those who cannot make them", async () => {
    serve({ "/auth/me": session("ai:manage"), "/ai/policy": policy, "/ai/providers": [], "/ai/usage": { providers: [] } });
    show("/ai-settings");
    expect(await screen.findByText(/Only an administrator of the platform can change providers/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add provider" })).toBeNull();
  });
});

describe("attack chains", () => {
  it("lists stages in order and opens the chain", async () => {
    serve({
      "/auth/me": session("alerts:read"),
      "/chains": [{ id: "ch1", title: "Discovery to exfiltration around web01", status: "open", score: 90, first_seen: "2026-12-25T04:00:00Z", last_seen: "2026-12-25T06:00:00Z",
        alert_ids: ["a", "b", "c"], entities: { host: ["web01"] }, case_id: null,
        stages: ["Discovery", "Credential access", "Exfiltration"].map((title) => ({ tactic: title, title, first_seen: "", last_seen: "", techniques: [], rules: [], alert_ids: [] })) }],
    });
    show("/chains");
    expect((await screen.findByRole("link", { name: /Discovery to exfiltration/ })).getAttribute("href")).toBe("/chains/ch1");
    expect(within(screen.getByRole("main")).getAllByRole("listitem").map((i) => i.textContent)).toEqual(["Discovery", "Credential access", "Exfiltration"]);
  });
});
