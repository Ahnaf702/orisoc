import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";
import { describe as describeRule } from "./pages/security/Detections";
import { fromLines, mapFromLines, mapToLines, toLines } from "./pages/security/Parsers";
import { allDays } from "./pages/security/Report";
import { ago, duration, evidenceLabel, evidenceRange, fieldQuery, foldSeries, logLink, quote } from "./security";

type Reply = { status?: number; body: unknown };
const calls: { path: string; method: string; body: string }[] = [];

function serve(routes: Record<string, (body: string) => Reply>) {
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
    const full = url.replace("/api/v1", "");
    const path = full.split("?")[0] ?? "";
    calls.push({ path: full, method: init.method ?? "", body: String(init.body) });
    const reply = routes[`${init.method ?? ""} ${path}`] ?? routes[path];
    const { status = 200, body } = reply?.(String(init.body)) ?? { status: 404, body: { error: { message: `No ${path}` } } };
    return Promise.resolve(new Response(status === 204 ? null : JSON.stringify(body), { status }));
  });
}

function show(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
}

const permissions = [
  "dashboards:read", "soc:read", "logs:read", "alerts:read", "alerts:write", "detections:read", "intel:read",
  "sources:read", "exports:read",
];
const analyst = {
  user: { id: "1", email: "ana@example.com", display_name: "Ana", role: "analyst", is_active: true }, permissions,
};
const alert = {
  id: "a1", rule_id: "r1", rule_name: "Successful logon after brute force", title: "Successful logon after brute force: 203.0.113.45",
  description: "Five failed logons and then a successful one.", severity: "critical", status: "new", assignee: "",
  mitre: ["T1110.001"], first_seen: "2026-12-25T10:00:00Z", last_seen: "2026-12-25T10:05:00Z", event_count: 69,
  entities: { src_ip: ["203.0.113.45"], user: ["deploy"] },
  evidence: [{ label: "Step 1", query: "action:logon src_ip:203.0.113.45", start: "2026-12-25T10:00:00Z", end: "2026-12-25T10:05:00Z", count: 69 }],
  threat_score: 0, confidence: 85, risk_score: 100, risk_reasons: ["+85 severity critical", "+15 pay-01 has critical importance"], created_at: "2026-12-25T10:06:00Z", acknowledged_at: null, closed_at: null,
};
const row = {
  event_id: "e1", timestamp: "2026-12-25T10:00:00Z", severity: "low", message: "Failed password for root", user: "root",
  src_ip: "203.0.113.45", dst_ip: "", dst_port: 0, host: "web01", source_name: "Linux servers", threat_indicator: "",
};
const logPage = {
  rows: [row], total: 1, page: 1, page_size: 50, last_page: 1, elapsed_ms: 4, rows_read: 10,
  histogram: { interval: "hour", buckets: ["2026-12-25T10:00:00Z"], counts: [1] },
};

beforeEach(() => {
  calls.length = 0;
  // jsdom has no modal dialogs.
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("search text", () => {
  it.each([
    ["alice", "alice"],
    ["10.0.0.5", "10.0.0.5"],
    ["two words", '"two words"'],
    ["-x", '"-x"'],
    ["a,b", '"a,b"'],
    ["*", '"\\*"'],
    ['say "hi"', '"say \\"hi\\""'],
  ])("quotes %s", (value, expected) => {
    expect(quote(value)).toBe(expected);
  });
  it("builds terms and links", () => {
    expect(fieldQuery("user", "x y", true)).toBe('-user:"x y"');
    expect(logLink("a b", { start: "s", end: "e" })).toBe("/logs?q=a+b&start=s&end=e");
  });
  it("does not count what was not counted", () => {
    expect(evidenceLabel({ label: "Events", count: 1 })).toBe("Events, 1 event");
    expect(evidenceLabel({ label: "Everything about web01", count: 0 })).toBe("Everything about web01");
  });

  it("includes the last event of the evidence", () => {
    expect(evidenceRange({ start: "2026-12-25T10:00:00Z", end: "2026-12-25T10:05:00.250Z" }).end)
      .toBe("2026-12-25T10:05:00.251Z");
  });
});

describe("small helpers", () => {
  it("writes durations and ages", () => {
    expect([null, 0.4, 12, 120, 5000].map(duration)).toEqual(["No data", "Under a minute", "12 min", "2.0 hours", "3.5 days"]);
    const now = Date.parse("2026-12-25T12:00:00Z");
    expect(ago("2026-12-25T11:59:30Z", now)).toBe("Just now");
    expect(ago("2026-12-25T11:20:00Z", now)).toBe("40 min ago");
    expect(ago(null)).toBe("Never");
  });
  it("adds small series together", () => {
    const series = Object.fromEntries("abcdefghi".split("").map((n, i) => [n, [10 - i, 1]]));
    const folded = foldSeries(series, 6);
    expect(folded.map((s) => s.name)).toEqual(["a", "b", "c", "d", "e", "f", "Other"]);
    expect(folded.at(-1)?.values).toEqual([4 + 3 + 2, 3]);
    expect(foldSeries({ a: [1], b: [2] })).toHaveLength(2);
  });
  it("shows quiet days", () => {
    const range = { start: "2026-12-23T00:00:00Z", end: "2026-12-25T09:00:00Z" };
    expect(allDays([{ name: "2026-12-24", count: 3 }], range).map((d) => d.count)).toEqual([0, 3, 0]);
  });
  it("describes rules in words", () => {
    expect(describeRule({ type: "threshold", query: "x", group_by: ["src_ip"], metric: "distinct", field: "user", threshold: 8, window_minutes: 10 }))
      .toBe("8 or more different values of user for one src_ip within 10 minutes");
  });
  it("keeps parser settings when they are edited as lines", () => {
    const fields = { src_ip: "client.ip", user: "who" };
    expect(fromLines(toLines(fields))).toEqual(fields);
    const map = { outcome: { DENIED: "failure", OK: "success" }, action: { in: "logon" } };
    expect(mapFromLines(mapToLines(map))).toEqual(map);
    expect(fromLines("\n  a=b = c \n")).toEqual({ a: "b = c" });
  });
});

describe("navigation", () => {
  it("opens the security overview first and hides pages without permission", async () => {
    serve({ "/auth/me": () => ({ body: analyst }) });
    show("/");
    const nav = await screen.findByRole("navigation");
    await waitFor(() => expect(within(nav).getByRole("link", { name: "Overview" })).toHaveClass("active"));
    expect(within(nav).getByRole("link", { name: "Log sources" })).toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "Admin" })).toBeNull();
  });
});

describe("log search", () => {
  it("sends the search from the address and adds a filter from an event", async () => {
    serve({
      "/auth/me": () => ({ body: analyst }),
      "/logs/search": () => ({ body: logPage }),
      "/logs/fields": () => ({ body: [{ name: "src_ip", type: "ip", description: "Source", groupable: true }] }),
      "/logs/values": () => ({ body: { field: "src_ip", values: [["203.0.113.45", 1]], total: 1 } }),
      "/logs/e1": () => ({ body: { ...row, raw: "<38>original", fields: { auth_method: "password" } } }),
    });
    show("/logs?q=action:logon&start=2026-12-25T00:00:00Z&end=2026-12-25T12:00:00Z");
    await userEvent.click(await screen.findByRole("button", { name: /^25 Dec( 2026)?, 10:00:00$/ }, { timeout: 4000 }));
    expect(await screen.findByText("<38>original")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Without user root", hidden: true }));
    await waitFor(() => expect(screen.getByLabelText("Search")).toHaveValue("action:logon -user:root"));
    const last = calls.filter((c) => c.path === "/logs/search").at(-1);
    expect(JSON.parse(last?.body ?? "{}")).toMatchObject({
      query: "action:logon -user:root", range: { start: "2026-12-25T00:00:00Z", end: "2026-12-25T12:00:00Z" },
    });
  });

  it("shows why a search is wrong", async () => {
    serve({
      "/auth/me": () => ({ body: analyst }),
      "/logs/search": () => ({ status: 400, body: { error: { message: "There is no field named usr." } } }),
      "/logs/fields": () => ({ body: [] }),
    });
    show("/logs?q=usr:x");
    expect(await screen.findByRole("alert")).toHaveTextContent("There is no field named usr.");
  });
});

describe("alert", () => {
  const summary = {
    text: "69 matching events.", written_by: "local", model: "", note: "",
    findings: [{ label: "What the matching events are", sql: "SELECT 1", columns: ["action", "events"], rows: [["logon", 69]] }],
  };
  const detail = (activity: unknown[] = []) => ({
    alert, related: [],
    activity: [
      { id: "1", ts: "2026-12-25T10:06:00Z", kind: "created", actor: "detection", text: "Raised", data: { response: "Reset the password." } },
      ...activity,
    ],
  });

  it("shows the evidence and the queries behind a summary", async () => {
    let written = false;
    serve({
      "/auth/me": () => ({ body: analyst }),
      "/alerts/a1": () => ({
        body: detail(written ? [{ id: "2", ts: "2026-12-25T10:07:00Z", kind: "summary", actor: "ana", text: "", data: summary }] : []),
      }),
      "/alerts/people": () => ({ body: [{ email: "ana@example.com", name: "Ana" }] }),
      "/logs/search": () => ({ body: logPage }),
      "/alerts/a1/summary": () => {
        written = true;
        return { body: summary };
      },
    });
    show("/alerts/a1");
    expect(await screen.findByText("Reset the password.", undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(await screen.findByText("Failed password for root")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Write summary" }));
    expect(await screen.findByText("69 matching events.")).toBeInTheDocument();
    expect(screen.getByText("SELECT 1")).toBeInTheDocument();
    expect(screen.getByText("What the matching events are")).toBeInTheDocument();
  });

  it("saves only what changed", async () => {
    serve({
      "/auth/me": () => ({ body: analyst }),
      "GET /alerts/a1": () => ({ body: detail() }),
      "PATCH /alerts/a1": () => ({ body: alert }),
      "/alerts/people": () => ({ body: [{ email: "ana@example.com", name: "Ana" }] }),
      "/logs/search": () => ({ body: logPage }),
    });
    show("/alerts/a1");
    const save = await screen.findByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    await userEvent.selectOptions(screen.getByLabelText("Status"), "investigating");
    await userEvent.type(screen.getByLabelText("Note"), "Checking");
    await userEvent.click(save);
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(JSON.parse(calls.find((c) => c.method === "PATCH")?.body ?? "{}")).toEqual({ status: "investigating", note: "Checking" });
  });
});
