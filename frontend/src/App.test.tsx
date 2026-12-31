import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";

type Reply = { status?: number; body: unknown };
const calls: { path: string; method: string; headers: Record<string, string>; body: string }[] = [];

function serve(routes: Record<string, (body: string) => Reply>) {
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
    const path = url.replace("/api/v1", "").split("?")[0] ?? "";
    calls.push({ path, method: init.method ?? "", headers: init.headers as Record<string, string>, body: String(init.body) });
    const reply = routes[path]?.(String(init.body)) ?? { status: 404, body: { error: { message: "Not found" } } };
    return Promise.resolve(new Response(JSON.stringify(reply.body), { status: reply.status ?? 200 }));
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

const user = { id: "1", email: "a@example.com", display_name: "Ana", role: "analyst", is_active: true };
const analyst = { user, permissions: ["dashboards:read", "events:read", "assistant:use", "ingest:write"] };
const answered = {
  status: "answered", question: "q", title: "Net revenue by country", explanation: "US leads.",
  explained_by: "local", assumptions: ["Last 7 days"], sql: "SELECT country\nFROM analytics.events",
  columns: ["country", "net_revenue"], rows: [["US", 75], ["GB", 25]], truncated: false,
  chart: { kind: "bar", x: "country", y: ["net_revenue"], group: "" }, elapsed_ms: 3, rows_read: 10,
  clarification: null, message: "",
};

beforeEach(() => {
  calls.length = 0;
  Element.prototype.scrollIntoView = vi.fn();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("sign in", () => {
  it("shows the server's message when the password is wrong", async () => {
    serve({
      "/auth/me": () => ({ status: 401, body: {} }),
      "/auth/login": () => ({ status: 401, body: { error: { message: "The email or password is wrong." } } }),
    });
    show("/");
    await userEvent.type(await screen.findByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "nope");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The email or password is wrong.");
  });
});

describe("second factor", () => {
  it("asks for the code after the password, and sends both", async () => {
    let tries = 0;
    serve({
      "/auth/me": () => ({ status: 401, body: {} }),
      "/auth/options": () => ({ body: { passwords: true, sso: "Example ID" } }),
      "/auth/login": () => (tries++ ? { body: analyst } : { status: 401, body: { error: { code: "second_factor_required", message: "Enter the code" } } }),
    });
    show("/");
    expect(await screen.findByRole("link", { name: "Example ID" })).toHaveAttribute("href", "/api/v1/auth/sso/start?tenant=default");
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "a long password");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await userEvent.type(await screen.findByLabelText("Code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(calls.filter((c) => c.path === "/auth/login")[1]?.body).toContain('"code":"123456"'));
  });

  it("shows nothing but the setup to a role that needs one", async () => {
    serve({
      "/auth/me": () => ({ body: { ...analyst, must_enroll: true } }),
      "/auth/second-factor": () => ({ body: { secret: "ABCDEFGH", qr: "<svg/>" } }),
      "/auth/second-factor/confirm": () => ({ body: { recovery_codes: ["AAAAA-BBBBB"] } }),
    });
    show("/alerts");
    expect(await screen.findByRole("heading", { name: "Set up a second factor" })).toBeInTheDocument();
    expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
    await userEvent.type(await screen.findByLabelText("Code that the app shows"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
    expect(await screen.findByText("AAAAA-BBBBB")).toBeInTheDocument();
  });
});

describe("sign out", () => {
  it("returns to the sign-in page", async () => {
    serve({
      "/auth/me": () => ({ body: analyst }),
      "/auth/logout": () => ({ body: null }),
      "/assistant/info": () => ({ body: { provider: "mock", is_external: false } }),
    });
    show("/ask");
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
    expect(calls.some((c) => c.path === "/auth/logout" && c.method === "POST")).toBe(true);
  });
});

describe("navigation", () => {
  it("shows only the pages that the role may open", async () => {
    serve({ "/auth/me": () => ({ body: { user: { ...user, role: "viewer" }, permissions: ["dashboards:read"] } }) });
    show("/admin");
    expect(await screen.findByRole("link", { name: "Dashboard" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Ask" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Admin" })).not.toBeInTheDocument();
  });
});

describe("assistant", () => {
  it("asks for clarification, then answers with a chart and the SQL", async () => {
    serve({
      "/auth/me": () => ({ body: analyst }),
      "/assistant/info": () => ({ body: { provider: "mock", is_external: false } }),
      "/assistant/ask": (body) =>
        JSON.parse(body).question === "Top customers"
          ? { body: { ...answered, status: "clarification", sql: "", clarification: { question: "Rank by what?", options: ["By revenue"] } } }
          : { body: answered },
    });
    show("/ask");
    await userEvent.type(await screen.findByLabelText("Your question"), "Top customers");
    await userEvent.click(screen.getByRole("button", { name: "Ask" }));
    await userEvent.click(await screen.findByRole("button", { name: "By revenue" }));
    expect(await screen.findByText("US leads.")).toBeInTheDocument();
    expect(screen.getByText("$75")).toBeInTheDocument();
    expect(screen.getByText(/FROM analytics.events/)).toBeInTheDocument();

    const asked = calls.filter((c) => c.path === "/assistant/ask");
    expect(asked[0]?.headers["X-Requested-With"]).toBe("orisoc");
    expect(JSON.parse(asked[1]?.body ?? "").history[0].clarification).toBe("Rank by what?");
  });

  it("shows text from the data as text, never as markup", async () => {
    const hostile = '<img src=x onerror="alert(1)">';
    serve({
      "/auth/me": () => ({ body: analyst }),
      "/assistant/info": () => ({ body: { provider: "mock", is_external: false } }),
      "/assistant/ask": () => ({ body: { ...answered, rows: [[hostile, 1], ["b", 2]] } }),
    });
    show("/ask");
    await userEvent.type(await screen.findByLabelText("Your question"), "Anything{Enter}");
    expect(await screen.findByText(hostile)).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
  });
});

describe("events", () => {
  it("goes back to page one when the search changes", async () => {
    const page = { rows: [{ event_id: "e1", timestamp: "2026-01-01T00:00:00Z", event_name: "api_request", status: "ok" }], total: 120, page: 1, page_size: 50, last_page: 3 };
    serve({
      "/auth/me": () => ({ body: analyst }),
      "/meta": () => ({ body: { metrics: [], dimensions: [], values: {} } }),
      "/events/search": (body) => ({ body: { ...page, page: JSON.parse(body).page } }),
    });
    show("/events");
    await userEvent.click(await screen.findByRole("button", { name: "Next" }));
    await screen.findByText(/Page 2 of 3/);
    await userEvent.type(screen.getByLabelText("Search text"), "timeout{Enter}");
    await waitFor(() => {
      const last = JSON.parse(calls.filter((c) => c.path === "/events/search").at(-1)?.body ?? "{}");
      expect(last).toMatchObject({ page: 1, search: "timeout" });
    });
  });
});
