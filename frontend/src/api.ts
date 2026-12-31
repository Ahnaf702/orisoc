import type { Filters, TimeRange } from "./types";

const BASE = "/api/v1";
let tenant = "";

/** Administrators of the first tenant can open another one. Every request then names it. */
export function openTenant(slug: string): void {
  tenant = slug;
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly requestId = "",
    readonly code = "",
  ) {
    super(message);
  }
}

interface ErrorBody {
  error?: {
    code?: string;
    message?: string;
    request_id?: string;
    details?: { field?: string; message?: string }[] | Record<string, unknown>;
  };
}

async function toError(response: Response): Promise<ApiError> {
  let message = `The server answered with an error (HTTP ${response.status}).`;
  let requestId = "";
  let code = "";
  try {
    const { error } = (await response.json()) as ErrorBody;
    if (error?.message) message = error.message;
    requestId = error?.request_id ?? "";
    code = error?.code ?? "";
    if (Array.isArray(error?.details) && error.details.length > 0) {
      const parts = error.details.map(
        (d) => `${(d.field ?? "").replace(/^(body|query)\./, "")}: ${d.message ?? ""}`,
      );
      message = `${message} ${parts.join("; ")}`;
    }
  } catch {
    // Not JSON, for example an error page from the proxy.
  }
  return new ApiError(message, response.status, requestId, code);
}

/** Asks who this is once more. Resolves to true when the person proved it. */
let askForProof: (() => Promise<boolean>) | null = null;
export function onProofNeeded(ask: (() => Promise<boolean>) | null): void {
  askForProof = ask;
}

/** Text is sent as it is, forms by the browser, and everything else as JSON. */
async function send(method: string, path: string, body?: unknown, asText = false): Promise<Response> {
  try {
    return await sendOnce(method, path, body, asText);
  } catch (error) {
    if (error instanceof ApiError && error.code === "proof_required" && askForProof && await askForProof()) {
      return sendOnce(method, path, body, asText);
    }
    throw error;
  }
}

async function sendOnce(method: string, path: string, body?: unknown, asText = false): Promise<Response> {
  const isForm = body instanceof FormData;
  const headers: Record<string, string> = { "X-Requested-With": "orisoc" };
  if (tenant) headers["X-OriSOC-Tenant"] = tenant;
  if (body !== undefined && !isForm && !asText) headers["Content-Type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(BASE + path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : isForm || asText ? (body as BodyInit) : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("The server cannot be reached. Check your connection.", 0);
  }
  if (!response.ok) throw await toError(response);
  return response;
}

async function json<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await send(method, path, body);
  return (response.status === 204 ? undefined : await response.json()) as T;
}

export const api = {
  get: <T>(path: string) => json<T>("GET", path),
  post: <T>(path: string, body?: unknown) => json<T>("POST", path, body),
  postText: async <T>(path: string, text: string) => (await (await send("POST", path, text, true)).json()) as T,
  put: <T>(path: string, body: unknown) => json<T>("PUT", path, body),
  patch: <T>(path: string, body: unknown) => json<T>("PATCH", path, body),
  delete: (path: string) => json<undefined>("DELETE", path),
};

export async function download(path: string, fileName: string, body?: unknown): Promise<void> {
  const response = await send(body === undefined ? "GET" : "POST", path, body);
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  link.click();
  URL.revokeObjectURL(url);
}

export function queryString(
  range: TimeRange,
  filters: Filters,
  extra: Record<string, string | number | null | undefined> = {},
): string {
  const params = new URLSearchParams({ start: range.start, end: range.end });
  for (const [name, values] of Object.entries(filters)) {
    for (const value of values ?? []) params.append(name, value);
  }
  for (const [name, value] of Object.entries(extra)) {
    if (value !== null && value !== undefined && value !== "") params.set(name, String(value));
  }
  return params.toString();
}

export function errorText(error: unknown): string {
  return error instanceof Error ? error.message : "Something went wrong.";
}
