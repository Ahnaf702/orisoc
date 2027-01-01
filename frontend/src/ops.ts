/** Shapes of the integration, assistant, AI settings and attack chain APIs. */
import type { Alert } from "./security";
import type { Case, JsonField } from "./soc";

export type State = "active" | "silent" | "waiting" | "failed" | "off";
export const STATES: Record<State, { kind: "good" | "bad" | "warn" | "idle"; label: string }> = {
  active: { kind: "good", label: "Working" }, silent: { kind: "warn", label: "Silent" },
  waiting: { kind: "idle", label: "No data yet" }, failed: { kind: "bad", label: "Failed" },
  off: { kind: "idle", label: "Off" },
};
export const PROBLEMS: Record<string, string> = {
  auth: "Sign-in failed", network: "Connection failed", api: "API error", data: "Data not understood",
  config: "Settings", other: "Other",
};
export interface Instance {
  id: string;
  kind: "source" | "input";
  name: string;
  way: string;
  way_title: string;
  delivers: string;
  integration: string;
  vendor: string;
  product: string;
  parser: string;
  state: State;
  health: "good" | "warning" | "bad" | "none";
  error: string;
  error_kind: string;
  failures: number;
  last_success: string | null;
  last_data: string | null;
  events_24h: number;
  unparsed_24h: number;
  partial_hour: number;
  events_per_second: number;
  delay_seconds: number | null;
  duration_ms: number;
}
export interface IntegrationOverview {
  total: number;
  states: Record<State, number>;
  events_24h: number;
  unparsed_24h: number;
  partial_hour: number;
  events_per_second: number;
  problems_24h: Record<string, number>;
  slowest_delay_seconds: number | null;
  hours: { hour: string; events: number; unparsed: number }[];
}
export interface Problem {
  ts: string;
  subject: string;
  kind: string;
  message: string;
  repeated: number;
}
export type Support = "tested" | "limited" | "generic" | "planned";
export const SUPPORT: Record<Support, { kind: "good" | "warn" | "idle"; label: string }> = {
  tested: { kind: "good", label: "Tested" }, limited: { kind: "warn", label: "Limited" },
  generic: { kind: "idle", label: "Generic" }, planned: { kind: "idle", label: "Planned" },
};
export const VERIFIED: Record<string, string> = {
  real: "Tested with the product itself, or its free edition.",
  simulated: "Tested against a server that behaves like the product. Nobody has connected the product itself yet.",
  samples: "Tested with sample records written after the documentation of the vendor.",
  no: "Not tested. It uses a shared format or protocol.",
};
export interface CatalogEntry {
  id: string;
  vendor: string;
  product: string;
  category: string;
  via: string[];
  format: string;
  normalizers: string[];
  preset: string;
  support: "native" | "profile" | "generic" | "external" | "planned";
  verified: string;
  status: Support;
  note: string;
}
export const KNOWS: Record<CatalogEntry["support"], string> = {
  native: "Own parser or input", profile: "Normalizer profile", generic: "Shared format or protocol",
  external: "Through another program", planned: "Not available yet",
};
export interface Catalog {
  entries: CatalogEntry[];
  numbers: {
    entries: number;
    vendors: number;
    status: Record<Support, number>;
    normalizers: { built_in: number; profiles: number };
  };
  categories: Record<string, string>;
  ways: Record<string, string>;
  statuses: Record<Support, string>;
}
export interface Normalizer {
  name: string;
  title: string;
  kind: "built-in" | "profile";
  version: number;
  vendor: string;
  product: string;
  covers: string;
  verified: string;
  samples: unknown[];
}
export interface EntryDetail {
  entry: CatalogEntry;
  status: string;
  ways: { way: string; title: string; input: string }[];
  normalizers: Normalizer[];
  preset: { id: string; title: string; kind: string; docs: string; needs: string; secret: string; ask: Record<string, string> } | null;
  configured: Instance[];
}
export interface Credential {
  name: string;
  description: string;
  updated_by: string;
  updated_at: string;
  used_by: string[];
}
export interface InputTest {
  id: string;
  status: "waiting" | "running" | "ok" | "failed";
  result: { message?: string; error_kind?: string; records?: number; refused?: number; preview?: unknown[]; duration_ms?: number };
}
export type Fields = Record<string, JsonField>;

export interface EventRef {
  id: string;
  timestamp: string;
  source: string;
  type: string;
  text: string;
}
export interface Evidence {
  ref: string;
  kind: string;
  title: string;
  text: string;
  first_seen: string | null;
  last_seen: string | null;
  count: number | null;
  events: EventRef[];
  sources: string[];
  query: string;
  start: string | null;
  end: string | null;
  link: string;
  columns: string[];
  rows: unknown[][];
}
export interface Statement {
  kind: "fact" | "hypothesis" | "advice" | "limit";
  text: string;
  refs: string[];
}
export interface Reply {
  status: "working" | "done" | "failed";
  question: string;
  headline: string;
  statements: Statement[];
  evidence: Evidence[];
  steps: { tool: string; title: string; arguments: Record<string, unknown>; chosen_by: "rules" | "model"; duration_ms: number; evidence: string[]; error: string }[];
  suggestions: string[];
  written_by: "rules" | "model";
  provider: string;
  model: string;
  is_local: boolean;
  note: string;
  duration_ms: number;
}
export interface Message {
  id: number;
  ts: string;
  role: "user" | "assistant";
  text: string;
  answer: Reply | null;
}
export interface Conversation {
  id: string;
  title: string;
  created_at: string;
  updated_at: string;
  messages: Message[];
}
export interface AssistantAbout {
  provider: string;
  model: string;
  is_external: boolean;
  is_local: boolean;
  shares_alerts: boolean;
  shares_events: boolean;
  hides_names: boolean;
  tools: { name: string; title: string; description: string }[];
  examples: string[];
}

export interface Provider {
  id: string | null;
  name: string;
  kind: "openai_compatible" | "anthropic";
  base_url: string;
  model: string;
  credential: string;
  is_local: boolean;
  priority: number;
  max_tokens: number;
  temperature: number | null;
  timeout_seconds: number;
  retries: number;
  revision?: string;
  region?: string;
  context_tokens?: number;
  concurrency?: number;
  requests_per_minute?: number;
  price_in?: string | number;
  price_out?: string | number;
  budget_month?: string | number;
  data_class?: string;
  purposes?: string[];
  approved_by?: string;
  approved_until?: string | null;
  cost_month?: string | number;
  json_mode: boolean;
  is_enabled: boolean;
  last_error: string;
  paused_until: string | null;
}
export interface Policy {
  use_models: boolean;
  allow_external: boolean;
  share_aggregates: boolean;
  share_alerts: boolean;
  share_events: boolean;
  share_free_text: boolean;
  hide_names: boolean;
  protected_words: string[];
  hidden_fields: string[];
  patterns: string[];
  max_requests_per_hour: number;
  max_tokens_per_day: number;
  max_cost_per_month?: string | number;
  keep_texts?: "never" | "hosted" | "always";
  keep_log_days: number;
  keep_conversations_days: number;
  updated_by: string;
  updated_at: string | null;
  is_default: boolean;
}
export interface AiLogEntry {
  id: number;
  ts: string;
  actor: string;
  purpose: string;
  provider: string;
  model: string;
  is_local: boolean;
  shared: string;
  outcome: string;
  duration_ms: number;
  tokens_in: number;
  tokens_out: number;
  request: string;
  response: string;
  revision?: string;
  decision?: string;
  failure?: string;
  cost?: string | number;
  evidence?: string[];
}

export interface Chain {
  id: string;
  title: string;
  status: "open" | "closed";
  score: number;
  first_seen: string;
  last_seen: string;
  alert_ids: string[];
  entities: Record<string, string[]>;
  stages: { tactic: string; title: string; first_seen: string; last_seen: string; techniques: string[]; rules: string[]; alert_ids: string[] }[];
  case_id: string | null;
}
export interface ChainDetail {
  chain: Chain;
  alerts: Alert[];
  case: Case | null;
}
export interface RelatedCase {
  case: Case;
  score: number;
  reasons: string[];
}
export interface Cluster {
  title: string;
  events: number;
  share: number;
  patterns: number;
  examples: string[];
  source_types: string[];
  host_count: number;
  user_count: number;
  failures: number;
  is_new: boolean;
  is_alone: boolean;
  score: number;
  reasons: string[];
  query: string;
  first_seen: string;
  last_seen: string;
}
