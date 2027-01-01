/** Shapes of the cases, assets, hunting, behavior, network, response, report and input APIs. */
import type { Alert, Severity } from "./security";
import type { Interval, TimeRange } from "./types";

export const CASE_STATUSES = ["open", "investigating", "contained", "closed"] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];
export const CASE_LABELS: Record<CaseStatus, string> = {
  open: "Open", investigating: "Investigating", contained: "Contained", closed: "Closed",
};
export const RESOLUTIONS = {
  true_positive: "Real incident", false_positive: "False positive", benign: "Real but harmless", duplicate: "Duplicate",
  inconclusive: "Not enough to decide",
} as const;
export const LEVELS: Record<number, string> = { 1: "Tier 1", 2: "Tier 2", 3: "Incident management" };

export interface Case {
  id: string;
  number: number;
  title: string;
  description: string;
  severity: Severity;
  status: CaseStatus;
  escalation: number;
  assignee: string;
  risk_score: number;
  mitre: string[];
  resolution: keyof typeof RESOLUTIONS | "";
  closing_note: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  alert_count: number;
  evidence_count: number;
  compartment?: string;
}
export interface CasePage {
  cases: Case[];
  total: number;
  page: number;
  page_size: number;
  by_status: Partial<Record<CaseStatus, number>>;
}
export interface Observation {
  text: string;
  at: string | null;
  events: string[];
  query: string;
}
export interface Analysis {
  subject: string;
  observations: Observation[];
  hypotheses: string[];
  recommendations: string[];
  limits: string[];
  written_by: "local" | "model";
  model: string;
  note: string;
}
export interface Entry {
  id: number;
  ts: string;
  kind: string;
  actor: string;
  text: string;
  data: Record<string, unknown>;
}
export interface Evidence {
  id: string;
  kind: "event" | "indicator" | "link" | "text";
  title: string;
  content: Record<string, unknown>;
  sha256: string;
  added_by: string;
  added_at: string;
}
export interface Action {
  id: string;
  kind: string;
  title: string;
  target: string;
  parameters: Record<string, unknown>;
  reason: string;
  mode: "simulation" | "live";
  adapter: string;
  status: "waiting" | "running" | "done" | "failed" | "rejected" | "expired" | "rolled_back";
  case_id: string | null;
  alert_id: string | null;
  requested_by: string;
  requested_at: string;
  decided_by: string;
  decided_at: string | null;
  finished_at: string | null;
  result: string;
  can_undo: boolean;
}
export interface CaseDetail {
  case: Case;
  alerts: Alert[];
  evidence: Evidence[];
  activity: Entry[];
  actions: Action[];
  timeline: { at: string; until?: string; kind: string; title: string; [key: string]: unknown }[];
}
export interface ActionKind {
  kind: string;
  title: string;
  target: string;
  needs: string[];
  adapters: string[];
  can_undo: boolean;
}
export interface ActionCatalog {
  mode: "simulation" | "live";
  adapters: Record<string, string>;
  programs: string[];
  kinds: ActionKind[];
}

export const ASSET_KINDS: Record<string, string> = {
  server: "Server", workstation: "Workstation", network: "Network device", mobile: "Mobile", cloud: "Cloud",
  application: "Application", database: "Database", ot_controller: "OT controller", ot_station: "OT station",
  iot: "IoT", unknown: "Unknown",
};
export const CRITICALITY: Record<number, string> = { 1: "Low", 2: "Normal", 3: "High", 4: "Critical" };
export interface AssetInput {
  name: string;
  kind: string;
  environment: "it" | "ot";
  ip_addresses: string[];
  mac_addresses: string[];
  os: string;
  hardware: string;
  owner: string;
  location: string;
  criticality: number;
  tags: string[];
  external_id: string;
}
export interface Asset extends AssetInput {
  id: string;
  source: string;
  is_confirmed: boolean;
  first_seen: string;
  last_seen: string | null;
  software_count: number;
  open_vulnerabilities: number;
  exploited: number;
  highest_cvss: number | null;
  risk_score: number;
  risk_reasons: string[];
}
export interface AssetPage {
  assets: Asset[];
  total: number;
  page: number;
  page_size: number;
  unconfirmed: number;
}
export interface AssetDetail {
  asset: Asset;
  software: { name: string; version: string; vendor: string; seen_at: string }[];
  vulnerabilities: {
    cve: string; title: string; cvss: number | null; exploited: boolean; status: "open" | "accepted" | "fixed";
    source: string; found_at: string; fixed_at: string | null; origin: "scanner" | "inferred"; confidence: number; evidence: string;
  }[];
  depends_on: { id: string; name: string; note: string }[];
  used_by: { id: string; name: string; note: string }[];
  history: { ts: string; actor: string; changes: Record<string, unknown> }[];
  groups: string[];
}
export interface ImportReport {
  created: number;
  updated: number;
  unchanged: number;
  errors: string[];
}

export type EntityKind = "user" | "host" | "address";
export interface EntityRisk {
  kind: EntityKind;
  entity: string;
  score: number;
  reasons: string[];
  day: string;
  history: [string, number][];
}
export interface Anomaly {
  id: string;
  kind: EntityKind;
  entity: string;
  model: string;
  feature: string;
  day: string;
  observed: number;
  expected: number;
  score: number;
  confidence: number;
  explanation: string;
  query: string;
  mitre: string[];
  first_seen: string;
  last_seen: string;
}

export interface NetworkOverview {
  range: TimeRange;
  interval: Interval;
  buckets: string[];
  series: Record<"outbound" | "inbound" | "internal" | "denied", number[]>;
  totals: Record<"connections" | "bytes" | "devices" | "destinations" | "denied" | "known_bad", number>;
  talkers: { address: string; connections: number; bytes: number; peers: number; country: string }[];
  destinations: { address: string; connections: number; bytes: number; peers: number; country: string }[];
  protocols: { name: string; connections: number; bytes: number }[];
  ports: { port: number; connections: number; bytes: number; sources: number }[];
  risky: { port: number; service: string; direction: string; connections: number; sources: number; targets: number }[];
  scanners: { address: string; hour: string; ports: number; targets: number; connections: number; denied: number }[];
  known_bad: { indicator: string; source: string; score: number; connections: number; devices: number; bytes: number }[];
  new_devices: { id: string; name: string; source: string; first_seen: string; last_seen: string | null }[];
}
export interface Relations {
  links: {
    source: string; target: string; connections: number; bytes: number; ports: number[]; direction: string; threat: number;
  }[];
  names: Record<string, string>;
}

export interface SavedSearch {
  id: string;
  name: string;
  query: string;
  note: string;
  is_shared: boolean;
  owner: string;
}
export interface Template {
  title: string;
  question: string;
  query: string;
  mitre: string[];
  group: string;
}
export type CoverageState = "live" | "degraded" | "failing" | "no_data" | "off" | "none";
export interface Coverage {
  tactics: Record<string, string>;
  techniques: Record<string, { id: string; name: string; rules: number; mapped: number; tested: number; state: CoverageState; states: Partial<Record<CoverageState, number>>; gap: string }[]>;
  rule_states: Partial<Record<CoverageState, number>>;
}

export interface ReportInfo {
  id: string;
  kind: string;
  title: string;
  starts_at: string;
  ends_at: string;
  created_by: string;
  created_at: string;
}
export const REPORT_KINDS: Record<string, string> = {
  executive: "Executive", technical: "Threat detection", compliance: "Compliance evidence", assets: "Assets and vulnerabilities",
};
export interface Schedule {
  id: string;
  name: string;
  kind: string;
  period: "daily" | "weekly" | "monthly";
  hour: number;
  is_enabled: boolean;
  next_run: string;
}

export interface JsonField {
  type?: string;
  title?: string;
  default?: unknown;
  enum?: string[];
  const?: string;
  minimum?: number;
  maximum?: number;
  items?: { type?: string };
  additionalProperties?: unknown;
}
export interface InputKind {
  kind: string;
  title: string;
  delivers: "logs" | "indicators" | "assets";
  version: number;
  schema: { properties: Record<string, JsonField>; required?: string[] };
}
export interface InputInfo {
  id: string;
  name: string;
  kind: string;
  settings: Record<string, unknown>;
  is_enabled: boolean;
  status: string;
  error: string;
  events: number;
  last_run: string | null;
  integration: string;
}
export interface RoutingRule {
  id: string;
  name: string;
  query: string;
  action: "drop" | "retain" | "tag" | "aggregate" | "forward";
  position: number;
  days: number;
  tag: string;
  host: string;
  port: number;
  protocol: "udp" | "tcp";
  is_enabled: boolean;
}
export interface RoleInfo {
  name: string;
  description: string;
  permissions: string[];
  is_builtin: boolean;
}
export interface Tenant {
  slug: string;
  name: string;
  status: "pending" | "active" | "suspended";
  eps_limit: number;
}

const units = ["bytes", "KB", "MB", "GB", "TB", "PB"];
export function bytes(value: number): string {
  let amount = value;
  let unit = 0;
  while (amount >= 1000 && unit < units.length - 1) {
    amount /= 1000;
    unit += 1;
  }
  return `${unit === 0 || amount >= 100 ? Math.round(amount) : amount.toFixed(1)} ${units[unit] ?? ""}`;
}

/** "+15 critical importance" becomes its two parts. */
export function reasonParts(reason: string): { points: string; text: string } {
  const match = /^([+-]?\d+):? (.*)$/s.exec(reason);
  return match ? { points: match[1] ?? "", text: match[2] ?? "" } : { points: "", text: reason };
}

/** Terms of the query builder as a search. Empty rows are skipped. */
export interface Term {
  field: string;
  how: "is" | "not" | "contains" | "starts";
  value: string;
}
export function buildQuery(terms: Term[], quoteValue: (v: string) => string): string {
  const escape = (v: string) => v.replace(/[\\"*]/g, (c) => `\\${c}`);
  return terms.filter((t) => t.field && t.value.trim()).map((t) => {
    const values = t.value.split(",").map((v) => v.trim()).filter(Boolean).map((v) => {
      if (t.how === "contains") return `"*${escape(v)}*"`;
      if (t.how === "starts") return `"${escape(v)}*"`;
      return quoteValue(v);
    });
    return `${t.how === "not" ? "-" : ""}${t.field}:${values.join(",")}`;
  }).join(" ");
}
