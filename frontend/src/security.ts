import { counted } from "./format";
import type { Interval, TimeRange } from "./types";

export const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const STATUSES = ["new", "investigating", "resolved", "false_positive"] as const;
export type AlertStatus = (typeof STATUSES)[number];
export const STATUS_LABELS: Record<AlertStatus, string> = {
  new: "New",
  investigating: "Investigating",
  resolved: "Resolved",
  false_positive: "False positive",
};

export interface Count {
  name: string;
  count: number;
}
export interface Figure {
  value: number;
  previous: number;
  change_percent: number | null;
}
export interface SocOverview {
  range: TimeRange;
  figures: Record<string, Figure>;
  open_alerts: Partial<Record<Severity, number>>;
  oldest_open_critical: string | null;
  activity: { interval: Interval; buckets: string[]; series: Record<string, number[]> };
  failed_logon_sources: Count[];
  failed_logon_users: Count[];
  blocked_sources: Count[];
  threat_hosts: Count[];
  techniques: Count[];
  sources: Count[];
  events_per_second: number;
  attackers: Count[];
  attacker_countries: Count[];
  targets: Count[];
  domains: Count[];
  open_cases: Partial<Record<Severity, number>>;
  posture: { score: number; reasons: { points: number; text: string; link: string }[] } | null;
}
export interface SocReport {
  range: TimeRange;
  previous_range: TimeRange;
  figures: Record<string, Figure>;
  alerts_by_severity: Partial<Record<Severity, number>>;
  alerts_by_status: Partial<Record<AlertStatus, number>>;
  alerts_by_rule: Count[];
  alerts_by_day: Count[];
  minutes_to_acknowledge: number | null;
  minutes_to_close: number | null;
  false_positive_percent: number | null;
  techniques: Count[];
  hosts: Count[];
  users: Count[];
  sources: Count[];
  events_by_category: Count[];
}
export interface ServiceState {
  service: string;
  instance: string;
  last_seen: string;
  is_healthy: boolean;
  stats: Record<string, unknown>;
}

export interface Alert {
  id: string;
  rule_name: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  assignee: string;
  mitre: string[];
  first_seen: string;
  last_seen: string;
  event_count: number;
  entities: Record<string, string[]>;
  evidence: { label: string; query: string; start: string; end: string; count: number }[];
  threat_score: number;
  confidence: number;
  risk_score: number;
  risk_reasons: string[];
  rule_id: string;
  created_at: string;
  acknowledged_at: string | null;
  closed_at: string | null;
}
export interface AlertPage {
  alerts: Alert[];
  total: number;
  page: number;
  page_size: number;
  open_by_severity: Partial<Record<Severity, number>>;
}
export interface Activity {
  id: string;
  ts: string;
  kind: "created" | "status" | "assignee" | "note" | "enrichment" | "summary";
  actor: string;
  text: string;
  data: Record<string, unknown>;
}
export interface AlertDetail {
  alert: Alert;
  activity: Activity[];
  related: Alert[];
}
export interface Finding {
  label: string;
  sql: string;
  columns: string[];
  rows: unknown[][];
}
export interface Summary {
  text: string;
  written_by: "local" | "model";
  model: string;
  findings: Finding[];
  note: string;
}

export type LogRow = Record<string, unknown> & { event_id: string; timestamp: string };
export interface LogPage {
  rows: LogRow[];
  total: number;
  page: number;
  page_size: number;
  last_page: number;
  histogram: { interval: Interval; buckets: string[]; counts: number[] };
  elapsed_ms: number;
  rows_read: number;
}
export interface LogField {
  name: string;
  type: string;
  description: string;
  groupable: boolean;
}

export interface Threshold {
  type: "threshold";
  query: string;
  group_by: string[];
  metric: "count" | "distinct" | "sum";
  field: string;
  threshold: number;
  window_minutes: number;
}
export interface Sequence {
  type: "sequence";
  steps: { query: string; by: string; count: number }[];
  window_minutes: number;
}
export interface FirstSeen {
  type: "first_seen";
  query: string;
  field: string;
  group_by: string;
  history_days: number;
}
export interface Absence {
  type: "absence";
  query: string;
  by: string;
  expected: string;
  expected_by: string;
  direction: "after" | "before";
  window_minutes: number;
}
export type Logic = Threshold | Sequence | FirstSeen | Absence;
export interface RuleInput {
  name: string;
  description: string;
  severity: Severity;
  is_enabled: boolean;
  logic: Logic;
  mitre: string[];
  suppress_minutes: number;
  response: string;
  confidence: number;
  sources: string[];
  false_positives: string;
  investigation: string;
  code: string;
  evaluation: "scheduled" | "urgent";
  origin: Record<string, unknown>;
  exceptions: { query: string; reason: string; owner: string; expires: string }[];
}
export interface Rule extends RuleInput {
  id: string;
  is_builtin: boolean;
  updated_by: string;
  last_run: string | null;
  last_error: string;
  alerts_7d: number;
  required_fields: string[];
}

export interface IntelResult {
  provider: string;
  type: string;
  value: string;
  verdict: "malicious" | "suspicious" | "harmless" | "unknown";
  score: number;
  summary: string;
  details: Record<string, unknown>;
  link: string;
  looked_up: string;
  cached: boolean;
}
export interface IntelStatus {
  opencti: {
    is_configured: boolean;
    url: string;
    last_sync: string | null;
    last_result: { ok?: boolean; error?: string; indicators?: number } | null;
  };
  virustotal: { is_configured: boolean; requests_per_minute: number; requests_per_day: number };
  auto_enrich: boolean;
}
export interface Indicator {
  type: string;
  value: string;
  source: string;
  score: number;
  description: string;
  labels: string[];
  valid_until: string | null;
  updated_at: string;
}

export interface SourceInput {
  name: string;
  transport: "syslog" | "http";
  parser: string;
  senders: string[];
  timezone: string;
  retention_days: number;
  silent_minutes: number;
  is_enabled: boolean;
  integration: string;
  signature_header: string;
  signature_secret: string;
}
export interface LogSource extends SourceInput {
  id: string;
  key_hint: string;
  state: "active" | "waiting" | "silent" | "off";
  last_received: string | null;
  events_24h: number;
  unparsed_24h: number;
  megabytes_24h: number;
}
export interface UnassignedSender {
  sender: string;
  source_type: string;
  events: number;
  last_received: string;
  sample: string;
}
export interface ParserInfo {
  name: string;
  title: string;
  is_builtin: boolean;
  sample: string;
}
export interface ParserDefinition {
  format: "regex" | "key_value" | "json" | "csv";
  match: string;
  pattern: string;
  fields: Record<string, string>;
  constants: Record<string, string>;
  value_map: Record<string, Record<string, string>>;
  timestamp_field: string;
  timestamp_format: string;
}
export interface CustomParser {
  name: string;
  description: string;
  definition: ParserDefinition;
}

/** A value as it has to be written in a search. The server uses the same rules. */
export function quote(value: string): string {
  if (/^[\p{L}\p{N}_.:/@\\+][\p{L}\p{N}_.:/@\\+-]*$/u.test(value)) return value;
  return `"${value.replace(/[\\"*]/g, (c) => `\\${c}`)}"`;
}

export function fieldQuery(field: string, value: string, exclude = false): string {
  return `${exclude ? "-" : ""}${field}:${quote(value)}`;
}

/** The address of a log search. Give exact times, or leave them out for the last 24 hours. */
export function logLink(query: string, range?: TimeRange): string {
  const params = new URLSearchParams({ q: query });
  if (range) {
    params.set("start", range.start);
    params.set("end", range.end);
  }
  return `/logs?${params.toString()}`;
}

/** The end of evidence is the time of its last event, and a search stops just before its end. */
export function evidenceRange(evidence: { start: string; end: string }): TimeRange {
  return {
    start: evidence.start,
    end: new Date(Date.parse(evidence.end) + 1).toISOString(),
  };
}

/** An attack chain names searches without counting them, and has 0 there. */
export const evidenceLabel = (e: { label: string; count: number }) => (e.count > 0 ? `${e.label}, ${counted(e.count, "event")}` : e.label);

export function around(iso: string, hours: number): TimeRange {
  const time = Date.parse(iso);
  return {
    start: new Date(time - hours * 3_600_000).toISOString(),
    end: new Date(time + hours * 3_600_000).toISOString(),
  };
}

export function duration(minutes: number | null): string {
  if (minutes === null) return "No data";
  if (minutes < 1) return "Under a minute";
  if (minutes < 90) return `${Math.round(minutes)} min`;
  if (minutes < 48 * 60) return `${(minutes / 60).toFixed(1)} hours`;
  return `${(minutes / 1440).toFixed(1)} days`;
}

export function ago(iso: string | null, now = Date.now()): string {
  if (!iso) return "Never";
  const seconds = Math.max(0, (now - Date.parse(iso)) / 1000);
  if (seconds < 90) return "Just now";
  if (seconds < 5400) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 129_600) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86_400)} days ago`;
}

/** Keep the largest series, and add the others together, so that a chart stays readable. */
export function foldSeries(series: Record<string, number[]>, keep = 6) {
  const entries = Object.entries(series);
  const shown = entries.slice(0, entries.length > keep + 1 ? keep : keep + 1);
  const rest = entries.slice(shown.length);
  const result = shown.map(([name, values]) => ({ name, values }));
  if (rest.length > 0) {
    result.push({
      name: "Other",
      values: (rest[0]?.[1] ?? []).map((_, i) => rest.reduce((sum, [, v]) => sum + (v[i] ?? 0), 0)),
    });
  }
  return result;
}
