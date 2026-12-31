export type Role = string;
export type Unit = "count" | "usd" | "percent" | "ms";

export interface User {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}
export interface Session {
  user: User;
  permissions: string[];
  tenant?: { slug: string; name: string };
  tenants?: { slug: string; name: string }[];
  /** A second factor has to be set up before anything else works. */
  must_enroll?: boolean;
}

export const DIMENSIONS = [
  "event_name", "category", "source", "country", "platform", "plan", "product", "endpoint",
  "environment", "status",
] as const;
export type Dimension = (typeof DIMENSIONS)[number];
export type Filters = Partial<Record<Dimension, string[]>>;

export interface Meta {
  metrics: { name: string; label: string; unit: Unit }[];
  dimensions: { name: Dimension; label: string }[];
  values: Record<Dimension, string[]>;
}
export interface TimeRange {
  start: string;
  end: string;
}
export interface QueryInfo {
  source: string;
  elapsed_ms: number;
  rows_read: number;
}
export interface Kpi {
  metric: string;
  label: string;
  unit: Unit;
  value: number | null;
  previous: number | null;
  change_percent: number | null;
  good_when_up: boolean | null;
  trend: (number | null)[];
}
export interface Overview {
  range: TimeRange;
  previous_range: TimeRange;
  kpis: Kpi[];
  query: QueryInfo;
}
export type Interval = "minute" | "five_minutes" | "hour" | "day" | "week";
export interface TimeSeries {
  metric: string;
  label: string;
  unit: Unit;
  interval: Interval;
  range: TimeRange;
  buckets: string[];
  last_bucket_partial: boolean;
  series: { name: string; values: (number | null)[] }[];
  query: QueryInfo;
}
export interface Breakdown {
  metric: string;
  dimension: Dimension;
  label: string;
  dimension_label: string;
  unit: Unit;
  rows: { value: string; metric_value: number | null; events: number }[];
  query: QueryInfo;
}

export type Preset = "last_1h" | "last_24h" | "last_7d" | "last_30d" | "last_90d" | "custom";
export interface ViewConfig {
  preset: Preset;
  custom_range: TimeRange | null;
  filters: Filters;
  trend_metric: string;
  trend_group_by: Dimension | null;
  breakdowns: { metric: string; dimension: Dimension }[];
}
export interface SavedView {
  id: string;
  name: string;
  shared: boolean;
  owner_name: string;
  config: ViewConfig;
  can_edit: boolean;
}

export type EventRow = Record<string, unknown> & { event_id: string; timestamp: string };
export interface EventPage {
  rows: EventRow[];
  total: number;
  page: number;
  page_size: number;
  last_page: number;
  elapsed_ms: number;
  rows_read: number;
}

export interface BatchReport {
  batch_id: string;
  status: "processing" | "completed" | "failed" | "validated";
  origin: string;
  file_name: string;
  format: string;
  received: number;
  accepted: number;
  rejected: number;
  error: string;
  actor_email: string;
  started_at: string;
  duplicate: boolean;
  error_summary: { error: string; count: number }[];
  rejected_sample: { row_number: number; errors: string[]; raw: string }[];
}
export interface EventSchema {
  event_name: string;
  category: "business" | "application";
  description: string;
  retention_days: number;
  schema_version: number;
  is_active: boolean;
  updated_by: string;
  definition: {
    columns: Record<string, { required?: boolean }>;
    properties: Record<string, { required?: boolean; type?: string }>;
    allow_unknown_properties: boolean;
  };
}
export interface DatasetInfo {
  name: string;
  title: string;
  description: string;
  approximate_events: number;
  loaded: boolean;
}

export interface AssistantInfo {
  provider: string;
  model: string;
  is_external: boolean;
  shares_aggregates: boolean;
  max_rows: number;
  timeout_seconds: number;
}
export interface Answer {
  status: "answered" | "clarification" | "refused" | "blocked" | "failed";
  question: string;
  title: string;
  explanation: string;
  explained_by: "" | "local" | "model";
  assumptions: string[];
  sql: string;
  columns: string[];
  rows: unknown[][];
  truncated: boolean;
  chart: { kind: "value" | "line" | "bar" | "table"; x: string; y: string[]; group: string } | null;
  elapsed_ms: number;
  rows_read: number;
  clarification: { question: string; options: string[] } | null;
  message: string;
}

export interface AuditPage {
  entries: {
    ts: string;
    event_id: string;
    actor_email: string;
    actor_role: string;
    action: string;
    resource: string;
    outcome: "success" | "denied" | "failure";
    ip: string;
    request_id: string;
    details: Record<string, unknown>;
  }[];
  total: number;
  page: number;
  page_size: number;
}
