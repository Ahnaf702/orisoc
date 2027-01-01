/** Records of version 0.7, as the API returns them. */
import type { Stored } from "./governance";
import type { Interval } from "./types";

// --- boards ---
export const KINDS = {
  kpi: "One figure", series: "Course over time", stacked: "Course, split by a field", table: "Table", heatmap: "Hours of the week", distribution: "Most frequent", topology: "Connections",
  geo: "Countries", mitre: "ATT&CK coverage", cases: "Open cases", sla: "Service levels", sources: "Sources", customers: "Customers", text: "Text",
} as const;
export type Kind = keyof typeof KINDS;
export interface Widget {
  id: string; type: Kind; title: string; x: number; y: number; w: number; h: number; metric: string; dataset: string; query: string | null; field: string;
  hours: number; refresh: number; rows: number; warn_at: number | null; text: string;
}
export interface BoardContent { title: string; about: string; hours: number; query: string; widgets: Widget[] }
export type BoardRight = "view" | "edit" | "share" | "export" | "own";
export interface BoardRow {
  id: string; title: string; about: string; owner: string; rights: BoardRight[]; version: number; updated_at: string; is_favorite: boolean; widgets: number;
  is_approved: boolean; is_shared: boolean; waits: boolean; is_role_landing: boolean;
}
export interface BoardList { boards: BoardRow[]; landing: string | null; templates: (BoardContent & { id: string })[] }
export interface BoardShare { who: string; rights: BoardRight[] }
export interface BoardRecord extends Stored<BoardContent & { owner: string; shares: BoardShare[]; landing_for: string[]; approved_by: string }> {
  rights: BoardRight[]; draft: { value: BoardContent & { version: number }; updated_at: string } | null;
}
export interface Change<T> { version: number; status: string; change: string; actor: string; ts: string; data: T }
export type TableState = "ok" | "nothing" | "unknown" | "denied" | "failed";
export interface Measured {
  id: string; value: number | null; count: number | null; mean: number | null; median: number | null; p95: number | null; numerator: number | null; denominator: number | null;
  business_median: number | null; beside: Record<string, number>; note: string; before: number | null; status: TableState;
}
export interface WidgetData {
  id: string; type: Kind; start: string; end: string; at: string; status: TableState; note: string; warn: boolean;
  metric?: Measured; unit?: string; formula?: string; total?: number; before?: number; search?: string; field?: string;
  interval?: Interval; buckets?: string[]; series?: { name: string; values: number[] }[];
  columns?: string[]; rows?: unknown[][]; grid?: number[][]; values?: [string, number][]; dataset?: string; source?: string;
  links?: { source: string; target: string; connections: number; bytes: number; ports: number[]; direction: string; threat: number }[];
  tactics?: { id: string; name: string; techniques: { id: string; name: string; state: string; rules: number }[] }[];
}

// --- reporting ---
export interface DatasetInfo { id: string; title: string; columns: string[]; needs: string[]; source: string; is_state: boolean; is_for_case: boolean; limits: string; may_read: boolean }
export interface MetricInfo {
  id: string; title: string; owner: string; unit: string; clock: string; aggregation: string[]; formula: string; numerator: string; denominator: string; population: string;
  exclude: string; milestone: string; fields: string[]; needs: string[]; is_state: boolean;
}
export interface ReportTable { id: string; title: string; columns: string[]; rows: unknown[][]; total: number; status: TableState; note: string; source: string }
export interface ReportPart {
  kind: "text" | "metrics" | "table" | "chart" | "page"; title: string; title_bn?: string; text?: string; metrics?: string[]; dataset?: string; columns?: string[]; rows?: number; compare?: boolean;
}
export interface Brand { name: string; color: string; footer: string }
export interface TemplateRow {
  id: string; title: string; title_bn: string; audience: string; audience_title: string; data_class: string; every: string[]; version: string; is_pack: boolean; is_own: boolean;
  narrative: boolean; needs: string[]; needs_case: boolean; parts: number; missing: string[];
}
export interface ReportDesign { title_bn: string; about: string; data_class: string; parts: ReportPart[]; brand: Brand; narrative: boolean }
export type RunState = "queued" | "running" | "draft" | "reviewed" | "final" | "superseded" | "failed" | "cancelled";
export interface ReportRun {
  id: string; template: string; title: string; audience: string; class: string; parameters: { label: string; remarks: string; narrative: string }; from_ts: string; to_ts: string; status: RunState;
  snapshot_at: string | null; sha256: string; needs: string[]; revision: number; corrects: string | null; why: string; language: string; schedule_id: string | null;
  narrative: { by: string; note: string; model: string; rejected: unknown[]; sentences: { text: string; cites: string[] }[]; checked_by: string } | null;
  made_by: string; made_at: string; reviewed_by: string; reviewed_at: string | null; approved_by: string; approved_at: string | null; duration_ms: number; problem: string;
}
export interface SnapshotPart { ref: string; kind: string; title: string; title_bn?: string; text?: string; table?: ReportTable; values?: (Measured & { title: string; unit: string })[] }
export interface Snapshot { title: string; title_bn: string; from: string; to: string; label: string; class: string; parts: SnapshotPart[]; coverage: { text: string; expected?: number; received?: number; problems?: number }; excluded: string[]; definitions: Record<string, string> }
export interface ReportLink { id: string; recipient: string; form: string; expires_at: string; max_uses: number; uses: number; revoked_at: string | null; made_by: string; made_at: string }
export interface ReportSchedule {
  template: string; cadence: string; hour: number; minute: number; wait_minutes: number; language: string; forms: string[]; recipients: string[]; needs_approval: boolean; threshold: unknown;
  min_severity: string; update_hours: number; owner: string; is_enabled: boolean;
}
export interface Calendar { timezone: string; days: number[]; holidays: string[]; shifts: number[]; week_starts: number }

// --- compliance ---
export type ControlStateName = "passed" | "failed" | "partial" | "unknown" | "stale" | "untested" | "not_applicable";
export interface ClauseInfo { id: string; title: string; force: string; controls: string[]; conditions: Record<string, unknown>; duty: unknown; note: string; unconfirmed: string[] }
export interface InstrumentInfo {
  id: string; name: string; edition: string; issuer: string; url: string; authority: string; services: string[]; published: string | null; published_note: string; effective: string | null;
  deadline: string | null; checked: string; checked_at: string | null; licensed: boolean; note: string; clauses: ClauseInfo[];
}
export interface ObligationData {
  pack: string; instrument: string; applies: boolean; why: string; services: string; sources: string[]; owner: string; next_review: string; clauses: Record<string, { applies?: boolean; why?: string }>;
  content: InstrumentInfo; proposed_by: string; decided_by: string; decided_at: string | null;
}
export interface CatalogItem { pack: string; pack_title: string; pack_version: string; asks: string[]; fits: boolean; instrument: InstrumentInfo; decision: { id: string; status: string; version: number; applies: boolean; owner: string; next_review: string; is_old: boolean } | null }
export interface ControlInfo {
  id: string; title: string; purpose: string; risk: string; critical: boolean; kind: string; nature: string; check: string; every_hours: number; valid_days: number; fix_days: number; owner: string; reviewer: string;
  population: string; target: number | null; test: string; needs: string[]; parts: Record<string, string>;
}
export interface ControlResult {
  id: string; control: string; scope: string; state: ControlStateName; summary: string; measured: { passed?: number; population?: number; target?: number; failing?: { item: string; why?: string }[] };
  evidence: { kind: string; reference: string }[]; from_ts: string; to_ts: string; measured_at: string; valid_until: string; made_by: string; method: string; reviewed_by: string; reviewed_at: string | null;
}
export interface ControlRow { control: ControlInfo; scope: string; state: ControlStateName; owner: string; reviewer: string; result: ControlResult | null; exception: ExceptionRow | null; findings: number; waits: boolean }
export interface Score { applicable: number; passed: number; states: Partial<Record<ControlStateName, number>>; passed_percent: number | null; assessed_percent: number | null; failed_critical: string[] }
export interface ControlOverview { at: string; is_on: boolean; controls: ControlRow[]; score: Score; pending_applicability: string[] }
export interface Assessed { id: string; name: string; edition: string; authority: string; sources: string[]; clauses: { clause: string; title: string; force: string; state: ControlStateName; critical: boolean; parts: { control?: string; state?: string; why?: string }[] }[]; excluded: unknown[]; score: Score }
export interface Conflict { condition: string; values: { value: unknown; asked_by: string[]; sources: string[] }[] }
export interface ExceptionRow { id: string; control: string; scope: string; reason: string; risk: string; compensating: string; until: string; status: string; asked_by: string; asked_at: string; decided_by: string; decided_at: string | null; ended_at: string | null; is_over: boolean }
export interface FindingRow {
  id: string; number: number; origin: string; control: string; audit_id: string | null; title: string; severity: string; expected: string; actual: string; cause: string; impact: string; response: string; action: string; residual: string;
  owner: string; due_at: string | null; status: "open" | "working" | "retest" | "closed"; evidence: { kind: string; reference: string }[]; seen: number; created_by: string; created_at: string; closed_by: string; closed_at: string | null; reopened: number; is_late: boolean;
  history?: { step: string; actor: string; ts: string; details: Record<string, unknown> }[];
}
export interface DutyRow {
  id: string; case_id: string; clause: string; stage: string; recipient: string; clock_from: string; clock_why: string; deadline: string; status: string; assessment: string; assessed_by: string; draft: string; drafted_by: string;
  approved_by: string; receipt: string; sent_by: string; sent_at: string | null; case_number: number; case_title: string; hours_left: number; was_late: boolean;
}
export interface Referral { id: string; kind: string; title: string; facts: string; status: string; decision: string; decided_by: string; made_by?: string; created_by?: string; created_at: string }

// --- audits ---
export interface AuditData {
  kind: string; form: string; mandate: string; scope: string; exclusions: string; programs: string[]; start: string; end: string; materiality: string; lead: string; team: string[]; reviewer: string; auditees: string[];
  declarations: { person: string; is_independent: boolean; text: string; declared_at: string }[]; obligations: { name: string; edition: string; sha: string; version: number }[]; conclusion: string;
}
export interface PaperData { audit_id: string; kind: string; program: string; procedure: string; text: string; evidence: { kind: string; reference: string }[]; controls: string[]; conclusion: string; comments: { text?: string; comment?: string; by?: string; at?: string }[]; prepared_by: string; reviewed_by: string }
export interface SampleRow { id: string; title: string; population: string; method: string; size: number; counted: number; seed: string; rules: string; missing: string[]; rationale: string; limits: string; status: string; conclusion: string; made_by: string; made_at: string; reviewed_by: string; exceptions: number; population_sha: string; items?: SampleItem[] }
export interface SampleItem { id: string; at?: string; text?: string; result?: string; note?: string }
export interface AuditRequest { id: string; audit_id: string; title: string; details: string; asked_of: string; due_at: string | null; status: string; answer?: string; text?: string; answered_by?: string; audit?: string }
export interface AuditDetail { audit: Stored<AuditData>; papers: Stored<PaperData>[]; samples: SampleRow[]; requests: AuditRequest[]; findings: FindingRow[] }
export interface AuditProgram { id: string; title: string; steps: { title: string; procedure: string; population: string; controls: string[] }[] }
export interface PlanItem { title: string; programs: string[]; month: number; likelihood: number; impact: number; why?: string }
export interface Checkpoint { number: number; from_ts: string; to_ts: string; records: number; root: string; hash: string; previous: string; gaps: unknown[]; key_id: string; made_at: string; copied_at: string | null; problem: string }

// --- onboarding, MCP and jobs ---
export interface OnboardingResult { records: number; read: number; is_ready: boolean; formats: Record<string, number>; problems: string[]; fields: Record<string, Record<string, number>>; times: { future: number; without: number; timezone: string }; detections: { work_count: number; lack_count: number; work: { rule: string; name: string }[]; lack_fields: { rule: string; name: string; missing: string[] }[] } }
export interface OnboardingData { settings: { name: string; parser: string; transport: string; timezone: string; retention_days: number }; expected: string[]; result: OnboardingResult | null; checked_at: string | null; accepted: string; source_id: string | null; promoted_at: string | null; promoted_by: string }
export interface McpTool { name: string; title: string; description: string; needs: string[] }
export interface McpServer { url: string; tool: string; argument: string; type_argument: string; kinds: string[]; marking: string; per_minute: number; per_day: number; timeout_seconds: number; approved_until: string | null; tools?: { name: string; description: string; sha256?: string }[]; sha256?: string; approved_sha256?: string; approved_by?: string }
export interface McpStatus { protocol_versions: string[]; transport: string; authentication: string; is_enabled: boolean; settings: { is_enabled: boolean; clients: string[]; tools: string[]; per_minute: number }; tools: McpTool[]; servers: Stored<McpServer>[]; calls: Record<string, unknown>[] }
export interface Job { id: string; kind: string; title: string; status: string; progress?: number; result?: Record<string, unknown> | null; problem?: string; made_by?: string; created_at: string; finished_at?: string | null }

export const TABLE_STATE: Record<TableState, string> = {
  ok: "", nothing: "Nothing in this period.", unknown: "Not known: the data for it is missing.", denied: "You do not have the right for this.", failed: "This could not be read.",
};
