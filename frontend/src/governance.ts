/** Records of version 0.6, as the API returns them. */
export interface Stored<T> { id: string; name: string; status: string; version: number; data: T; created_by: string; created_at: string; updated_by: string; updated_at: string }

export interface Elevation { id: string; email: string; permissions: string[]; reason: string; ticket: string; minutes: number; status: "waiting" | "active" | "rejected" | "ended" | "expired"; requested_at: string; decided_by: string; ends_at: string | null; reviewed_by: string; review_note: string }
export interface Review { id: string; title: string; due_at: string; created_by: string; closed_at: string | null; items: number; open: number; removed: number }
export interface ReviewItem { id: string; kind: "account" | "token"; subject: string; role: string; facts: Record<string, unknown>; decision: "" | "keep" | "remove"; note: string; decided_by: string; done: boolean }
export interface Scope { users: string[]; roles: string[]; sources: string[]; hidden: string[] }
export interface Compartment { id: string; name: string; is_member: boolean; members: string[]; description: string }
export interface Engagement { auditors: string[]; firm: string; period_start: string; period_end: string; access_until: string }
export interface ExportRequest { id: string; query: string; from_ts: string; to_ts: string; records: number; reason: string; status: string; requested_by: string; requested_at: string; decided_by: string; watermark: string }

export interface Hold { id: string; name: string; reason: string; reference: string; query: string; from_ts: string; to_ts: string; status: "active" | "release_asked" | "released"; events: number; created_by: string; release_by: string; release_why: string; released_by: string; problem: string }
export interface CustodyEntry { id: number; subject: string; ts: string; step: string; actor: string; details: Record<string, unknown>; hash: string }
export interface SigningKey { id: string; public_key: string; created_at: string; retired_at: string | null }
export interface ArchiveTarget { kind: "s3" | "webhdfs"; is_enabled: boolean; endpoint: string; bucket: string; region: string; folder: string; username: string; credential: string; keep_days: number; mode: string }
export interface Archive { id: string; subject: string; target: string; object: string; sha256: string; bytes: number; keep_until: string | null; is_locked: boolean; created_at: string; verified_at: string | null; verdict: string }

export interface Plan { timezone: string; cutoff: string; grace_minutes: number; has_sequence: boolean; has_statement: boolean; owner: string; mandatory: string[]; late_minutes: number; clock_seconds: number }
export interface Day { source: string; business_date: string; batch: string; status: "complete" | "open" | "mismatch" | "no_claim"; checked_at: string; explained_by: string; explanation: string; figures: { stored: number; records: number; duplicates: number; missing: number; gaps: [number, number][]; late: number; clock_ahead: number; out_of_order: number; wrong: string[]; claim: { records: number | null } | null } }
export interface WatchList { id: string; name: string; entries: number; data: { description: string; rules: string[]; take: string; hours: number } }
export interface ListEntry { value: string; added_at: string; expires_at: string | null; origin: string; note: string; state: "active" | "expired" }

export type PlaybookStep = { type: string; title: string; text?: string; answers?: Record<string, string> } & Record<string, unknown>;
export interface PlaybookTrigger {
  rules: string[]; min_severity: string; open_case: boolean; exclude?: PlaybookCondition[]; once_per?: string; once_minutes?: number; cases_from?: string;
  timetable?: { every: string; hour: number; day: number; timezone: string } | null; webhook?: string[];
}
export interface PlaybookCondition { field: string; op: string; value: string; next?: string }
export interface Playbook {
  description: string; trigger: PlaybookTrigger; start: string; steps: Record<string, PlaybookStep>; owner?: string; evidence?: string[]; approval?: string; connectors?: string[]; manual_recovery?: string; max_hours?: number;
}
export interface PlaybookExample { name: string; context: Record<string, string>; answers: Record<string, string>; actions: Record<string, string>; found: Record<string, number>; callbacks: Record<string, boolean> }
export interface DryRun { status: "done" | "failed" | "not_started"; why: string; path: { step: string; title: string; type: string; inside: string; result: string; text?: string }[]; actions: { step: string; action: string; target: string; adapter: string; result: string }[] }
export interface LibraryItem { id: string; title: string; playbook: Playbook; examples: PlaybookExample[]; installed: { id: string; status: string; version: number } | null }
export interface Run { id: string; name: string; version: number; status: "running" | "waiting" | "done" | "failed" | "stopped" | "compensated"; step: string; wake_at: string | null; case_id: string | null; started_by: string; started_at: string; finished_at: string | null; result: string }
export interface RunStep { step: string; outcome: string; details: Record<string, unknown>; actor: string; ts: string }
export interface Question { name: string; title: string; sql: string; parameters: string[] }
export interface ComputerAnswer { id: string; template: string; parameters: Record<string, string>; status: string; row_count: number; is_cut: boolean; problem: string; answer?: Record<string, string>[]; asked_by: string; asked_at: string }

export interface BoardPanel { title: string; query: string; show: "number" | "time" | "top"; field: string; hours: number; warn_at: number }
export interface Board { description: string; panels: BoardPanel[] }
export interface PanelData { total: number; before?: number; warn: boolean; values?: [string, number][]; buckets?: string[]; counts?: number[] }
export interface Cell { kind: "text" | "search" | "top" | "join"; text: string; field: string; join: unknown; result: (Record<string, unknown> & { total?: number; ran_at: string; ran_by: string; sha256: string }) | null }
export interface Notebook { question: string; start: string; end: string; techniques: string[]; case_id: string | null; conclusion: string; cells: Cell[] }

export interface ControlTest { id: string; control_id: string; kind: "design" | "operation"; from_ts: string; to_ts: string; population: number; population_query: string; sample: { id: string; at: string; text: string; result: string; note: string }[]; seed: string; result: "open" | "passed" | "exception" | "not_testable"; note: string; exceptions: number; action: string; action_due: string | null; tested_by: string; tested_at: string; reviewed_by: string; reviewed_at: string | null }
export interface ControlState { control: { id: string; framework: string; control: string; title: string; owner: string }; tests: ControlTest[]; gaps: string[]; state: "tested" | "gaps" | "out_of_scope" }
export interface Assurance { statement: string; controls: ControlState[]; companies: { name: string; service: string; gaps: string[] }[]; counts: Record<"tested" | "gaps" | "out_of_scope", number> }

export interface Shared { id: string; kind: string; value: string; description: string; origin: string; license: string; marking: string; confidence: number; valid_until: string; recipients: string[]; status: "waiting" | "shared" | "rejected" | "revoked"; created_by: string; decided_by: string }
export interface Draft { id: string; workflow: string; subject: string; status: "open" | "accepted" | "edited" | "rejected"; created_at: string; provider: string; model: string; content: { summary: string; facts: DraftItem[]; hypotheses: DraftItem[]; missing: string[]; checks: DraftItem[]; limits: string[]; searches: string[]; evidence: { ref: string; kind: string; title: string; text: string; query: string; link: string; start: string | null; end: string | null }[]; abstained: boolean; removed: number; written_by: "rules" | "model"; provider: string; model: string; prompt_version: string; note: string } }
export interface DraftItem { text: string; refs: string[] }
export interface UsageDay { day: string; events: number; raw_bytes: number; stored_bytes: number; alerts: number; cases: number; searches: number; ai_requests: number; ai_tokens: number; ai_cost: string; users: number }
export interface Grant { id: string; supervisor: string; reason: string; granted_by: string; granted_at: string; ends_at: string; ended_at: string | null }
