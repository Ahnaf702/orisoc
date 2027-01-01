export const ELEVATION = {
  waiting: { kind: "warn", label: "Waits for a decision" }, active: { kind: "good", label: "Active" }, rejected: { kind: "bad", label: "Rejected" },
  ended: { kind: "idle", label: "Ended" }, expired: { kind: "idle", label: "Time is over" },
} as const;

/** What a person can ask for. The administration of tenants is not among them. */
export const RIGHTS = [
  "exports:read", "schemas:write", "users:manage", "audit:read", "audit:evidence", "alerts:write", "detections:write", "intel:write", "sources:write",
  "cases:write", "assets:write", "response:request", "response:approve", "reports:write", "ai:manage",
];
