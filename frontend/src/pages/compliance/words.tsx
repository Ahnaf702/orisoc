import { Status } from "../../components/ui";
import type { ControlStateName, Score } from "../../console";
import { formatNumber } from "../../format";

const STATE: Record<ControlStateName, { kind: "good" | "warn" | "bad" | "idle"; label: string }> = {
  passed: { kind: "good", label: "Passed" }, failed: { kind: "bad", label: "Failed" }, partial: { kind: "warn", label: "In part" }, unknown: { kind: "warn", label: "Not known" }, stale: { kind: "warn", label: "Too old" },
  untested: { kind: "idle", label: "Nobody tested it" }, not_applicable: { kind: "idle", label: "Does not apply" },
};
export const ControlState = ({ state }: { state: ControlStateName }) => <Status kind={STATE[state].kind}>{STATE[state].label}</Status>;
export const stateLabel = (state: ControlStateName) => STATE[state].label;

/** What passed of everything that applies. What nobody looked at counts as not passed, and stands beside it. */
export function ScoreBar({ score }: { score: Score }) {
  const order: ControlStateName[] = ["passed", "partial", "failed", "unknown", "stale", "untested"];
  const total = order.reduce((n, s) => n + (score.states[s] ?? 0), 0) || 1;
  return (
    <div className="score-bar">
      <div className="score-parts" role="img" aria-label={order.filter((s) => score.states[s]).map((s) => `${stateLabel(s)}: ${score.states[s] ?? 0}`).join(", ")}>
        {order.map((s) => (score.states[s] ? <span key={s} className={`part-${s}`} style={{ flexGrow: (score.states[s] ?? 0) / total }} /> : null))}
      </div>
      <p className="score-words">{order.filter((s) => score.states[s]).map((s) => <span key={s}><ControlState state={s} /> {formatNumber(score.states[s] ?? 0)}</span>)}</p>
    </div>
  );
}
export const percent = (value: number | null) => (value === null ? "no figure" : `${formatNumber(value)}%`);
export const proof = (lines: string[]) => lines.map((line) => ({ kind: "document", reference: line }));
export const proofText = (items: { kind: string; reference: string }[]) => items.map((e) => `${e.kind.replaceAll("_", " ")} ${e.reference}`).join(", ");
