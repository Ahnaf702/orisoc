import type { KeyboardEvent } from "react";

import type { Playbook } from "../../governance";
import { layout, TYPES, ways } from "./flow";

const W = 210, H = 54, GAP_X = 34, GAP_Y = 46;

/** The playbook as a picture. Each step can be chosen with the pointer, with Tab and with Enter. */
export function Flow({ playbook, chosen = "", done = [], onChoose }: { playbook: Playbook; chosen?: string; done?: string[]; onChoose?: (name: string) => void }) {
  const { places, rows, columns } = layout(playbook);
  const at = new Map(places.map((p) => [p.name, p]));
  const inRow = (y: number) => places.filter((p) => p.y === y).length;
  const width = columns * (W + GAP_X) + 70, height = rows * (H + GAP_Y) + 10;
  const x = (p: { x: number; y: number }) => (width - inRow(p.y) * (W + GAP_X) + GAP_X) / 2 + p.x * (W + GAP_X);
  const y = (p: { y: number }) => 5 + p.y * (H + GAP_Y);
  return (
    <div className="flow-wrap" tabIndex={0} role="region" aria-label="Picture of the playbook. The list shows the same steps as text.">
      <svg viewBox={`0 0 ${width} ${height}`} width={width} height={height} role="group">
        <defs><marker id="flow-tip" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L8 4L0 8Z" className="flow-tip" /></marker></defs>
        {places.flatMap((p) => ways(p.step).map((way, i) => {
          const to = at.get(way.to);
          if (!to) return null;
          const x1 = x(p) + W / 2 + (i - (ways(p.step).length - 1) / 2) * 22, y1 = y(p) + H;
          const isBack = to.y <= p.y;
          const x2 = x(to) + W / 2, y2 = y(to);
          // A way that passes other rows goes around what stands there.
          const left = Math.min(x(p), x(to)) - 4, right = Math.max(x(p), x(to)) + W + 4;
          const between = places.filter((v) => v.y >= Math.min(p.y, to.y) && v.y <= Math.max(p.y, to.y) && x(v) < right && x(v) + W > left);
          const side = Math.max(...between.map((v) => x(v) + W)) + 16 + i * 5;
          const d = !isBack && to.y - p.y > 1 ? `M${x1} ${y1}C${x1} ${y1 + GAP_Y / 2} ${side} ${y1} ${side} ${y1 + GAP_Y}L${side} ${y2 - GAP_Y}C${side} ${y2 - 8} ${x2} ${y2 - GAP_Y / 2} ${x2} ${y2}` : isBack ? `M${x(p) + W} ${y(p) + H / 2}C${side} ${y(p) + H / 2} ${side} ${y2 + H / 2} ${x(to) + W} ${y2 + H / 2}` : `M${x1} ${y1}C${x1} ${y1 + GAP_Y / 2} ${x2} ${y2 - GAP_Y / 2} ${x2} ${y2}`;
          return <path key={`${p.name}${i}`} d={d} className={`flow-way flow-${way.kind}`} markerEnd="url(#flow-tip)"><title>{`${p.step.title}, ${way.label}: ${to.step.title}`}</title></path>;
        }))}
        {places.map((p) => (
          <g key={p.name} className={`flow-step${p.name === chosen ? " flow-chosen" : ""}${done.includes(p.name) ? " flow-done" : ""}${p.isLost ? " flow-lost" : ""}`}
            {...(onChoose ? { role: "button", tabIndex: 0, "aria-pressed": p.name === chosen, onClick: () => onChoose(p.name), onKeyDown: (e: KeyboardEvent) => {
              if (e.key !== "Enter" && e.key !== " ") return;
              e.preventDefault();
              onChoose(p.name);
            } } : { role: "img" })} aria-label={`${p.step.title}, ${TYPES[p.step.type] ?? p.step.type}${p.isLost ? ", nothing leads to it" : ""}`}>
            <rect x={x(p)} y={y(p)} width={W} height={H} rx={p.step.type === "question" || p.step.type === "branch" ? 20 : 5} />
            <text x={x(p) + W / 2} y={y(p) + 23} textAnchor="middle" className="flow-title" aria-hidden="true">{p.step.title.length > 27 ? `${p.step.title.slice(0, 26)}…` : p.step.title}</text>
            <text x={x(p) + W / 2} y={y(p) + 41} textAnchor="middle" className="flow-type" aria-hidden="true">{p.isLost ? "nothing leads here" : TYPES[p.step.type] ?? p.step.type}</text>
          </g>
        ))}
      </svg>
    </div>
  );
}
