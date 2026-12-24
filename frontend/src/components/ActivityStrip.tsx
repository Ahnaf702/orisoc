import { useQuery } from "@tanstack/react-query";
import { useMemo, useRef, useState, type PointerEvent } from "react";

import { api, queryString } from "../api";
import { formatDay, formatNumber, presetRange } from "../format";
import type { TimeRange, TimeSeries } from "../types";

const DAY = 86_400_000;

/** Ninety days of volume with the selected period marked. Drag across days to select them. */
export function ActivityStrip(props: { range: TimeRange; onSelect: (range: TimeRange) => void }) {
  const [today] = useState(() => presetRange("last_90d"));
  const strip = useRef<SVGSVGElement>(null);
  const [drag, setDrag] = useState<{ from: number; to: number } | null>(null);
  const [hover, setHover] = useState<number | null>(null);
  const { data } = useQuery({
    queryKey: ["strip", today],
    queryFn: () =>
      api.get<TimeSeries>(
        `/dashboard/timeseries?${queryString(today, {}, { metric: "events", interval: "day" })}`,
      ),
    staleTime: 300_000,
  });
  const values = useMemo(() => data?.series[0]?.values ?? [], [data]);
  const count = data?.buckets.length ?? 90;
  const first = Date.parse(data?.buckets[0] ?? today.start);
  const largest = Math.max(...values.map((v) => v ?? 0), 1);

  const dayAt = (event: PointerEvent) => {
    const box = strip.current?.getBoundingClientRect();
    if (!box?.width) return 0;
    return Math.min(count - 1, Math.max(0, Math.floor(((event.clientX - box.left) / box.width) * count)));
  };
  const clamp = (value: number) => Math.min(count, Math.max(0, value));
  const selected = drag
    ? { from: Math.min(drag.from, drag.to), to: Math.max(drag.from, drag.to) + 1 }
    : {
        from: clamp((Date.parse(props.range.start) - first) / DAY),
        to: clamp((Date.parse(props.range.end) - first) / DAY),
      };
  const width = Math.max(selected.to - selected.from, 0.4);
  const dayName = (index: number) => formatDay(new Date(first + index * DAY));

  const finish = () => {
    if (!drag) return;
    const end = Math.min(first + selected.to * DAY, Date.parse(today.end));
    props.onSelect({
      start: new Date(first + selected.from * DAY).toISOString(),
      end: new Date(end).toISOString(),
    });
    setDrag(null);
  };

  const caption = drag
    ? `${dayName(selected.from)} to ${dayName(selected.to - 1)}`
    : hover !== null
      ? `${dayName(hover)}: ${formatNumber(values[hover] ?? 0)} events`
      : "Events per day, last 90 days. Drag to select a period.";
  return (
    <div className="strip">
      <svg
        ref={strip}
        viewBox={`0 0 ${count} 40`}
        preserveAspectRatio="none"
        role="img"
        aria-label="Events per day over the last 90 days, with the selected period marked"
        onPointerDown={(event) => {
          event.currentTarget.setPointerCapture(event.pointerId);
          const day = dayAt(event);
          setDrag({ from: day, to: day });
        }}
        onPointerMove={(event) => {
          const day = dayAt(event);
          setHover(day);
          if (drag) setDrag({ ...drag, to: day });
        }}
        onPointerUp={finish}
        onPointerCancel={() => setDrag(null)}
        onPointerLeave={() => setHover(null)}
      >
        <rect className="strip-window" x={selected.from} y={0} width={width} height={40} />
        {values.map((value, i) => {
          const height = (36 * (value ?? 0)) / largest;
          const inside = i + 1 > selected.from && i < selected.from + width;
          return (
            <rect
              key={i}
              className={inside ? "strip-bar strip-on" : "strip-bar"}
              x={i + 0.15}
              y={40 - height}
              width={0.7}
              height={height}
            />
          );
        })}
      </svg>
      <p aria-live="off">{caption}</p>
    </div>
  );
}
