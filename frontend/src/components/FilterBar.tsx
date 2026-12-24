import type { Filters, Meta, Preset, TimeRange } from "../types";
import { DIMENSIONS } from "../types";
import { PRESETS } from "../format";
import { MultiSelect, Tabs } from "./ui";

const toInput = (iso: string) => iso.slice(0, 16);

export function RangePicker(props: {
  preset: Preset;
  range: TimeRange;
  onPreset: (preset: Exclude<Preset, "custom">) => void;
  onRange: (range: TimeRange) => void;
}) {
  const change = (key: "start" | "end", text: string) => {
    if (!text) return;
    const next = { ...props.range, [key]: new Date(`${text}:00Z`).toISOString() };
    if (next.start < next.end) props.onRange(next);
  };
  return (
    <div className="range">
      <Tabs
        label="Time range"
        value={props.preset}
        options={PRESETS.map((p) => ({ value: p.value as Preset, label: p.short }))}
        onChange={(value) => {
          if (value !== "custom") props.onPreset(value);
        }}
      />
      <div className="range-inputs">
        <input
          type="datetime-local"
          aria-label="Start, UTC"
          value={toInput(props.range.start)}
          max={toInput(props.range.end)}
          onChange={(e) => change("start", e.target.value)}
        />
        <span>to</span>
        <input
          type="datetime-local"
          aria-label="End, UTC"
          value={toInput(props.range.end)}
          min={toInput(props.range.start)}
          onChange={(e) => change("end", e.target.value)}
        />
        <span>UTC</span>
      </div>
    </div>
  );
}

export function FilterBar(props: {
  meta: Meta | undefined;
  filters: Filters;
  onChange: (filters: Filters) => void;
}) {
  const active = DIMENSIONS.some((d) => props.filters[d]?.length);
  return (
    <div className="filters">
      {(props.meta?.dimensions ?? []).map(({ name, label }) => (
        <MultiSelect
          key={name}
          label={label}
          options={props.meta?.values[name] ?? []}
          value={props.filters[name] ?? []}
          onChange={(value) => props.onChange({ ...props.filters, [name]: value })}
        />
      ))}
      {active && (
        <button type="button" className="link" onClick={() => props.onChange({})}>
          Clear filters
        </button>
      )}
    </div>
  );
}
