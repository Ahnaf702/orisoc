import type { Interval, Preset, TimeRange, Unit } from "./types";

const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const whole = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const decimal = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 });

export function formatNumber(value: number): string {
  return Number.isInteger(value) ? whole.format(value) : decimal.format(value);
}

export function formatValue(value: number | null | undefined, unit: Unit, short = false): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "No data";
  const number = short && Math.abs(value) >= 10_000 ? compact.format(value) : null;
  switch (unit) {
    case "usd": {
      const text = number ?? whole.format(value);
      return text.startsWith("-") ? `-$${text.slice(1)}` : `$${text}`;
    }
    case "percent":
      return `${decimal.format(value)}%`;
    case "ms":
      return `${whole.format(value)} ms`;
    default:
      return number ?? formatNumber(value);
  }
}

/** Units are part of the alias in assistant SQL, for example p95_latency_ms. */
export function unitOf(column: string): Unit {
  const name = column.toLowerCase();
  if (name.includes("revenue")) return "usd";
  if (name.includes("percent") || name.endsWith("rate")) return "percent";
  if (name.endsWith("_ms")) return "ms";
  return "count";
}

export function columnLabel(column: string): string {
  const text = column
    .replace(/_count$/, "s")
    .replace(/_(percent|ms)$/, "")
    .replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function part(options: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
  return new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", ...options });
}
const dayFormat = part({ day: "numeric", month: "short" });
const timeFormat = part({ hour: "2-digit", minute: "2-digit" });
const fullFormat = part({
  day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
  second: "2-digit",
});

export const formatDay = (value: string | Date) => dayFormat.format(new Date(value));
export const formatDateTime = (value: string) => fullFormat.format(new Date(value));
const momentFormat = part({
  day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
/** For narrow tables: the year is only there when it is not this year. */
export function formatMoment(value: string, now = new Date()): string {
  const date = new Date(value);
  return date.getUTCFullYear() === now.getUTCFullYear() ? momentFormat.format(date) : fullFormat.format(date);
}
export const counted = (count: number, one: string, many = `${one}s`) =>
  `${formatNumber(count)} ${count === 1 ? one : many}`;

export function formatBucket(value: string, interval: Interval, long = false): string {
  const date = new Date(value);
  if (interval === "day") return dayFormat.format(date);
  if (interval === "week") return `${long ? "Week of " : ""}${dayFormat.format(date)}`;
  const time = timeFormat.format(date);
  return long || (interval === "hour" && time === "00:00")
    ? `${dayFormat.format(date)}, ${time}`
    : time;
}

export const PRESETS: { value: Exclude<Preset, "custom">; label: string; short: string }[] = [
  { value: "last_1h", label: "Last hour", short: "1h" },
  { value: "last_24h", label: "Last 24 hours", short: "24h" },
  { value: "last_7d", label: "Last 7 days", short: "7d" },
  { value: "last_30d", label: "Last 30 days", short: "30d" },
  { value: "last_90d", label: "Last 90 days", short: "90d" },
];

/** Day presets start at midnight UTC, so the first day on a chart is complete. */
export function presetRange(preset: Exclude<Preset, "custom">, now = new Date()): TimeRange {
  // Round up, so events of the current minute are included.
  const end = new Date(Math.ceil(now.getTime() / 60_000) * 60_000);
  const start = new Date(end);
  if (preset === "last_1h") start.setUTCHours(start.getUTCHours() - 1);
  else if (preset === "last_24h") start.setUTCHours(start.getUTCHours() - 24);
  else {
    const days = { last_7d: 7, last_30d: 30, last_90d: 90 }[preset];
    start.setUTCHours(0, 0, 0, 0);
    start.setUTCDate(start.getUTCDate() - (days - 1));
  }
  return { start: start.toISOString(), end: end.toISOString() };
}
