import { describe, expect, it } from "vitest";

import { queryString } from "./api";
import { seriesColors } from "./colors";
import { columnLabel, formatBucket, formatValue, presetRange, unitOf } from "./format";

describe("formatting", () => {
  it("formats each unit", () => {
    expect(formatValue(1234, "count")).toBe("1,234");
    expect(formatValue(-52310, "usd", true)).toBe("-$52.3K");
    expect(formatValue(1.236, "percent")).toBe("1.24%");
    expect(formatValue(317.4, "ms")).toBe("317 ms");
    expect(formatValue(null, "ms")).toBe("No data");
  });
  it("reads units and labels from assistant aliases", () => {
    expect(unitOf("net_revenue")).toBe("usd");
    expect(unitOf("error_rate_percent")).toBe("percent");
    expect(unitOf("p95_latency_ms")).toBe("ms");
    expect(columnLabel("order_count")).toBe("Orders");
    expect(columnLabel("p95_latency_ms")).toBe("P95 latency");
  });
  it("shows buckets in UTC", () => {
    expect(formatBucket("2026-01-05T00:00:00Z", "day")).toBe("5 Jan");
    expect(formatBucket("2026-01-05T09:30:00Z", "minute")).toBe("09:30");
  });
});

describe("presetRange", () => {
  const now = new Date("2026-03-10T15:42:31Z");
  it("starts day ranges at midnight UTC and includes today", () => {
    expect(presetRange("last_7d", now)).toEqual({
      start: "2026-03-04T00:00:00.000Z",
      end: "2026-03-10T15:43:00.000Z",
    });
  });
  it("counts back exact hours for short ranges", () => {
    expect(presetRange("last_1h", now).start).toBe("2026-03-10T14:43:00.000Z");
  });
});

describe("queryString", () => {
  it("repeats filter values and skips empty extras", () => {
    const text = queryString({ start: "a", end: "b" }, { country: ["US", "GB"] }, { group_by: null, metric: "events" });
    expect(text).toBe("start=a&end=b&country=US&country=GB&metric=events");
  });
});

describe("seriesColors", () => {
  it("keeps the color of a series when others disappear", () => {
    const before = seriesColors("t", ["a", "b", "c", "Other"]);
    const after = seriesColors("t", ["c", "b"]);
    expect(after.b).toBe(before.b);
    expect(after.c).toBe(before.c);
    expect(before.Other).toBe("var(--series-other)");
    expect(seriesColors("t", ["c", "b", "d"]).d).toBe(before.a);
  });
});
