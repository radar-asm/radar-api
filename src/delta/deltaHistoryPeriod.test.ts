import { describe, expect, it } from "bun:test";
import { parseDeltaHistoryWindow } from "./deltaHistoryPeriod";

describe("parseDeltaHistoryWindow", () => {
  const now = new Date("2026-12-16T12:30:00.000Z");

  it("defaults to the trailing seven days", () => {
    const result = parseDeltaHistoryWindow({}, now);

    expect(result).toEqual({
      ok: true,
      value: {
        period: "week",
        from: new Date("2026-12-09T12:30:00.000Z"),
        to: now,
      },
    });
  });

  it("returns the full selected UTC calendar month", () => {
    const result = parseDeltaHistoryWindow({ period: "month", month: "2026-02" }, now);

    expect(result).toEqual({
      ok: true,
      value: {
        period: "month",
        from: new Date("2026-02-01T00:00:00.000Z"),
        to: new Date("2026-03-01T00:00:00.000Z"),
      },
    });
  });

  it("returns the full selected UTC calendar year", () => {
    const result = parseDeltaHistoryWindow({ period: "year", year: "2025" }, now);

    expect(result).toEqual({
      ok: true,
      value: {
        period: "year",
        from: new Date("2025-01-01T00:00:00.000Z"),
        to: new Date("2026-01-01T00:00:00.000Z"),
      },
    });
  });

  it("rejects invalid month values", () => {
    expect(parseDeltaHistoryWindow({ period: "month", month: "2026-13" }, now)).toEqual({
      ok: false,
      error: "month must use YYYY-MM and contain a valid month",
    });
  });

  it("rejects missing month and year selectors", () => {
    expect(parseDeltaHistoryWindow({ period: "month" }, now)).toEqual({
      ok: false,
      error: "month is required when period=month",
    });
    expect(parseDeltaHistoryWindow({ period: "year" }, now)).toEqual({
      ok: false,
      error: "year is required when period=year",
    });
  });

  it("rejects a month parameter when period is not month", () => {
    expect(parseDeltaHistoryWindow({ period: "week", month: "2026-12" }, now)).toEqual({
      ok: false,
      error: "month is only valid when period=month",
    });
  });

  it("selects the latest completed scan without a date window", () => {
    expect(parseDeltaHistoryWindow({ period: "last_scan" }, now)).toEqual({
      ok: true,
      value: { period: "last_scan", from: null, to: null },
    });
  });

  it("rejects calendar selectors for last_scan", () => {
    expect(
      parseDeltaHistoryWindow({ period: "last_scan", month: "2026-12" }, now),
    ).toEqual({
      ok: false,
      error: "month is only valid when period=month",
    });
  });

  it("rejects unsupported periods", () => {
    expect(parseDeltaHistoryWindow({ period: "quarter" }, now)).toEqual({
      ok: false,
      error: "period must be week, last_scan, month, or year",
    });
  });
});
