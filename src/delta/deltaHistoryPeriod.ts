export type DeltaHistoryPeriod = "week" | "month" | "year" | "last_scan";

export type DeltaHistoryWindow = {
  period: DeltaHistoryPeriod;
  from: Date | null;
  to: Date | null;
};

export type DeltaHistoryWindowResult =
  | { ok: true; value: DeltaHistoryWindow }
  | { ok: false; error: string };

type DeltaHistoryWindowQuery = {
  period?: string | null;
  month?: string | null;
  year?: string | null;
};

function utcDate(year: number, month: number, day: number): Date {
  const date = new Date(0);
  date.setUTCFullYear(year, month, day);
  date.setUTCHours(0, 0, 0, 0);
  return date;
}

function parseYear(value: string): number | null {
  if (!/^\d{4}$/.test(value)) return null;
  const year = Number(value);
  return year >= 1900 && year <= 9998 ? year : null;
}

export function parseDeltaHistoryWindow(
  query: DeltaHistoryWindowQuery,
  now = new Date(),
): DeltaHistoryWindowResult {
  const period = query.period ?? "week";

  if (
    period !== "week" &&
    period !== "month" &&
    period !== "year" &&
    period !== "last_scan"
  ) {
    return { ok: false, error: "period must be week, last_scan, month, or year" };
  }

  if (period === "last_scan") {
    if (query.month) {
      return { ok: false, error: "month is only valid when period=month" };
    }
    if (query.year) {
      return { ok: false, error: "year is only valid when period=year" };
    }
    return {
      ok: true,
      value: { period, from: null, to: null },
    };
  }

  if (period === "week") {
    if (query.month) return { ok: false, error: "month is only valid when period=month" };
    if (query.year) return { ok: false, error: "year is only valid when period=year" };
    return {
      ok: true,
      value: {
        period,
        from: new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000),
        to: now,
      },
    };
  }

  if (period === "month") {
    if (query.year) return { ok: false, error: "year is only valid when period=year" };
    if (!query.month) {
      return { ok: false, error: "month is required when period=month" };
    }

    const match = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(query.month);
    const year = match?.[1] ? parseYear(match[1]) : null;
    const month = match?.[2] ? Number(match[2]) : null;
    if (year === null || month === null) {
      return { ok: false, error: "month must use YYYY-MM and contain a valid month" };
    }

    return {
      ok: true,
      value: {
        period,
        from: utcDate(year, month - 1, 1),
        to: utcDate(year, month, 1),
      },
    };
  }

  if (query.month) return { ok: false, error: "month is only valid when period=month" };
  if (!query.year) return { ok: false, error: "year is required when period=year" };

  const year = parseYear(query.year);
  if (year === null) {
    return { ok: false, error: "year must be a valid four-digit calendar year" };
  }

  return {
    ok: true,
    value: {
      period,
      from: utcDate(year, 0, 1),
      to: utcDate(year + 1, 0, 1),
    },
  };
}

export function toUtcDatabaseTimestamp(value: Date): string {
  return value.toISOString().replace("T", " ").replace("Z", "");
}
