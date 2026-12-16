import { describe, expect, it } from "bun:test";
import { buildDeltaSummary } from "./deltaSummary";

describe("buildDeltaSummary", () => {
  it("returns the ten most frequent categories and groups the remainder", () => {
    const categories = Array.from({ length: 12 }, (_, index) => ({
      category: `category.${index + 1}`,
      count: 12 - index,
    }));

    const summary = buildDeltaSummary({
      totalScans: 20,
      phase3Scans: 15,
      totalChanges: 90,
      categories,
    });

    expect(summary.totalScans).toBe(20);
    expect(summary.phase3Scans).toBe(15);
    expect(summary.topChanges).toHaveLength(10);
    expect(summary.topChanges[0]).toEqual({
      category: "category.1",
      label: "category.1",
      count: 12,
      percentage: 13.3,
    });
    expect(summary.otherChanges).toBe(35);
    expect(summary.otherPercentage).toBe(38.9);
  });

  it("sorts categories by count and then by stable category name", () => {
    const summary = buildDeltaSummary({
      totalScans: 1,
      phase3Scans: 1,
      totalChanges: 8,
      categories: [
        { category: "technology.changed", count: 4 },
        { category: "host.removed", count: 4 },
      ],
    });

    expect(summary.topChanges.map((change) => change.category)).toEqual([
      "host.removed",
      "technology.changed",
    ]);
  });

  it("returns an empty distribution for an organization without changes", () => {
    expect(
      buildDeltaSummary({
        totalScans: 0,
        phase3Scans: 0,
        totalChanges: 0,
        categories: [],
      }),
    ).toEqual({
      totalScans: 0,
      phase3Scans: 0,
      totalChanges: 0,
      topChanges: [],
      otherChanges: 0,
      otherPercentage: 0,
    });
  });
});
