export type DeltaSummaryCategory = {
  category: string;
  count: number;
};

export type DeltaInfrastructureSummaryInput = {
  totalScans: number;
  phase3Scans: number;
  totalChanges: number;
  categories: DeltaSummaryCategory[];
};

export type DeltaInfrastructureSummary = {
  totalScans: number;
  phase3Scans: number;
  totalChanges: number;
  topChanges: Array<{
    category: string;
    label: string;
    count: number;
    percentage: number;
  }>;
  otherChanges: number;
  otherPercentage: number;
};

const CATEGORY_LABELS: Record<string, string> = {
  "host.discovered": "Hosts discovered",
  "host.removed": "Hosts removed",
  "ports.changed": "Port changes",
  "technology.changed": "Technology changes",
  "vulnerabilities.changed": "Vulnerability changes",
  "security_headers.changed": "Security header changes",
  "network.ip_changed": "IP address changes",
  "infrastructure.changed": "Infrastructure changes",
  "http_metadata.changed": "HTTP metadata changes",
  "unclassified.changed": "Unclassified changes",
};

function percentage(count: number, total: number): number {
  if (total === 0) return 0;
  return Math.round((count / total) * 1000) / 10;
}

function compareCategories(left: DeltaSummaryCategory, right: DeltaSummaryCategory): number {
  return right.count - left.count || left.category.localeCompare(right.category);
}

export function buildDeltaSummary(
  input: DeltaInfrastructureSummaryInput,
): DeltaInfrastructureSummary {
  const sortedCategories = [...input.categories].sort(compareCategories);
  const topCategories = sortedCategories.slice(0, 10);
  const topTotal = topCategories.reduce((total, category) => total + category.count, 0);
  const otherChanges = Math.max(0, input.totalChanges - topTotal);

  return {
    totalScans: input.totalScans,
    phase3Scans: input.phase3Scans,
    totalChanges: input.totalChanges,
    topChanges: topCategories.map((category) => ({
      category: category.category,
      label: CATEGORY_LABELS[category.category] ?? category.category,
      count: category.count,
      percentage: percentage(category.count, input.totalChanges),
    })),
    otherChanges,
    otherPercentage: percentage(otherChanges, input.totalChanges),
  };
}
