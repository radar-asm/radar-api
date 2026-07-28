export const normalizeOrgDomain = (domain: string): string => {
  const normalized = domain.trim().toLowerCase();
  return normalized.startsWith("http://") || normalized.startsWith("https://")
    ? new URL(normalized).hostname.replace(/^www\./, "")
    : normalized.replace(/^www\./, "");
};